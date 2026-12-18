"""Zero-dependency SafeToolRunner for OpenAI, Anthropic, and MCP tool-call loops."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from taskscope.core.canonical import canonical_dumps
from taskscope.core.engine import TransactionEngine
from taskscope.core.preview import format_dry_run_preview
from taskscope.core.types import ActionStep, DryRunResult, Proposal, TaskScope, Violation
from taskscope.mcp.bridge import McpToolSpec, UnknownToolError


@dataclass(frozen=True)
class ApprovalDecision:
    """Host/human approval decision returned from on_approval callback."""

    approved: bool
    approved_by: str = "human:operator"
    reason: str | None = None


@dataclass(frozen=True)
class TurnExecutionResult:
    """Normalized turn outcome with OpenAI and Anthropic tool-response serializers."""

    proposal_id: str
    verdict: str
    committed: bool
    receipt_id: str | None
    status: str
    preview_text: str
    violations: tuple[Violation, ...]
    tool_call_ids: tuple[str, ...]
    error: str | None = None

    def _payload_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "verdict": self.verdict,
            "committed": self.committed,
            "receipt_id": self.receipt_id,
            "status": self.status,
            "violations": [v.to_canonical_dict() for v in self.violations],
            "error": self.error,
        }

    def to_openai_tool_messages(self) -> list[dict[str, Any]]:
        """Format turn result as OpenAI chat.completions role='tool' messages."""
        body = canonical_dumps(self._payload_dict())
        return [
            {
                "role": "tool",
                "tool_call_id": cid,
                "content": body,
            }
            for cid in self.tool_call_ids
        ]

    def to_anthropic_tool_results(self) -> list[dict[str, Any]]:
        """Format turn result as Anthropic messages tool_result content blocks."""
        body = canonical_dumps(self._payload_dict())
        return [
            {
                "type": "tool_result",
                "tool_use_id": cid,
                "content": body,
                "is_error": not self.committed,
            }
            for cid in self.tool_call_ids
        ]


def normalize_provider_tool_calls(
    tool_calls: Sequence[dict[str, Any]],
    tool_specs: dict[str, McpToolSpec],
    proposal_id: str | None = None,
) -> tuple[Proposal, tuple[str, ...]]:
    """Normalize OpenAI, Anthropic, or MCP tool calls into one atomic Proposal + call IDs."""
    steps: list[ActionStep] = []
    call_ids: list[str] = []

    for idx, tc in enumerate(tool_calls):
        if "function" in tc and isinstance(tc["function"], dict):
            # OpenAI format
            fn = tc["function"]
            tool_name = fn.get("name")
            raw_args = fn.get("arguments", {})
            args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (
                {} if isinstance(raw_args, str) else raw_args
            )
            call_id = str(tc.get("id") or f"call_{idx + 1}")
        elif tc.get("type") == "tool_use" or "input" in tc:
            # Anthropic format
            tool_name = tc.get("name")
            args = tc.get("input", {})
            call_id = str(tc.get("id") or f"toolu_{idx + 1}")
        else:
            # MCP format
            tool_name = tc.get("name")
            raw_args = tc.get("arguments", {})
            args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (
                {} if isinstance(raw_args, str) else raw_args
            )
            call_id = str(tc.get("id") or tc.get("step_id") or f"step_{idx + 1}")

        if not isinstance(args, dict):
            raise ValueError(f"Tool arguments for '{tool_name}' must decode to a JSON object")
        if not isinstance(tool_name, str) or tool_name not in tool_specs:
            raise UnknownToolError(f"Unregistered tool '{tool_name}'")

        spec = tool_specs[tool_name]
        params = spec.translate_args(args)
        steps.append(
            ActionStep(
                step_id=call_id,
                adapter=spec.adapter,
                resource=spec.resource,
                op=spec.op,
                params=params,
            )
        )
        call_ids.append(call_id)

    prop = Proposal(
        proposal_id=proposal_id or f"turn_{uuid.uuid4().hex[:12]}",
        steps=tuple(steps),
    )
    return prop, tuple(call_ids)


class SafeToolRunner:
    """Drop-in state-aware transactional guard for OpenAI, Anthropic, and MCP agent loops."""

    def __init__(
        self,
        engine: TransactionEngine,
        tool_specs: Sequence[McpToolSpec],
        on_approval: Callable[[str, DryRunResult], ApprovalDecision] | None = None,
        auto_approve_reversible: bool = True,
    ) -> None:
        self._engine = engine
        self._specs = {s.name: s for s in tool_specs}
        self._on_approval = on_approval
        self._auto_approve_reversible = auto_approve_reversible

    def run_turn(
        self,
        tool_calls: Sequence[dict[str, Any]],
        scope: TaskScope | None = None,
        proposal_id: str | None = None,
    ) -> TurnExecutionResult:
        """Execute one agent turn atomically through dry_run -> preview -> approval -> commit."""
        if not tool_calls:
            return TurnExecutionResult(
                proposal_id=proposal_id or "empty_turn",
                verdict="DENY",
                committed=False,
                receipt_id=None,
                status="DENIED_EMPTY",
                preview_text="Empty tool call list",
                violations=(),
                tool_call_ids=(),
                error="No tool calls provided",
            )

        try:
            proposal, call_ids = normalize_provider_tool_calls(tool_calls, self._specs, proposal_id=proposal_id)
        except (UnknownToolError, ValueError, json.JSONDecodeError) as exc:
            fallback_ids = tuple(str(tc.get("id") or f"call_{i + 1}") for i, tc in enumerate(tool_calls))
            return TurnExecutionResult(
                proposal_id=proposal_id or "invalid_turn",
                verdict="DENY",
                committed=False,
                receipt_id=None,
                status="DENIED_TRANSLATION",
                preview_text=f"Tool call translation failed: {exc}",
                violations=(),
                tool_call_ids=fallback_ids,
                error=str(exc),
            )

        dry = self._engine.dry_run(proposal, scope=scope)
        preview = format_dry_run_preview(dry)
        if dry.verdict != "ALLOW":
            return TurnExecutionResult(
                proposal_id=proposal.proposal_id,
                verdict=dry.verdict,
                committed=False,
                receipt_id=None,
                status="DENIED_POLICY",
                preview_text=preview,
                violations=dry.violations,
                tool_call_ids=call_ids,
                error=dry.violations[0].message if dry.violations else "Dry-run failed",
            )

        if self._on_approval is not None:
            decision = self._on_approval(preview, dry)
            if not decision.approved:
                return TurnExecutionResult(
                    proposal_id=proposal.proposal_id,
                    verdict="DENY",
                    committed=False,
                    receipt_id=None,
                    status="DENIED_APPROVAL",
                    preview_text=preview,
                    violations=(),
                    tool_call_ids=call_ids,
                    error=decision.reason or "Approval declined by host/operator",
                )
            approved_by = decision.approved_by
        elif dry.reversibility == "reversible" and self._auto_approve_reversible:
            approved_by = "policy:auto"
        else:
            return TurnExecutionResult(
                proposal_id=proposal.proposal_id,
                verdict="DENY",
                committed=False,
                receipt_id=None,
                status="REQUIRES_HUMAN_APPROVAL",
                preview_text=preview,
                violations=(),
                tool_call_ids=call_ids,
                error="Explicit human approval required before commit",
            )

        token = self._engine.approve(dry, approved_by=approved_by)
        receipt = self._engine.commit(proposal, token, scope=scope)
        return TurnExecutionResult(
            proposal_id=proposal.proposal_id,
            verdict=dry.verdict,
            committed=receipt.status == "COMMITTED",
            receipt_id=receipt.receipt_id,
            status=receipt.status,
            preview_text=preview,
            violations=(),
            tool_call_ids=call_ids,
            error=receipt.error,
        )
