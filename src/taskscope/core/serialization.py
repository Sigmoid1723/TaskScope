"""Validated JSON serialization & deserialization for Manifest, TaskScope, Proposal, and ApprovalToken."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence, cast

from taskscope.core.types import (
    ActionStep,
    ApprovalToken,
    BlastRadiusLimits,
    IrreversibleGate,
    Manifest,
    OpKind,
    OverwritePolicy,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    Reversibility,
    TaskScope,
)
from taskscope.mcp.bridge import McpToolSpec, translate_tool_calls


def _limits_from_dict(raw: Mapping[str, Any] | None) -> BlastRadiusLimits:
    if raw is None:
        return BlastRadiusLimits()
    return BlastRadiusLimits(
        max_steps=int(raw.get("max_steps", 20)),
        max_entities=int(raw.get("max_entities", 10)),
        max_deletes=int(raw.get("max_deletes", 0)),
        max_bytes_delta=int(raw.get("max_bytes_delta", 65_536)),
        allow_schema_change=bool(raw.get("allow_schema_change", False)),
        allow_self_conflict=bool(raw.get("allow_self_conflict", False)),
    )


def manifest_to_dict(manifest: Manifest) -> dict[str, Any]:
    return manifest.to_canonical_dict()


def manifest_from_dict(raw: Mapping[str, Any]) -> Manifest:
    if not isinstance(raw, Mapping):
        raise ValueError("Manifest JSON must be an object")
    raw_resources = raw.get("resources")
    if not isinstance(raw_resources, Mapping):
        raise ValueError("Manifest requires a 'resources' mapping")

    resources: dict[str, ResourcePolicy] = {}
    for res_id, rp_raw in raw_resources.items():
        if not isinstance(rp_raw, Mapping):
            raise ValueError(f"ResourcePolicy '{res_id}' must be an object")
        pk_raw = rp_raw.get("primary_key")
        wf_raw = rp_raw.get("writable_fields")
        ro_raw = rp_raw.get("read_only_fields", ())
        fop_raw = rp_raw.get("field_overwrite_policies", {})
        resources[str(res_id)] = ResourcePolicy(
            resource_id=str(rp_raw.get("resource_id", res_id)),
            adapter=rp_raw["adapter"],
            target=str(rp_raw["target"]),
            access=rp_raw["access"],
            allowed_ops=frozenset(cast(OpKind, op) for op in rp_raw.get("allowed_ops", ())),
            primary_key=tuple(str(c) for c in pk_raw) if pk_raw is not None else None,
            writable_fields=frozenset(str(f) for f in wf_raw) if wf_raw is not None else None,
            read_only_fields=frozenset(str(f) for f in ro_raw),
            overwrite_policy=cast(OverwritePolicy, rp_raw.get("overwrite_policy", "fill_blank_only")),
            field_overwrite_policies={
                str(k): cast(OverwritePolicy, v) for k, v in fop_raw.items()
            },
            reversibility=cast(Reversibility, rp_raw.get("reversibility", "reversible")),
            irreversible_gate=cast(IrreversibleGate, rp_raw.get("irreversible_gate", "block")),
        )

    blank_raw = raw.get("blank_values", (None, ""))
    return Manifest(
        version=str(raw.get("version", "0.1")),
        manifest_id=str(raw["manifest_id"]),
        resources=resources,
        limits=_limits_from_dict(raw.get("limits")),
        blank_values=tuple(blank_raw),
    )


def scope_to_dict(scope: TaskScope) -> dict[str, Any]:
    return scope.to_canonical_dict()


def scope_from_dict(raw: Mapping[str, Any]) -> TaskScope:
    if not isinstance(raw, Mapping):
        raise ValueError("TaskScope JSON must be an object")
    ar_raw = raw.get("allowed_resources")
    rs_raw = raw.get("resource_scopes", {})
    resource_scopes: dict[str, ResourceScope] = {}
    for res_id, r_raw in rs_raw.items():
        if not isinstance(r_raw, Mapping):
            raise ValueError(f"ResourceScope '{res_id}' must be an object")
        ae_raw = r_raw.get("allowed_entity_ids")
        af_raw = r_raw.get("allowed_fields")
        ao_raw = r_raw.get("allowed_ops")
        ow_raw = r_raw.get("overwrite_policy")
        resource_scopes[str(res_id)] = ResourceScope(
            allowed_entity_ids=frozenset(str(e) for e in ae_raw) if ae_raw is not None else None,
            allowed_fields=frozenset(str(f) for f in af_raw) if af_raw is not None else None,
            allowed_ops=frozenset(cast(OpKind, op) for op in ao_raw) if ao_raw is not None else None,
            overwrite_policy=cast(OverwritePolicy, ow_raw) if ow_raw is not None else None,
            max_entities=int(r_raw["max_entities"]) if r_raw.get("max_entities") is not None else None,
            max_deletes=int(r_raw["max_deletes"]) if r_raw.get("max_deletes") is not None else None,
        )

    lim_raw = raw.get("limits")
    exp_raw = raw.get("expires_at")
    return TaskScope(
        scope_id=str(raw["scope_id"]),
        allowed_resources=frozenset(str(r) for r in ar_raw) if ar_raw is not None else None,
        resource_scopes=resource_scopes,
        limits=_limits_from_dict(lim_raw) if lim_raw is not None else None,
        expires_at=float(exp_raw) if exp_raw is not None else None,
    )


def proposal_to_dict(proposal: Proposal) -> dict[str, Any]:
    return proposal.to_canonical_dict()


def proposal_from_dict(raw: Mapping[str, Any]) -> Proposal:
    if not isinstance(raw, Mapping):
        raise ValueError("Proposal JSON must be an object")
    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, Sequence) or isinstance(steps_raw, (str, bytes)):
        raise ValueError("Proposal requires a 'steps' list")
    steps = tuple(
        ActionStep(
            step_id=str(s["step_id"]),
            adapter=str(s["adapter"]),
            resource=str(s["resource"]),
            op=cast(OpKind, s["op"]),
            params=dict(s.get("params", {})),
        )
        for s in steps_raw
    )
    return Proposal(
        proposal_id=str(raw["proposal_id"]),
        steps=steps,
        untrusted_metadata=dict(raw.get("untrusted_metadata", {})),
    )


def token_to_dict(token: ApprovalToken) -> dict[str, Any]:
    return token.to_canonical_dict()


def token_from_dict(raw: Mapping[str, Any]) -> ApprovalToken:
    if not isinstance(raw, Mapping):
        raise ValueError("ApprovalToken JSON must be an object")
    return ApprovalToken(
        token_id=str(raw["token_id"]),
        proposal_hash=str(raw["proposal_hash"]),
        manifest_hash=str(raw["manifest_hash"]),
        scope_hash=str(raw["scope_hash"]) if raw.get("scope_hash") is not None else None,
        diff_hash=str(raw["diff_hash"]),
        pre_state_hashes={str(k): str(v) for k, v in dict(raw["pre_state_hashes"]).items()},
        issued_at=float(raw["issued_at"]),
        expires_at=float(raw["expires_at"]),
        approved_by=str(raw["approved_by"]),
        reversibility=cast(Reversibility, raw["reversibility"]),
        signature=str(raw["signature"]),
        adapter_diff_hashes={str(k): str(v) for k, v in dict(raw.get("adapter_diff_hashes", {})).items()},
    )


def load_manifest_file(path: str | Path) -> Manifest:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return manifest_from_dict(raw)


def load_scope_file(path: str | Path) -> TaskScope:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return scope_from_dict(raw)


def load_proposal_file(path: str | Path) -> Proposal:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return proposal_from_dict(raw)


def load_token_file(path: str | Path) -> ApprovalToken:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return token_from_dict(raw)


def load_trace_file(
    path: str | Path,
    tool_specs: Mapping[str, McpToolSpec] | None = None,
) -> list[Proposal]:
    """Load a proposal trace from JSON (object or array) or JSONL, including MCP/OpenAI tool calls."""
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []

    def _convert(item: Any, idx: int) -> Proposal:
        if isinstance(item, Mapping):
            if "steps" in item:
                return proposal_from_dict(item)
            if "tool_calls" in item and tool_specs is not None:
                return translate_tool_calls(item["tool_calls"], dict(tool_specs), proposal_id=item.get("proposal_id"))
            if ("name" in item or "function" in item) and tool_specs is not None:
                return translate_tool_calls([dict(item)], dict(tool_specs), proposal_id=f"trace_{idx + 1}")
        raise ValueError(f"Unsupported trace entry at index {idx}")

    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [_convert(item, idx) for idx, item in enumerate(parsed)]
        return [_convert(parsed, 0)]
    except json.JSONDecodeError:
        # JSONL fallback
        proposals: list[Proposal] = []
        for idx, line in enumerate(text.splitlines()):
            stripped = line.strip()
            if not stripped:
                continue
            proposals.append(_convert(json.loads(stripped), idx))
        return proposals
