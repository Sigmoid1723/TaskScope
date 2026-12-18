"""Thin MCP JSON-RPC 2.0 protocol bridge and OpenAI/MCP tool-call translator."""

from __future__ import annotations

import json
import re
import sys
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Literal, Sequence, TextIO

from taskscope.core.canonical import canonical_dumps
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    ApprovalToken,
    Manifest,
    OpKind,
    Proposal,
    TaskScope,
)


class UnknownToolError(ValueError):
    """Raised when an untrusted tool call names an unregistered tool."""


@dataclass(frozen=True)
class McpToolSpec:
    """Host-controlled mapping from an MCP tool name to a TaskScope resource & operation."""

    name: str
    description: str
    input_schema: dict[str, Any]
    adapter: str
    resource: str
    op: OpKind
    translate_args: Callable[[dict[str, Any]], dict[str, Any]] = lambda args: dict(args)


def sqlite_update_tool(name: str, resource: str, description: str = "Update rows in SQLite table") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {"values": {"type": "object"}, "where": {"type": "object"}},
            "required": ["values", "where"],
        },
        adapter="sqlite",
        resource=resource,
        op="update",
    )


def sqlite_insert_tool(name: str, resource: str, description: str = "Insert row into SQLite table") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {"values": {"type": "object"}},
            "required": ["values"],
        },
        adapter="sqlite",
        resource=resource,
        op="insert",
    )


def sqlite_delete_tool(name: str, resource: str, description: str = "Delete rows from SQLite table") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {"where": {"type": "object"}},
            "required": ["where"],
        },
        adapter="sqlite",
        resource=resource,
        op="delete",
    )


def fs_write_tool(name: str, resource: str, description: str = "Write file in confined workspace") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
        adapter="fs",
        resource=resource,
        op="write_file",
    )


def fs_patch_json_tool(name: str, resource: str, description: str = "Patch keys in JSON file") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "updates": {"type": "object"},
                "deletes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
        },
        adapter="fs",
        resource=resource,
        op="patch_json",
    )


def fs_patch_yaml_tool(name: str, resource: str, description: str = "Patch keys in YAML file") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "updates": {"type": "object"},
                "deletes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["path"],
        },
        adapter="fs",
        resource=resource,
        op="patch_yaml",
    )


def fs_delete_tool(name: str, resource: str, description: str = "Delete file in confined workspace") -> McpToolSpec:
    return McpToolSpec(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        adapter="fs",
        resource=resource,
        op="delete_file",
    )


def _sanitize_tool_segment(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw).strip("_")
    return cleaned or "resource"


def _unique_tool_name(resource_id: str, op: str, used: set[str]) -> str:
    base = f"{_sanitize_tool_segment(resource_id)}_{op}"
    candidate = base[:64]
    idx = 2
    while candidate in used:
        suffix = f"_{idx}"
        candidate = f"{base[: 64 - len(suffix)]}{suffix}"
        idx += 1
    used.add(candidate)
    return candidate


def tool_specs_from_manifest(manifest: Manifest) -> list[McpToolSpec]:
    """Auto-generate standard MCP tool specifications directly from a host Manifest."""
    specs: list[McpToolSpec] = []
    used_names: set[str] = set()

    for res_id in sorted(manifest.resources):
        rp = manifest.resources[res_id]
        if rp.access != "writable":
            continue
        if rp.reversibility == "irreversible" and rp.irreversible_gate == "block":
            continue

        for op in sorted(rp.allowed_ops):
            name = _unique_tool_name(res_id, op, used_names)
            if rp.adapter == "sqlite":
                if op == "insert":
                    specs.append(
                        sqlite_insert_tool(
                            name,
                            rp.resource_id,
                            description=f"Insert row into SQLite table '{rp.target}' (resource '{rp.resource_id}')",
                        )
                    )
                elif op == "update":
                    specs.append(
                        sqlite_update_tool(
                            name,
                            rp.resource_id,
                            description=f"Update rows in SQLite table '{rp.target}' (resource '{rp.resource_id}')",
                        )
                    )
                elif op == "delete":
                    specs.append(
                        sqlite_delete_tool(
                            name,
                            rp.resource_id,
                            description=f"Delete rows from SQLite table '{rp.target}' (resource '{rp.resource_id}')",
                        )
                    )
            elif rp.adapter == "fs":
                if op == "write_file":
                    specs.append(
                        fs_write_tool(
                            name,
                            rp.resource_id,
                            description=f"Write file matching '{rp.target}' in confined workspace",
                        )
                    )
                elif op == "patch_json":
                    specs.append(
                        fs_patch_json_tool(
                            name,
                            rp.resource_id,
                            description=f"Patch keys in JSON file '{rp.target}'",
                        )
                    )
                elif op == "patch_yaml":
                    specs.append(
                        fs_patch_yaml_tool(
                            name,
                            rp.resource_id,
                            description=f"Patch keys in YAML file '{rp.target}'",
                        )
                    )
                elif op == "delete_file":
                    specs.append(
                        fs_delete_tool(
                            name,
                            rp.resource_id,
                            description=f"Delete file matching '{rp.target}' in confined workspace",
                        )
                    )
            elif rp.adapter == "external" and op == "exec_external":
                specs.append(
                    McpToolSpec(
                        name=name,
                        description=(
                            f"Propose external action '{rp.target}' "
                            f"(resource '{rp.resource_id}', gate={rp.irreversible_gate})"
                        ),
                        input_schema={
                            "type": "object",
                            "properties": {
                                "idempotency_key": {"type": "string"},
                                "payload": {"type": "object"},
                            },
                            "additionalProperties": True,
                        },
                        adapter="external",
                        resource=rp.resource_id,
                        op="exec_external",
                    )
                )

    return specs


def translate_tool_calls(
    tool_calls: Sequence[dict[str, Any]],
    tool_specs: dict[str, McpToolSpec],
    proposal_id: str | None = None,
) -> Proposal:
    """Translate MCP or OpenAI-style tool calls into an untrusted TaskScope Proposal."""
    steps: list[ActionStep] = []
    for idx, tc in enumerate(tool_calls):
        if "function" in tc and isinstance(tc["function"], dict):
            fn = tc["function"]
            tool_name = fn.get("name")
            raw_args = fn.get("arguments", {})
            if isinstance(raw_args, str):
                args = json.loads(raw_args) if raw_args.strip() else {}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                raise ValueError("Tool call arguments must be a JSON object or JSON string")
            step_id = str(tc.get("id") or f"step_{idx + 1}")
        else:
            tool_name = tc.get("name")
            raw_args = tc.get("arguments", {})
            if isinstance(raw_args, str):
                args = json.loads(raw_args) if raw_args.strip() else {}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                raise ValueError("Tool call arguments must be a JSON object or JSON string")
            step_id = str(tc.get("step_id") or f"step_{idx + 1}")

        if not isinstance(tool_name, str) or tool_name not in tool_specs:
            raise UnknownToolError(f"Unregistered tool '{tool_name}'")

        spec = tool_specs[tool_name]
        params = spec.translate_args(args)
        steps.append(
            ActionStep(
                step_id=step_id,
                adapter=spec.adapter,
                resource=spec.resource,
                op=spec.op,
                params=params,
            )
        )

    return Proposal(
        proposal_id=proposal_id or f"mcp_{uuid.uuid4().hex[:12]}",
        steps=tuple(steps),
    )


def _deserialize_proposal(raw: dict[str, Any]) -> Proposal:
    steps = tuple(
        ActionStep(
            step_id=s["step_id"],
            adapter=s["adapter"],
            resource=s["resource"],
            op=s["op"],
            params=s["params"],
        )
        for s in raw["steps"]
    )
    return Proposal(
        proposal_id=raw["proposal_id"],
        steps=steps,
        untrusted_metadata=raw.get("untrusted_metadata", {}),
    )


def _deserialize_token(raw: dict[str, Any]) -> ApprovalToken:
    return ApprovalToken(
        token_id=raw["token_id"],
        proposal_hash=raw["proposal_hash"],
        manifest_hash=raw["manifest_hash"],
        scope_hash=raw.get("scope_hash"),
        diff_hash=raw["diff_hash"],
        pre_state_hashes=dict(raw["pre_state_hashes"]),
        issued_at=float(raw["issued_at"]),
        expires_at=float(raw["expires_at"]),
        approved_by=raw["approved_by"],
        reversibility=raw["reversibility"],
        signature=raw["signature"],
        adapter_diff_hashes=dict(raw.get("adapter_diff_hashes", {})),
    )


class McpSafeBridge:
    """Zero-dependency MCP JSON-RPC 2.0 server wrapping TransactionEngine."""

    def __init__(
        self,
        engine: TransactionEngine,
        tool_specs: Sequence[McpToolSpec],
        default_mode: Literal["preview_then_token", "auto_reversible"] = "preview_then_token",
        scope_resolver: Callable[[dict[str, Any]], TaskScope | None] | None = None,
    ) -> None:
        self._engine = engine
        self._specs = {s.name: s for s in tool_specs}
        self._default_mode = default_mode
        self._scope_resolver = scope_resolver

    def _jsonrpc_ok(self, req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _jsonrpc_err(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _mcp_tool_response(self, payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": canonical_dumps(payload)}],
            "structuredContent": payload,
            "isError": is_error,
        }

    def handle_jsonrpc(
        self,
        message: dict[str, Any] | str,
        scope: TaskScope | None = None,
    ) -> dict[str, Any] | None:
        """Handle one JSON-RPC 2.0 request; return None for notifications."""
        try:
            req = json.loads(message) if isinstance(message, str) else message
        except json.JSONDecodeError as exc:
            return self._jsonrpc_err(None, -32700, f"Parse error: {exc}")

        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return self._jsonrpc_err(req.get("id") if isinstance(req, dict) else None, -32600, "Invalid Request")

        # JSON-RPC 2.0 notifications omit "id" (e.g., notifications/initialized, notifications/cancelled).
        if "id" not in req:
            return None

        req_id = req["id"]
        method = req["method"]
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return self._jsonrpc_err(req_id, -32602, "params must be an object")

        if method == "ping":
            return self._jsonrpc_ok(req_id, {})

        if method == "initialize":
            return self._jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "taskscope", "version": "0.4.0"},
                },
            )

        eff_scope = scope if scope is not None else (self._scope_resolver(params) if self._scope_resolver else None)

        if method == "tools/list":
            tools = [
                {
                    "name": s.name,
                    "description": s.description,
                    "inputSchema": s.input_schema,
                }
                for s in self._specs.values()
            ]
            tools.extend(
                [
                    {
                        "name": "taskscope_commit",
                        "description": "Commit an approved TaskScope proposal using its HMAC ApprovalToken",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "proposal": {"type": "object"},
                                "approval_token": {"type": "object"},
                            },
                            "required": ["proposal", "approval_token"],
                        },
                    },
                    {
                        "name": "taskscope_rollback",
                        "description": "Surgically rollback a committed receipt with drift detection",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"receipt_id": {"type": "string"}},
                            "required": ["receipt_id"],
                        },
                    },
                ]
            )
            return self._jsonrpc_ok(req_id, {"tools": tools})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._jsonrpc_err(req_id, -32602, "tools/call requires name (str) and arguments (object)")

            if tool_name == "taskscope_commit":
                try:
                    prop = _deserialize_proposal(arguments["proposal"])
                    tok = _deserialize_token(arguments["approval_token"])
                except (KeyError, TypeError, ValueError) as exc:
                    return self._jsonrpc_ok(req_id, self._mcp_tool_response({"error": str(exc)}, is_error=True))
                rcpt = self._engine.commit(prop, tok, scope=eff_scope)
                is_err = rcpt.status != "COMMITTED"
                return self._jsonrpc_ok(
                    req_id,
                    self._mcp_tool_response(
                        {"status": rcpt.status, "receipt": rcpt.to_canonical_dict()},
                        is_error=is_err,
                    ),
                )

            if tool_name == "taskscope_rollback":
                rid = arguments.get("receipt_id")
                if not isinstance(rid, str):
                    return self._jsonrpc_ok(
                        req_id, self._mcp_tool_response({"error": "receipt_id must be a string"}, is_error=True)
                    )
                rb = self._engine.rollback(rid)
                return self._jsonrpc_ok(
                    req_id,
                    self._mcp_tool_response(
                        rb.to_canonical_dict(),
                        is_error=rb.status != "ROLLED_BACK",
                    ),
                )

            # Standard or batch tool call
            if tool_name == "taskscope_batch" and isinstance(arguments.get("calls"), list):
                calls = arguments["calls"]
            else:
                calls = [{"name": tool_name, "arguments": arguments}]

            try:
                proposal = translate_tool_calls(calls, self._specs)
            except (UnknownToolError, ValueError, json.JSONDecodeError) as exc:
                return self._jsonrpc_ok(req_id, self._mcp_tool_response({"error": str(exc)}, is_error=True))

            dry = self._engine.dry_run(proposal, scope=eff_scope)
            if dry.verdict != "ALLOW":
                return self._jsonrpc_ok(
                    req_id,
                    self._mcp_tool_response(
                        {
                            "verdict": dry.verdict,
                            "violations": [v.to_canonical_dict() for v in dry.violations],
                        },
                        is_error=True,
                    ),
                )

            if dry.reversibility == "irreversible":
                return self._jsonrpc_ok(
                    req_id,
                    self._mcp_tool_response(
                        {
                            "verdict": "ALLOW",
                            "reversibility": "irreversible",
                            "requires_human_approval": True,
                            "proposal": proposal.to_canonical_dict(),
                            "effect_previews": list(dry.effect_previews),
                            "diff_hash": dry.diff_hash,
                        },
                        is_error=False,
                    ),
                )

            if self._default_mode == "auto_reversible":
                tok = self._engine.approve(dry, approved_by="policy:auto")
                rcpt = self._engine.commit(proposal, tok, scope=eff_scope)
                return self._jsonrpc_ok(
                    req_id,
                    self._mcp_tool_response(
                        {
                            "verdict": "ALLOW",
                            "status": rcpt.status,
                            "receipt": rcpt.to_canonical_dict(),
                        },
                        is_error=rcpt.status != "COMMITTED",
                    ),
                )

            tok = self._engine.approve(dry, approved_by="policy:auto")
            return self._jsonrpc_ok(
                req_id,
                self._mcp_tool_response(
                    {
                        "verdict": "ALLOW",
                        "proposal": proposal.to_canonical_dict(),
                        "deltas": [d.to_canonical_dict() for d in dry.deltas],
                        "summary": dry.summary.to_canonical_dict(),
                        "diff_hash": dry.diff_hash,
                        "approval_token": tok.to_canonical_dict(),
                    },
                    is_error=False,
                ),
            )

        if method == "taskscope/dry_run":
            try:
                prop = _deserialize_proposal(params["proposal"])
            except (KeyError, TypeError, ValueError) as exc:
                return self._jsonrpc_err(req_id, -32602, str(exc))
            dry = self._engine.dry_run(prop, scope=eff_scope)
            return self._jsonrpc_ok(req_id, dry.to_canonical_dict())

        if method == "taskscope/commit":
            try:
                prop = _deserialize_proposal(params["proposal"])
                tok = _deserialize_token(params["approval_token"])
            except (KeyError, TypeError, ValueError) as exc:
                return self._jsonrpc_err(req_id, -32602, str(exc))
            rcpt = self._engine.commit(prop, tok, scope=eff_scope)
            return self._jsonrpc_ok(req_id, rcpt.to_canonical_dict())

        if method == "taskscope/rollback":
            rid = params.get("receipt_id")
            if not isinstance(rid, str):
                return self._jsonrpc_err(req_id, -32602, "receipt_id must be a string")
            rb = self._engine.rollback(rid)
            return self._jsonrpc_ok(req_id, rb.to_canonical_dict())

        if method == "taskscope/recover":
            rep = self._engine.recover()
            return self._jsonrpc_ok(req_id, rep.to_canonical_dict())

        return self._jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    bridge: McpSafeBridge,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        resp = bridge.handle_jsonrpc(stripped)
        if resp is None:
            continue
        out_stream.write(canonical_dumps(resp) + "\n")
        out_stream.flush()
