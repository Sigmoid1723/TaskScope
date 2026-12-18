"""External irreversible action adapter and SQLite outbox dispatcher."""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from taskscope.adapters.sqlite import _qident
from taskscope.core.adapter import AdapterCommitOutput, AdapterDryRunOutput
from taskscope.core.canonical import sha256_canonical
from taskscope.core.types import (
    ApprovalToken,
    CommitReceipt,
    Manifest,
    Proposal,
    RollbackResult,
)


@dataclass(frozen=True)
class OutboxDispatchReport:
    """Summary of host-side outbox dispatch execution."""

    dispatched: int
    failed: int
    skipped: int
    dispatched_keys: tuple[str, ...]
    errors: dict[str, str]


class ExternalActionAdapter:
    """Adapter for irreversible external side effects gated by explicit human approval and idempotency."""

    adapter_name: str = "external"

    def __init__(
        self,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        idempotency_keys: set[str] | None = None,
    ) -> None:
        self._handlers = dict(handlers)
        self._executed_keys: set[str] = set(idempotency_keys) if idempotency_keys is not None else set()

    def dry_run(self, manifest: Manifest, proposal: Proposal) -> AdapterDryRunOutput:
        """Validate registered handlers and emit non-mutating effect previews."""
        previews: list[dict[str, Any]] = []
        for step in proposal.steps:
            if step.adapter != "external":
                continue
            rp = manifest.resources.get(step.resource)
            if rp is None:
                return AdapterDryRunOutput(
                    deltas=(),
                    step_writes=(),
                    pre_state_hashes={},
                    execution_error=(step.step_id, f"Unknown external resource '{step.resource}'"),
                )
            if rp.target not in self._handlers:
                return AdapterDryRunOutput(
                    deltas=(),
                    step_writes=(),
                    pre_state_hashes={},
                    execution_error=(step.step_id, f"No host handler registered for target '{rp.target}'"),
                )
            idem_key = step.params.get("idempotency_key")
            previews.append(
                {
                    "step_id": step.step_id,
                    "resource": step.resource,
                    "target": rp.target,
                    "op": step.op,
                    "idempotency_key": str(idem_key) if idem_key is not None else None,
                    "params_hash": sha256_canonical(step.params),
                }
            )
        return AdapterDryRunOutput(
            deltas=(),
            step_writes=(),
            pre_state_hashes={},
            effect_previews=tuple(previews),
        )

    def commit_checked(
        self,
        manifest: Manifest,
        proposal: Proposal,
        token: ApprovalToken,
    ) -> AdapterCommitOutput:
        """Execute irreversible external handlers only with human-signed token and idempotency check."""
        if token.reversibility != "irreversible" or not token.approved_by.startswith("human:"):
            return AdapterCommitOutput(
                status="ABORTED_ERROR",
                deltas=(),
                pre_state_hashes={},
                post_state_hashes={},
                error="Irreversible external execution requires a human-approved token",
            )

        ext_steps = [s for s in proposal.steps if s.adapter == "external"]
        step_keys: list[tuple[str, str, str, dict[str, Any]]] = []
        for step in ext_steps:
            rp = manifest.resources.get(step.resource)
            if rp is None or rp.target not in self._handlers:
                return AdapterCommitOutput(
                    status="ABORTED_ERROR",
                    deltas=(),
                    pre_state_hashes={},
                    post_state_hashes={},
                    error=f"No host handler registered for resource '{step.resource}'",
                )
            raw_idem = step.params.get("idempotency_key")
            idem_key = str(raw_idem) if raw_idem is not None else f"{token.token_id}:{step.step_id}"
            if idem_key in self._executed_keys:
                return AdapterCommitOutput(
                    status="ABORTED_ERROR",
                    deltas=(),
                    pre_state_hashes={},
                    post_state_hashes={},
                    error=f"Duplicate idempotency_key '{idem_key}' rejected",
                )
            step_keys.append((step.resource, rp.target, idem_key, dict(step.params)))

        post_hashes: dict[str, str] = {}
        for resource_id, target, idem_key, params in step_keys:
            self._executed_keys.add(idem_key)
            try:
                result = self._handlers[target](params)
            except Exception as exc:
                return AdapterCommitOutput(
                    status="ABORTED_ERROR",
                    deltas=(),
                    pre_state_hashes={},
                    post_state_hashes=post_hashes,
                    error=f"External handler '{target}' failed: {exc}",
                )
            post_hashes[f"external:{resource_id}#{idem_key}"] = sha256_canonical(result)

        return AdapterCommitOutput(
            status="COMMITTED",
            deltas=(),
            pre_state_hashes={},
            post_state_hashes=post_hashes,
        )

    def surgical_rollback(self, manifest: Manifest, receipt: CommitReceipt) -> RollbackResult:
        """Irreversible external actions cannot be rolled back."""
        return RollbackResult(
            receipt_id=receipt.receipt_id,
            status="UNSUPPORTED_IRREVERSIBLE",
            reverted_entities=(),
            drifted_entities=(),
            rolled_back_at=time.time(),
            error="Irreversible external actions cannot be rolled back",
        )


class SqliteOutboxDispatcher:
    """Host-side outbox worker implementing the reversible outbox_only pattern."""

    def __init__(
        self,
        db_path: str | Path,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        table: str = "outbox",
    ) -> None:
        self._db_path = Path(db_path)
        self._handlers = dict(handlers)
        self._table = table

    @staticmethod
    def ensure_outbox_table(db_path: str | Path, table: str = "outbox") -> None:
        """Create the standard host-managed outbox table if it does not exist."""
        qtbl = _qident(table)
        conn = sqlite3.connect(db_path, isolation_level=None)
        try:
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {qtbl} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    result_json TEXT,
                    error TEXT
                )
                """
            )
        finally:
            conn.close()

    def dispatch_pending(self) -> OutboxDispatchReport:
        """Dispatch all pending outbox rows outside agent authority with idempotency."""
        qtbl = _qident(self._table)
        dispatched = 0
        failed = 0
        skipped = 0
        dispatched_keys: list[str] = []
        errors: dict[str, str] = {}

        conn = sqlite3.connect(self._db_path, isolation_level=None)
        try:
            rows = conn.execute(
                f"SELECT id, action_type, payload_json, idempotency_key, status "
                f"FROM {qtbl} ORDER BY id ASC"
            ).fetchall()

            for row_id, action_type, payload_json, idem_key, status in rows:
                if status != "pending":
                    skipped += 1
                    continue
                handler = self._handlers.get(action_type)
                if handler is None:
                    err_msg = f"No handler registered for action_type '{action_type}'"
                    conn.execute(
                        f"UPDATE {qtbl} SET status = 'failed', error = ? WHERE id = ? AND status = 'pending'",
                        (err_msg, row_id),
                    )
                    failed += 1
                    errors[str(idem_key)] = err_msg
                    continue

                try:
                    payload = json.loads(payload_json)
                    result = handler(payload)
                    result_str = json.dumps(result, sort_keys=True, default=str)
                    conn.execute(
                        f"UPDATE {qtbl} SET status = 'dispatched', result_json = ?, error = NULL "
                        f"WHERE id = ? AND status = 'pending'",
                        (result_str, row_id),
                    )
                    dispatched += 1
                    dispatched_keys.append(str(idem_key))
                except Exception as exc:
                    err_msg = str(exc)
                    conn.execute(
                        f"UPDATE {qtbl} SET status = 'failed', error = ? WHERE id = ? AND status = 'pending'",
                        (err_msg, row_id),
                    )
                    failed += 1
                    errors[str(idem_key)] = err_msg
        finally:
            conn.close()

        return OutboxDispatchReport(
            dispatched=dispatched,
            failed=failed,
            skipped=skipped,
            dispatched_keys=tuple(dispatched_keys),
            errors=errors,
        )
