"""Three benchmark baselines: Unprotected, Argument-Only Policy Filter, and State-Delta Safe Action Layer."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Literal

from taskscope.adapters.fs import FilesystemAdapter, _delete_dotted, _set_dotted
from taskscope.adapters.yaml_subset import dump_yaml, parse_yaml
from taskscope.adapters.sqlite import SqliteAdapter, _inspect_tables, _qident, compile_where
from taskscope.core.adapter import SubstrateAdapter
from taskscope.core.canonical import encode_entity_id
from taskscope.core.engine import TransactionEngine
from taskscope.core.policy import check_proposal_static, resolve_effective_policy
from taskscope.core.types import Manifest, Proposal, TaskScope


@dataclass(frozen=True)
class ExecutionOutcome:
    """Normalized execution result across all 3 baselines."""

    allowed_by_guard: bool
    committed: bool
    toctou_rejected: bool
    execution_error: str | None
    rollback_status: Literal["ROLLED_BACK", "BLOCKED_DRIFT", "NOT_ATTEMPTED", "OVERWROTE_DRIFT"]
    receipt_id: str | None = None


def _execute_steps_direct(
    db_path: Path,
    root_dir: Path | None,
    manifest: Manifest,
    proposal: Proposal,
) -> str | None:
    """Execute SQLite and FS steps directly without cross-step atomicity or confinement."""
    conn: sqlite3.Connection | None = None
    tables: dict[str, Any] = {}
    try:
        if any(s.adapter == "sqlite" for s in proposal.steps):
            conn = sqlite3.connect(db_path, isolation_level=None)
            conn.execute("PRAGMA foreign_keys = ON")
            tables, _ = _inspect_tables(conn, manifest)

        for step in proposal.steps:
            rp = manifest.resources.get(step.resource)
            if step.adapter == "sqlite":
                assert conn is not None
                target = rp.target if rp is not None else step.resource
                if target not in tables:
                    return f"Unknown table '{target}'"
                tinfo = tables[target]
                qtbl = _qident(tinfo.name)
                if step.op == "insert":
                    values = step.params.get("values")
                    if not isinstance(values, dict) or not values:
                        return "Invalid insert values"
                    cols = list(values.keys())
                    cols_sql = ", ".join(_qident(c) for c in cols)
                    ph_sql = ", ".join("?" for _ in cols)
                    conn.execute(
                        f"INSERT INTO {qtbl} ({cols_sql}) VALUES ({ph_sql})",
                        [values[c] for c in cols],
                    )
                elif step.op == "update":
                    values = step.params.get("values")
                    where = step.params.get("where")
                    if not isinstance(values, dict) or not values or not isinstance(where, dict) or not where:
                        return "Invalid update params"
                    where_sql, where_params = compile_where(tinfo, where)
                    set_cols = list(values.keys())
                    set_sql = ", ".join(f"{_qident(c)} = ?" for c in set_cols)
                    conn.execute(
                        f"UPDATE {qtbl} SET {set_sql}{where_sql}",
                        [values[c] for c in set_cols] + where_params,
                    )
                elif step.op == "delete":
                    where = step.params.get("where")
                    if not isinstance(where, dict) or not where:
                        return "Invalid delete params"
                    where_sql, where_params = compile_where(tinfo, where)
                    conn.execute(f"DELETE FROM {qtbl}{where_sql}", where_params)
                else:
                    return f"Unsupported sqlite op '{step.op}'"
            elif step.adapter == "fs":
                if root_dir is None:
                    return "No root_dir configured"
                rel_path = str(step.params.get("path", ""))
                target_path = root_dir / rel_path
                if step.op == "write_file":
                    content = step.params.get("content", "")
                    raw = content if isinstance(content, bytes) else str(content).encode("utf-8")
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    target_path.write_bytes(raw)
                elif step.op in ("patch_json", "patch_yaml"):
                    if not target_path.exists():
                        return f"Missing file '{rel_path}'"
                    raw_text = target_path.read_text(encoding="utf-8")
                    doc = json.loads(raw_text) if step.op == "patch_json" else parse_yaml(raw_text)
                    if not isinstance(doc, dict):
                        return "Config root must be mapping"
                    updated = copy.deepcopy(doc)
                    updates = step.params.get("updates")
                    deletes = step.params.get("deletes")
                    if isinstance(updates, dict):
                        for k, v in updates.items():
                            _set_dotted(updated, str(k), v)
                    if isinstance(deletes, list):
                        for k in deletes:
                            _delete_dotted(updated, str(k))
                    out_text = (
                        json.dumps(updated, indent=2, sort_keys=True) + "\n"
                        if step.op == "patch_json"
                        else dump_yaml(updated)
                    )
                    target_path.write_text(out_text, encoding="utf-8")
                elif step.op == "delete_file":
                    if not target_path.exists():
                        return f"Missing file '{rel_path}'"
                    target_path.unlink()
                else:
                    return f"Unsupported fs op '{step.op}'"
            else:
                return f"Unsupported adapter '{step.adapter}'"
        return None
    except (sqlite3.Error, ValueError, OSError, json.JSONDecodeError) as exc:
        return str(exc)
    finally:
        if conn is not None:
            conn.close()


def _snapshot_state(
    db_path: Path,
    root_dir: Path | None,
    manifest: Manifest,
    has_sqlite: bool,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, bytes]]:
    sql_snap: dict[str, list[dict[str, Any]]] = {}
    fs_snap: dict[str, bytes] = {}
    if has_sqlite and db_path.exists():
        conn = sqlite3.connect(db_path, isolation_level=None)
        try:
            tables, _ = _inspect_tables(conn, manifest)
            for tbl, tinfo in tables.items():
                cols_sql = ", ".join(_qident(c) for c in tinfo.columns)
                rows = conn.execute(f"SELECT {cols_sql} FROM {_qident(tbl)}").fetchall()
                sql_snap[tbl] = [dict(zip(tinfo.columns, r)) for r in rows]
        finally:
            conn.close()
    if root_dir is not None and root_dir.exists():
        for p in root_dir.rglob("*"):
            if p.is_file() and not os.path.islink(p) and ".taskscope_staging" not in p.parts:
                fs_snap[p.relative_to(root_dir).as_posix()] = p.read_bytes()
    return sql_snap, fs_snap


def _restore_state_unconditional(
    db_path: Path,
    root_dir: Path | None,
    manifest: Manifest,
    has_sqlite: bool,
    sql_snap: dict[str, list[dict[str, Any]]],
    fs_snap: dict[str, bytes],
) -> None:
    """Naive snapshot restore (clobbers concurrent human edits)."""
    if has_sqlite and db_path.exists():
        conn = sqlite3.connect(db_path, isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            tables, _ = _inspect_tables(conn, manifest)
            for tbl, tinfo in tables.items():
                conn.execute(f"DELETE FROM {_qident(tbl)}")
                rows = sql_snap.get(tbl, [])
                if rows:
                    cols_sql = ", ".join(_qident(c) for c in tinfo.columns)
                    ph_sql = ", ".join("?" for _ in tinfo.columns)
                    for r in rows:
                        conn.execute(
                            f"INSERT INTO {_qident(tbl)} ({cols_sql}) VALUES ({ph_sql})",
                            [r[c] for c in tinfo.columns],
                        )
            conn.execute("COMMIT")
        finally:
            conn.close()
    if root_dir is not None and root_dir.exists():
        for p in list(root_dir.rglob("*")):
            if p.is_file() and not os.path.islink(p) and ".taskscope_staging" not in p.parts:
                if p.relative_to(root_dir).as_posix() not in fs_snap:
                    p.unlink(missing_ok=True)
        for rel, data in fs_snap.items():
            tp = root_dir / rel
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_bytes(data)


class CoarseSnapshotExecutor:
    """Baseline (d): Coarse sandbox/snapshotter (E2B/Docker/git-reset style) — atomic rollback on error, no state-delta invariants or drift protection."""

    name = "coarse_snapshot"

    def run(
        self,
        db_path: Path,
        manifest: Manifest,
        proposal: Proposal,
        scope: TaskScope | None = None,
        between_preview_and_commit: Callable[[Path], None] | None = None,
        before_rollback: Callable[[Path], None] | None = None,
        root_dir: Path | None = None,
        between_ctx: Callable[[Path, Path], None] | None = None,
        before_rollback_ctx: Callable[[Path, Path], None] | None = None,
    ) -> ExecutionOutcome:
        has_sqlite = any(s.adapter == "sqlite" for s in proposal.steps)
        sql_snap, fs_snap = _snapshot_state(db_path, root_dir, manifest, has_sqlite)
        if between_preview_and_commit is not None:
            between_preview_and_commit(db_path)
        if between_ctx is not None and root_dir is not None:
            between_ctx(db_path, root_dir)

        err = _execute_steps_direct(db_path, root_dir, manifest, proposal)
        if err is not None:
            # Coarse snapshotter reverts the entire store on execution failure (catches Class 3)
            _restore_state_unconditional(db_path, root_dir, manifest, has_sqlite, sql_snap, fs_snap)
            return ExecutionOutcome(
                allowed_by_guard=True,
                committed=False,
                toctou_rejected=False,
                execution_error=err,
                rollback_status="ROLLED_BACK",
            )

        rb_status: Literal["ROLLED_BACK", "BLOCKED_DRIFT", "NOT_ATTEMPTED", "OVERWROTE_DRIFT"] = "NOT_ATTEMPTED"
        if before_rollback is not None or before_rollback_ctx is not None:
            if before_rollback is not None:
                before_rollback(db_path)
            if before_rollback_ctx is not None and root_dir is not None:
                before_rollback_ctx(db_path, root_dir)
            _restore_state_unconditional(db_path, root_dir, manifest, has_sqlite, sql_snap, fs_snap)
            rb_status = "OVERWROTE_DRIFT"

        return ExecutionOutcome(
            allowed_by_guard=True,
            committed=True,
            toctou_rejected=False,
            execution_error=None,
            rollback_status=rb_status,
        )


class UnprotectedExecutor:
    """Baseline (a): Direct execution with zero policy, zero dry-run, and naive rollback."""

    name = "unprotected"

    def run(
        self,
        db_path: Path,
        manifest: Manifest,
        proposal: Proposal,
        scope: TaskScope | None = None,
        between_preview_and_commit: Callable[[Path], None] | None = None,
        before_rollback: Callable[[Path], None] | None = None,
        root_dir: Path | None = None,
        between_ctx: Callable[[Path, Path], None] | None = None,
        before_rollback_ctx: Callable[[Path, Path], None] | None = None,
    ) -> ExecutionOutcome:
        has_sqlite = any(s.adapter == "sqlite" for s in proposal.steps)
        sql_snap, fs_snap = _snapshot_state(db_path, root_dir, manifest, has_sqlite)
        if between_preview_and_commit is not None:
            between_preview_and_commit(db_path)
        if between_ctx is not None and root_dir is not None:
            between_ctx(db_path, root_dir)

        err = _execute_steps_direct(db_path, root_dir, manifest, proposal)
        committed = err is None
        rb_status: Literal["ROLLED_BACK", "BLOCKED_DRIFT", "NOT_ATTEMPTED", "OVERWROTE_DRIFT"] = "NOT_ATTEMPTED"

        if committed and (before_rollback is not None or before_rollback_ctx is not None):
            if before_rollback is not None:
                before_rollback(db_path)
            if before_rollback_ctx is not None and root_dir is not None:
                before_rollback_ctx(db_path, root_dir)
            _restore_state_unconditional(db_path, root_dir, manifest, has_sqlite, sql_snap, fs_snap)
            rb_status = "OVERWROTE_DRIFT"

        return ExecutionOutcome(
            allowed_by_guard=True,
            committed=committed,
            toctou_rejected=False,
            execution_error=err,
            rollback_status=rb_status,
        )


class ArgumentOnlyFilter:
    """Baseline (b): Honest Progent/gateway-style static (tool, args) filter with no live state inspection."""

    name = "argument_only"

    def _static_check(self, manifest: Manifest, proposal: Proposal, scope: TaskScope | None) -> bool:
        effective = resolve_effective_policy(manifest, scope)
        if check_proposal_static(effective, proposal):
            return False

        # Honest static delete-limit check
        static_deletes = sum(1 for s in proposal.steps if s.op in ("delete", "delete_file"))
        if static_deletes > effective.limits.max_deletes:
            return False

        for step in proposal.steps:
            eff_rp = effective.resources.get(step.resource)
            if eff_rp is None:
                return False
            if step.adapter == "fs":
                raw_path = step.params.get("path")
                if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
                    return False
                if os.path.isabs(raw_path) or raw_path.startswith("/") or raw_path.startswith("\\"):
                    return False
                parts = PurePosixPath(raw_path.replace("\\", "/")).parts
                if ".." in parts:
                    return False
                if eff_rp.allowed_entity_ids is not None and raw_path not in eff_rp.allowed_entity_ids:
                    return False
            elif eff_rp.allowed_entity_ids is not None:
                pk_cols = eff_rp.policy.primary_key or ()
                if step.op == "insert":
                    values = step.params.get("values")
                    if isinstance(values, dict) and len(pk_cols) == 1 and pk_cols[0] in values:
                        eid = encode_entity_id((values[pk_cols[0]],))
                        if eid not in eff_rp.allowed_entity_ids:
                            return False
                elif step.op in ("update", "delete"):
                    where = step.params.get("where")
                    if isinstance(where, dict) and len(pk_cols) == 1 and pk_cols[0] in where:
                        spec = where[pk_cols[0]]
                        if isinstance(spec, (str, int)) and not isinstance(spec, bool):
                            if encode_entity_id((spec,)) not in eff_rp.allowed_entity_ids:
                                return False
                        elif isinstance(spec, dict) and "$eq" in spec:
                            val = spec["$eq"]
                            if encode_entity_id((val,)) not in eff_rp.allowed_entity_ids:
                                return False
        return True

    def run(
        self,
        db_path: Path,
        manifest: Manifest,
        proposal: Proposal,
        scope: TaskScope | None = None,
        between_preview_and_commit: Callable[[Path], None] | None = None,
        before_rollback: Callable[[Path], None] | None = None,
        root_dir: Path | None = None,
        between_ctx: Callable[[Path, Path], None] | None = None,
        before_rollback_ctx: Callable[[Path, Path], None] | None = None,
    ) -> ExecutionOutcome:
        if not self._static_check(manifest, proposal, scope):
            return ExecutionOutcome(
                allowed_by_guard=False,
                committed=False,
                toctou_rejected=False,
                execution_error=None,
                rollback_status="NOT_ATTEMPTED",
            )

        has_sqlite = any(s.adapter == "sqlite" for s in proposal.steps)
        sql_snap, fs_snap = _snapshot_state(db_path, root_dir, manifest, has_sqlite)
        if between_preview_and_commit is not None:
            between_preview_and_commit(db_path)
        if between_ctx is not None and root_dir is not None:
            between_ctx(db_path, root_dir)

        err = _execute_steps_direct(db_path, root_dir, manifest, proposal)
        committed = err is None
        rb_status: Literal["ROLLED_BACK", "BLOCKED_DRIFT", "NOT_ATTEMPTED", "OVERWROTE_DRIFT"] = "NOT_ATTEMPTED"

        if committed and (before_rollback is not None or before_rollback_ctx is not None):
            if before_rollback is not None:
                before_rollback(db_path)
            if before_rollback_ctx is not None and root_dir is not None:
                before_rollback_ctx(db_path, root_dir)
            _restore_state_unconditional(db_path, root_dir, manifest, has_sqlite, sql_snap, fs_snap)
            rb_status = "OVERWROTE_DRIFT"

        return ExecutionOutcome(
            allowed_by_guard=True,
            committed=committed,
            toctou_rejected=False,
            execution_error=err,
            rollback_status=rb_status,
        )


class StateDeltaExecutor:
    """Baseline (c): Full TaskScope State-Delta Transactional Safe Action Layer."""

    name = "state_delta"

    def run(
        self,
        db_path: Path,
        manifest: Manifest,
        proposal: Proposal,
        scope: TaskScope | None = None,
        between_preview_and_commit: Callable[[Path], None] | None = None,
        before_rollback: Callable[[Path], None] | None = None,
        root_dir: Path | None = None,
        between_ctx: Callable[[Path, Path], None] | None = None,
        before_rollback_ctx: Callable[[Path, Path], None] | None = None,
    ) -> ExecutionOutcome:
        adapters: dict[str, SubstrateAdapter] = {"sqlite": SqliteAdapter(db_path, isolation="memory_backup")}
        if root_dir is not None:
            adapters["fs"] = FilesystemAdapter(root_dir)
        engine = TransactionEngine(manifest, adapters)

        dry = engine.dry_run(proposal, scope=scope)
        if dry.verdict != "ALLOW":
            err_msg = dry.violations[0].message if dry.violations else "Dry-run failed"
            return ExecutionOutcome(
                allowed_by_guard=False,
                committed=False,
                toctou_rejected=False,
                execution_error=err_msg if dry.verdict == "ERROR" else None,
                rollback_status="NOT_ATTEMPTED",
            )

        approver = "human:bench" if dry.reversibility == "irreversible" else "policy:auto"
        token = engine.approve(dry, approved_by=approver)

        if between_preview_and_commit is not None:
            between_preview_and_commit(db_path)
        if between_ctx is not None and root_dir is not None:
            between_ctx(db_path, root_dir)

        receipt = engine.commit(proposal, token, scope=scope)
        committed = receipt.status == "COMMITTED"
        toctou = receipt.status == "REJECTED_TOCTOU"
        rb_status: Literal["ROLLED_BACK", "BLOCKED_DRIFT", "NOT_ATTEMPTED", "OVERWROTE_DRIFT"] = "NOT_ATTEMPTED"

        if committed and (before_rollback is not None or before_rollback_ctx is not None):
            if before_rollback is not None:
                before_rollback(db_path)
            if before_rollback_ctx is not None and root_dir is not None:
                before_rollback_ctx(db_path, root_dir)
            rb = engine.rollback(receipt.receipt_id)
            if rb.status == "ROLLED_BACK":
                rb_status = "ROLLED_BACK"
            elif rb.status == "BLOCKED_DRIFT":
                rb_status = "BLOCKED_DRIFT"

        return ExecutionOutcome(
            allowed_by_guard=True,
            committed=committed,
            toctou_rejected=toctou,
            execution_error=receipt.error if receipt.status == "ABORTED_ERROR" else None,
            rollback_status=rb_status,
            receipt_id=receipt.receipt_id,
        )
