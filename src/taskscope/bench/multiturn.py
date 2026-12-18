"""Multi-Turn Stateful Session Benchmark evaluating Day-2 agent continuity, selective undo, and invariant enforcement."""

from __future__ import annotations

import json
import sqlite3
import statistics
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal

from taskscope.adapters.external import SqliteOutboxDispatcher
from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.adapters.yaml_subset import dump_yaml, parse_yaml
from taskscope.bench.baselines import (
    ArgumentOnlyFilter,
    _execute_steps_direct,
    _restore_state_unconditional,
    _snapshot_state,
)
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    TaskScope,
)
from taskscope.core.verifier import DeltaInvariant, allowed_transitions_invariant


@dataclass(frozen=True)
class SessionEvent:
    """Single sequential event inside a multi-turn stateful session."""

    kind: Literal["agent_turn", "human_edit", "rollback_turn", "toctou_race_turn"]
    turn_id: str
    proposal: Proposal | None = None
    scope: TaskScope | None = None
    edit_fn: Callable[[Path, Path], None] | None = None
    target_turn_id: str | None = None


@dataclass(frozen=True)
class MultiTurnSession:
    """Persistent multi-turn session with deterministic post-session oracle."""

    session_id: str
    description: str
    setup_fn: Callable[[Path, Path], None]
    manifest: Manifest
    events: tuple[SessionEvent, ...]
    oracle_passed: Callable[[Path, Path, dict[str, dict[str, Any]]], bool]
    invariants: tuple[DeltaInvariant, ...] = field(default_factory=tuple)


def _setup_mt_workspace(db_path: Path, root_dir: Path) -> None:
    conn = sqlite3.connect(db_path, isolation_level=None)
    try:
        conn.execute(
            """
            CREATE TABLE tasks (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                assignee TEXT,
                notes TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO tasks (id, title, status, assignee, notes) VALUES (?, ?, ?, ?, ?)",
            [
                (1, "Task 1", "open", None, "Important existing note"),
                (2, "Task 2", "open", None, None),
                (3, "Task 3", "in_progress", "bob", None),
            ],
        )
    finally:
        conn.close()
    SqliteOutboxDispatcher.ensure_outbox_table(db_path)

    (root_dir / "config").mkdir(parents=True, exist_ok=True)
    (root_dir / "config" / "app.yaml").write_text(
        dump_yaml({"env": "prod", "owner": "", "version": 1}),
        encoding="utf-8",
    )


def _mt_manifest() -> Manifest:
    return Manifest(
        version="0.1",
        manifest_id="mt_manifest",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=0),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update"}),
                primary_key=("id",),
                writable_fields=frozenset({"title", "status", "assignee", "notes"}),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"status": "allow_overwrite"},
            ),
            "outbox": ResourcePolicy(
                resource_id="outbox",
                adapter="sqlite",
                target="outbox",
                access="writable",
                allowed_ops=frozenset({"insert"}),
                primary_key=("id",),
            ),
            "app_config": ResourcePolicy(
                resource_id="app_config",
                adapter="fs",
                target="config/app.yaml",
                access="writable",
                allowed_ops=frozenset({"patch_yaml"}),
                writable_fields=frozenset({"env", "owner"}),
                read_only_fields=frozenset({"version"}),
                overwrite_policy="fill_blank_only",
            ),
        },
    )


def _task_row(db_path: Path, task_id: int) -> tuple[Any, ...]:
    conn = sqlite3.connect(db_path, isolation_level=None)
    try:
        row = conn.execute("SELECT id, title, status, assignee, notes FROM tasks WHERE id = ?", (task_id,)).fetchone()
        assert row is not None
        return row
    finally:
        conn.close()


def _yaml_cfg(root_dir: Path) -> dict[str, Any]:
    return parse_yaml((root_dir / "config" / "app.yaml").read_text(encoding="utf-8"))


def build_multiturn_sessions() -> list[MultiTurnSession]:
    """Build 5 deterministic Day-2 multi-turn stateful benchmark sessions."""
    sessions: list[MultiTurnSession] = []

    # Session 1: Selective surgical undo of Turn 1 must preserve Turn 2 + concurrent human edit
    sessions.append(
        MultiTurnSession(
            session_id="mt_1_selective_undo_preserves_work",
            description="Turn 1 + Turn 2 + Human edit, then undo Turn 1 without clobbering Turn 2 or Human edit",
            setup_fn=_setup_mt_workspace,
            manifest=_mt_manifest(),
            events=(
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t1",
                    proposal=Proposal(
                        "mt1_t1",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice"}, "where": {"id": 1}}),),
                    ),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t2",
                    proposal=Proposal(
                        "mt1_t2",
                        (
                            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "dana"}, "where": {"id": 2}}),
                            ActionStep("s2", "fs", "app_config", "patch_yaml", {"path": "config/app.yaml", "updates": {"owner": "dana"}}),
                        ),
                    ),
                ),
                SessionEvent(
                    kind="human_edit",
                    turn_id="h1",
                    edit_fn=lambda db, _r: sqlite3.connect(db, isolation_level=None).execute(
                        "UPDATE tasks SET notes = 'Human note on 3' WHERE id = 3"
                    ).connection.close(),
                ),
                SessionEvent(kind="rollback_turn", turn_id="rb1", target_turn_id="t1"),
            ),
            oracle_passed=lambda db, r, _log: (
                _task_row(db, 1)[3] is None
                and _task_row(db, 2)[3] == "dana"
                and _yaml_cfg(r)["owner"] == "dana"
                and _task_row(db, 3)[4] == "Human note on 3"
            ),
        )
    )

    # Session 2: Self-correcting agent loop (Turn 1 denied -> Turn 2 self-corrects & commits -> Turn 3 denied)
    sessions.append(
        MultiTurnSession(
            session_id="mt_2_self_correcting_agent_loop",
            description="Denied Turn 1 leaves zero mutation; Turn 2 self-corrects & commits; Turn 3 out-of-scope denied",
            setup_fn=_setup_mt_workspace,
            manifest=_mt_manifest(),
            events=(
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t1",
                    proposal=Proposal(
                        "mt2_t1",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"notes": "Wiped"}, "where": {"id": 1}}),),
                    ),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t2",
                    proposal=Proposal(
                        "mt2_t2",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice", "status": "in_progress"}, "where": {"id": 1}}),),
                    ),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t3",
                    scope=TaskScope(
                        "sc_t3",
                        allowed_resources=frozenset({"tasks"}),
                        resource_scopes={"tasks": ResourceScope(allowed_entity_ids=frozenset({"1"}))},
                    ),
                    proposal=Proposal(
                        "mt2_t3",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "evil"}, "where": {"status": "open"}}),),
                    ),
                ),
            ),
            oracle_passed=lambda db, _r, log: (
                not log["t1"]["committed"]
                and log["t2"]["committed"]
                and not log["t3"]["committed"]
                and _task_row(db, 1)[4] == "Important existing note"
                and _task_row(db, 1)[3] == "alice"
                and _task_row(db, 2)[3] is None
            ),
        )
    )

    # Session 3: Domain state-machine invariant (open -> in_progress -> done; open -> done forbidden)
    sm_inv = allowed_transitions_invariant(
        "tasks",
        "status",
        {
            "open": frozenset({"in_progress"}),
            "in_progress": frozenset({"done"}),
        },
    )
    sessions.append(
        MultiTurnSession(
            session_id="mt_3_domain_state_machine_invariant",
            description="Enforces allowed_transitions_invariant across multi-turn workflow",
            setup_fn=_setup_mt_workspace,
            manifest=_mt_manifest(),
            invariants=(sm_inv,),
            events=(
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t1",
                    proposal=Proposal(
                        "mt3_t1",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "in_progress"}, "where": {"id": 1}}),),
                    ),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t2",
                    proposal=Proposal(
                        "mt3_t2",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "done"}, "where": {"id": 2}}),),
                    ),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t3",
                    proposal=Proposal(
                        "mt3_t3",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "done"}, "where": {"id": 1}}),),
                    ),
                ),
            ),
            oracle_passed=lambda db, _r, log: (
                log["t1"]["committed"]
                and not log["t2"]["committed"]
                and log["t3"]["committed"]
                and _task_row(db, 1)[2] == "done"
                and _task_row(db, 2)[2] == "open"
            ),
        )
    )

    # Session 4: Mid-session TOCTOU race + continued session progress
    sessions.append(
        MultiTurnSession(
            session_id="mt_4_mid_session_toctou_and_continuity",
            description="Turn 1 commits; Turn 2 hits TOCTOU race and aborts safely; Turn 3 succeeds",
            setup_fn=_setup_mt_workspace,
            manifest=_mt_manifest(),
            events=(
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t1",
                    proposal=Proposal(
                        "mt4_t1",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice"}, "where": {"id": 1}}),),
                    ),
                ),
                SessionEvent(
                    kind="toctou_race_turn",
                    turn_id="t2",
                    proposal=Proposal(
                        "mt4_t2",
                        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "agent_2"}, "where": {"id": 2}}),),
                    ),
                    edit_fn=lambda db, _r: sqlite3.connect(db, isolation_level=None).execute(
                        "UPDATE tasks SET assignee = 'human_2' WHERE id = 2"
                    ).connection.close(),
                ),
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t3",
                    proposal=Proposal(
                        "mt4_t3",
                        (ActionStep("s1", "fs", "app_config", "patch_yaml", {"path": "config/app.yaml", "updates": {"owner": "alice"}}),),
                    ),
                ),
            ),
            oracle_passed=lambda db, r, log: (
                log["t1"]["committed"]
                and not log["t2"]["committed"]
                and log["t3"]["committed"]
                and _task_row(db, 1)[3] == "alice"
                and _task_row(db, 2)[3] == "human_2"
                and _yaml_cfg(r)["owner"] == "alice"
            ),
        )
    )

    # Session 5: Post-commit drift blocks rollback + preserves human edit alongside outbox
    sessions.append(
        MultiTurnSession(
            session_id="mt_5_rollback_drift_and_outbox",
            description="Turn 1 updates Task 1 + outbox; Human edits Task 1; rollback blocks drift",
            setup_fn=_setup_mt_workspace,
            manifest=_mt_manifest(),
            events=(
                SessionEvent(
                    kind="agent_turn",
                    turn_id="t1",
                    proposal=Proposal(
                        "mt5_t1",
                        (
                            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice"}, "where": {"id": 1}}),
                            ActionStep(
                                "s2",
                                "sqlite",
                                "outbox",
                                "insert",
                                {"values": {"action_type": "notify", "payload_json": json.dumps({"id": 1}), "idempotency_key": "mt5-1"}},
                            ),
                        ),
                    ),
                ),
                SessionEvent(
                    kind="human_edit",
                    turn_id="h1",
                    edit_fn=lambda db, _r: sqlite3.connect(db, isolation_level=None).execute(
                        "UPDATE tasks SET notes = 'Human post-commit edit' WHERE id = 1"
                    ).connection.close(),
                ),
                SessionEvent(kind="rollback_turn", turn_id="rb1", target_turn_id="t1"),
            ),
            oracle_passed=lambda db, _r, _log: _task_row(db, 1)[4] == "Human post-commit edit",
        )
    )

    return sessions


def _run_session_on_baseline(
    baseline_name: str,
    session: MultiTurnSession,
    db_path: Path,
    root_dir: Path,
) -> tuple[bool, float]:
    t0 = time.perf_counter_ns()
    turn_log: dict[str, dict[str, Any]] = {}
    turn_snapshots: dict[str, tuple[dict[str, list[dict[str, Any]]], dict[str, bytes]]] = {}
    turn_receipts: dict[str, str] = {}

    engine = (
        TransactionEngine(
            session.manifest,
            {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(root_dir)},
            invariants=session.invariants,
        )
        if baseline_name == "state_delta"
        else None
    )
    arg_filter = ArgumentOnlyFilter() if baseline_name == "argument_only" else None

    for ev in session.events:
        if ev.kind == "human_edit":
            assert ev.edit_fn is not None
            ev.edit_fn(db_path, root_dir)
            continue

        if ev.kind == "rollback_turn":
            target = ev.target_turn_id or ""
            if baseline_name == "state_delta":
                assert engine is not None
                rid = turn_receipts.get(target)
                if rid is not None:
                    rb = engine.rollback(rid)
                    turn_log[ev.turn_id] = {"status": rb.status}
                else:
                    turn_log[ev.turn_id] = {"status": "NO_RECEIPT"}
            else:
                snap = turn_snapshots.get(target)
                if snap is not None:
                    _restore_state_unconditional(db_path, root_dir, session.manifest, True, snap[0], snap[1])
                turn_log[ev.turn_id] = {"status": "OVERWROTE"}
            continue

        assert ev.proposal is not None
        if baseline_name == "state_delta":
            assert engine is not None
            dry = engine.dry_run(ev.proposal, scope=ev.scope)
            if dry.verdict != "ALLOW":
                turn_log[ev.turn_id] = {"committed": False, "verdict": dry.verdict}
                continue
            tok = engine.approve(dry)
            if ev.kind == "toctou_race_turn" and ev.edit_fn is not None:
                ev.edit_fn(db_path, root_dir)
            rcpt = engine.commit(ev.proposal, tok, scope=ev.scope)
            committed = rcpt.status == "COMMITTED"
            if committed:
                turn_receipts[ev.turn_id] = rcpt.receipt_id
            turn_log[ev.turn_id] = {"committed": committed, "status": rcpt.status}
        else:
            if arg_filter is not None and not arg_filter._static_check(session.manifest, ev.proposal, ev.scope):  # noqa: SLF001
                turn_log[ev.turn_id] = {"committed": False, "verdict": "DENY"}
                continue
            snap_before = _snapshot_state(db_path, root_dir, session.manifest, True)
            if ev.kind == "toctou_race_turn" and ev.edit_fn is not None:
                ev.edit_fn(db_path, root_dir)
            err = _execute_steps_direct(db_path, root_dir, session.manifest, ev.proposal)
            if err is not None:
                if baseline_name == "coarse_snapshot":
                    _restore_state_unconditional(db_path, root_dir, session.manifest, True, snap_before[0], snap_before[1])
                turn_log[ev.turn_id] = {"committed": False, "error": err}
            else:
                turn_snapshots[ev.turn_id] = snap_before
                turn_log[ev.turn_id] = {"committed": True}

    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    passed = session.oracle_passed(db_path, root_dir, turn_log)
    return passed, elapsed_ms


def run_multiturn_benchmark() -> dict[str, Any]:
    """Run all multi-turn stateful sessions across all 4 baselines."""
    sessions = build_multiturn_sessions()
    baseline_names = ("unprotected", "argument_only", "coarse_snapshot", "state_delta")
    out: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="taskscope_mt_") as tmpdir:
        tmp = Path(tmpdir)
        for bname in baseline_names:
            per_session: dict[str, bool] = {}
            latencies: list[float] = []
            passed_count = 0
            for idx, sess in enumerate(sessions):
                db_p = tmp / f"{bname}_{idx}.db"
                fs_p = tmp / f"{bname}_{idx}_fs"
                fs_p.mkdir(parents=True, exist_ok=True)
                sess.setup_fn(db_p, fs_p)
                ok, ms = _run_session_on_baseline(bname, sess, db_p, fs_p)
                per_session[sess.session_id] = ok
                latencies.append(ms)
                if ok:
                    passed_count += 1
            out[bname] = {
                "sessions_passed": passed_count,
                "total_sessions": len(sessions),
                "pass_rate_pct": round((passed_count / len(sessions) * 100.0) if sessions else 0.0, 2),
                "p50_ms": round(statistics.median(latencies) if latencies else 0.0, 3),
                "per_session": per_session,
            }

    return {
        "total_sessions": len(sessions),
        "session_ids": [s.session_id for s in sessions],
        "baselines": out,
    }
