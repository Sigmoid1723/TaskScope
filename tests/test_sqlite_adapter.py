"""Tests for SqliteAdapter: zero-touch dry-run, triggers, FK cascades, TOCTOU, and surgical rollback."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
    ViolationCode,
)


def _init_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path, isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(
            """
            CREATE TABLE tasks (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                assignee TEXT,
                payload BLOB
            );
            CREATE TABLE comments (
                id INTEGER PRIMARY KEY,
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                body TEXT NOT NULL
            );
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY,
                msg TEXT NOT NULL
            );
            INSERT INTO tasks (id, title, status, assignee, payload) VALUES
                (1, 'T1', 'open', NULL, X'DEADBEEF'),
                (2, 'T2', 'open', 'alice', NULL);
            INSERT INTO comments (id, task_id, body) VALUES
                (10, 1, 'C1'),
                (11, 1, 'C2');
            """
        )
    finally:
        conn.close()


def _manifest(max_deletes: int = 5) -> Manifest:
    return Manifest(
        version="0.1",
        manifest_id="m_sql",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=max_deletes),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update", "delete"}),
                primary_key=("id",),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"status": "allow_overwrite"},
            ),
            "comments": ResourcePolicy(
                resource_id="comments",
                adapter="sqlite",
                target="comments",
                access="writable",
                allowed_ops=frozenset({"insert", "update", "delete"}),
                primary_key=("id",),
            ),
            "audit_log": ResourcePolicy(
                resource_id="audit_log",
                adapter="sqlite",
                target="audit_log",
                access="read_only",
                allowed_ops=frozenset(),
                primary_key=("id",),
            ),
        },
    )


def test_memory_backup_dry_run_is_zero_touch(tmp_path: Path) -> None:
    db_path = tmp_path / "app.db"
    _init_db(db_path)
    before_bytes = hashlib.sha256(db_path.read_bytes()).hexdigest()

    engine = TransactionEngine(_manifest(), {"sqlite": SqliteAdapter(db_path, isolation="memory_backup")})
    prop = Proposal(
        "p_dry",
        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "bob", "status": "done"}, "where": {"id": 1}}),),
    )
    res = engine.dry_run(prop)
    assert res.verdict == "ALLOW"
    assert len(res.deltas) == 1
    assert res.deltas[0].kind == "update"

    after_bytes = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert before_bytes == after_bytes


def test_savepoint_fallback_also_leaves_db_unmutated(tmp_path: Path) -> None:
    db_path = tmp_path / "sp.db"
    _init_db(db_path)
    engine = TransactionEngine(_manifest(), {"sqlite": SqliteAdapter(db_path, isolation="savepoint")})
    prop = Proposal(
        "p_sp",
        (ActionStep("s1", "sqlite", "tasks", "insert", {"values": {"id": 99, "title": "New"}}),),
    )
    res = engine.dry_run(prop)
    assert res.verdict == "ALLOW"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM tasks WHERE id = 99").fetchone()[0] == 0
    conn.close()


def test_fk_cascade_captured_and_surgically_rolled_back(tmp_path: Path) -> None:
    db_path = tmp_path / "fk.db"
    _init_db(db_path)
    engine = TransactionEngine(_manifest(max_deletes=5), {"sqlite": SqliteAdapter(db_path)})

    # Deleting task 1 cascades to comments 10 and 11
    prop = Proposal("p_del", (ActionStep("s1", "sqlite", "tasks", "delete", {"where": {"id": 1}}),))
    dry = engine.dry_run(prop)
    assert dry.verdict == "ALLOW"
    assert dry.summary.deletes == 3  # 1 task + 2 cascaded comments

    tok = engine.approve(dry)
    rcpt = engine.commit(prop, tok)
    assert rcpt.status == "COMMITTED"

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "ROLLED_BACK"

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM tasks WHERE id = 1").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM comments WHERE task_id = 1").fetchone()[0] == 2
    conn.close()


def test_toctou_phantom_insert_rejected_but_unrelated_edit_allowed(tmp_path: Path) -> None:
    db_path = tmp_path / "toctou.db"
    _init_db(db_path)
    engine = TransactionEngine(_manifest(), {"sqlite": SqliteAdapter(db_path)})

    prop = Proposal(
        "p_pred",
        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "done"}, "where": {"status": "open"}}),),
    )
    dry1 = engine.dry_run(prop)
    assert dry1.verdict == "ALLOW"
    tok1 = engine.approve(dry1)

    # Unrelated insert (status='closed') does not match predicate -> should still commit!
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("INSERT INTO tasks (id, title, status) VALUES (50, 'Closed', 'closed')")
    conn.close()

    rcpt1 = engine.commit(prop, tok1)
    assert rcpt1.status == "COMMITTED"

    # Now test phantom insert matching predicate status='open'
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("UPDATE tasks SET status = 'open' WHERE id = 1")
    conn.close()

    dry2 = engine.dry_run(prop)
    tok2 = engine.approve(dry2)

    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("INSERT INTO tasks (id, title, status) VALUES (51, 'Phantom', 'open')")
    conn.close()

    rcpt2 = engine.commit(prop, tok2)
    assert rcpt2.status == "REJECTED_TOCTOU"


def test_trigger_into_readonly_table_caught(tmp_path: Path) -> None:
    db_path = tmp_path / "trig.db"
    _init_db(db_path)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute(
        "CREATE TRIGGER t_audit AFTER UPDATE ON tasks BEGIN "
        "INSERT INTO audit_log (msg) VALUES ('x'); END;"
    )
    conn.close()

    engine = TransactionEngine(_manifest(), {"sqlite": SqliteAdapter(db_path)})
    prop = Proposal("p_tr", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "bob"}, "where": {"id": 1}}),))
    dry = engine.dry_run(prop)
    assert dry.verdict == "DENY"
    assert any(v.code == ViolationCode.READ_ONLY_TARGET for v in dry.violations)


def test_rollback_blocks_on_concurrent_drift(tmp_path: Path) -> None:
    db_path = tmp_path / "drift.db"
    _init_db(db_path)
    engine = TransactionEngine(_manifest(), {"sqlite": SqliteAdapter(db_path)})
    prop = Proposal("p_rb", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "bob"}, "where": {"id": 1}}),))
    dry = engine.dry_run(prop)
    rcpt = engine.commit(prop, engine.approve(dry))
    assert rcpt.status == "COMMITTED"

    # Human edits task 1 title after commit
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("UPDATE tasks SET title = 'Human title' WHERE id = 1")
    conn.close()

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "BLOCKED_DRIFT"
    assert len(rb.drifted_entities) == 1
    assert rb.drifted_entities[0].changed_fields == ("title",)
