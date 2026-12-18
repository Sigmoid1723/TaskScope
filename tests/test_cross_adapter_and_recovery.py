"""Tests for Cross-Adapter (SQLite + FS) atomic commit, drift-checked rollback, and WAL crash recovery."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.coordinator import SimulatedCrashError
from taskscope.core.engine import TransactionEngine
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
)


def _setup_both(tmp_path: Path) -> tuple[Path, Path, Path, Manifest]:
    db_path = tmp_path / "app.db"
    fs_root = tmp_path / "workspace"
    receipt_log = tmp_path / "host_receipts.jsonl"

    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT NOT NULL, assignee TEXT, payload BLOB)")
    conn.execute("INSERT INTO tasks (id, title, assignee, payload) VALUES (1, 'Task 1', NULL, X'CAFEBABE')")
    conn.close()

    (fs_root / "config").mkdir(parents=True)
    (fs_root / "config" / "app.json").write_text('{"owner": "", "env": "prod"}\n', encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_cross",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=0),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update"}),
                primary_key=("id",),
                overwrite_policy="fill_blank_only",
            ),
            "app_config": ResourcePolicy(
                resource_id="app_config",
                adapter="fs",
                target="config/app.json",
                access="writable",
                allowed_ops=frozenset({"patch_json", "write_file"}),
                overwrite_policy="fill_blank_only",
            ),
        },
    )
    return db_path, fs_root, receipt_log, manifest


def test_cross_adapter_commit_and_clean_rollback_with_blob_reload(tmp_path: Path) -> None:
    db_path, fs_root, receipt_log, manifest = _setup_both(tmp_path)
    orig_json = (fs_root / "config" / "app.json").read_bytes()

    store = JsonlReceiptStore(receipt_log)
    engine = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=store,
    )

    prop = Proposal(
        "p_cross",
        (
            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice"}, "where": {"id": 1}}),
            ActionStep("s2", "fs", "app_config", "patch_json", {"path": "config/app.json", "updates": {"owner": "alice"}}),
        ),
    )
    dry = engine.dry_run(prop)
    assert dry.verdict == "ALLOW"
    assert len(dry.adapter_diff_hashes) == 2

    rcpt = engine.commit(prop, engine.approve(dry))
    assert rcpt.status == "COMMITTED"

    # Reload from disk into a fresh engine to verify binary/receipt persistence
    reloaded_store = JsonlReceiptStore(receipt_log)
    engine2 = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=reloaded_store,
    )
    rb = engine2.rollback(rcpt.receipt_id)
    assert rb.status == "ROLLED_BACK"
    assert (fs_root / "config" / "app.json").read_bytes() == orig_json
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()


def test_cross_adapter_rollback_drift_blocks_both_stores(tmp_path: Path) -> None:
    db_path, fs_root, receipt_log, manifest = _setup_both(tmp_path)
    engine = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    prop = Proposal(
        "p_drift",
        (
            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "bob"}, "where": {"id": 1}}),
            ActionStep("s2", "fs", "app_config", "patch_json", {"path": "config/app.json", "updates": {"owner": "bob"}}),
        ),
    )
    rcpt = engine.commit(prop, engine.approve(engine.dry_run(prop)))
    assert rcpt.status == "COMMITTED"

    # Human edits FS file after commit
    doc = json.loads((fs_root / "config" / "app.json").read_text())
    doc["env"] = "human_override"
    (fs_root / "config" / "app.json").write_text(json.dumps(doc), encoding="utf-8")

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "BLOCKED_DRIFT"
    # SQLite must NOT be rolled back when FS drifted!
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] == "bob"
    conn.close()


def test_crash_recovery_rolls_forward_after_sqlite_commit(tmp_path: Path) -> None:
    db_path, fs_root, receipt_log, manifest = _setup_both(tmp_path)
    engine = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    prop = Proposal(
        "p_crash",
        (
            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "carol"}, "where": {"id": 1}}),
            ActionStep("s2", "fs", "app_config", "patch_json", {"path": "config/app.json", "updates": {"owner": "carol"}}),
        ),
    )
    tok = engine.approve(engine.dry_run(prop))

    with pytest.raises(SimulatedCrashError):
        engine.commit(prop, tok, crash_after_sqlite_commit=True)

    # Restart with fresh engine and recover()
    engine2 = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    report = engine2.recover()
    assert len(report.recovered_committed) == 1
    assert json.loads((fs_root / "config" / "app.json").read_text())["owner"] == "carol"

    # Recovered receipt is still cleanly rollbackable
    rb = engine2.rollback(report.recovered_committed[0])
    assert rb.status == "ROLLED_BACK"
    assert json.loads((fs_root / "config" / "app.json").read_text())["owner"] == ""


def test_crash_recovery_rolls_back_sqlite_if_fs_concurrently_edited(tmp_path: Path) -> None:
    db_path, fs_root, receipt_log, manifest = _setup_both(tmp_path)
    engine = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    prop = Proposal(
        "p_crash2",
        (
            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "dave"}, "where": {"id": 1}}),
            ActionStep("s2", "fs", "app_config", "patch_json", {"path": "config/app.json", "updates": {"owner": "dave"}}),
        ),
    )
    tok = engine.approve(engine.dry_run(prop))

    with pytest.raises(SimulatedCrashError):
        engine.commit(prop, tok, crash_after_sqlite_commit=True)

    # Human edits FS file during crash window before recovery runs
    (fs_root / "config" / "app.json").write_text('{"owner": "human_during_crash", "env": "prod"}\n', encoding="utf-8")

    engine2 = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    report = engine2.recover()
    assert len(report.inconsistent_needs_review) == 1
    assert json.loads((fs_root / "config" / "app.json").read_text())["owner"] == "human_during_crash"


def test_crash_recovery_rolls_back_sqlite_when_staging_missing_and_fs_untouched(tmp_path: Path) -> None:
    db_path, fs_root, receipt_log, manifest = _setup_both(tmp_path)
    fs_adapter = FilesystemAdapter(fs_root)
    engine = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": fs_adapter},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    prop = Proposal(
        "p_crash3",
        (
            ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "eve"}, "where": {"id": 1}}),
            ActionStep("s2", "fs", "app_config", "patch_json", {"path": "config/app.json", "updates": {"owner": "eve"}}),
        ),
    )
    tok = engine.approve(engine.dry_run(prop))

    with pytest.raises(SimulatedCrashError):
        engine.commit(prop, tok, crash_after_sqlite_commit=True)

    # Simulate lost staging file while FS target is still untouched
    for p in fs_adapter.staging_dir.glob("*.tmp"):
        p.unlink()

    engine2 = TransactionEngine(
        manifest,
        {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)},
        receipt_store=JsonlReceiptStore(receipt_log),
    )
    report = engine2.recover()
    assert len(report.recovered_rolled_back) == 1
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()
