"""Tests for SQLite WAL-mode zero-touch dry-run and latency-scaling profiler."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest

from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.bench.runner import run_scale_profile
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import ActionStep, Manifest, Proposal, ResourcePolicy


def test_wal_mode_active_writer_dry_run_is_zero_touch(tmp_path: Path) -> None:
    db_path = tmp_path / "wal.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA wal_autocheckpoint = 0")
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, owner TEXT)")
    conn.execute("INSERT INTO tasks (id, owner) VALUES (1, NULL)")
    # Uncheckpointed write sitting in -wal
    conn.execute("INSERT INTO tasks (id, owner) VALUES (2, NULL)")

    wal_path = Path(f"{db_path}-wal")
    assert wal_path.exists()
    db_hash_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
    wal_hash_before = hashlib.sha256(wal_path.read_bytes()).hexdigest()

    manifest = Manifest(
        version="0.1",
        manifest_id="m_wal",
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
                primary_key=("id",),
            )
        },
    )
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path, isolation="memory_backup")})
    dry = engine.dry_run(
        Proposal("p_wal", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "alice"}, "where": {"id": 2}}),))
    )
    assert dry.verdict == "ALLOW"
    assert dry.summary.entities_affected == 1

    assert hashlib.sha256(db_path.read_bytes()).hexdigest() == db_hash_before
    assert hashlib.sha256(wal_path.read_bytes()).hexdigest() == wal_hash_before

    # max_backup_bytes includes -wal size
    tiny_adapter = SqliteAdapter(db_path, isolation="memory_backup", max_backup_bytes=16)
    with pytest.raises(RuntimeError, match="max_backup_bytes"):
        tiny_adapter.dry_run(
            manifest,
            Proposal("p_wal", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "alice"}, "where": {"id": 2}}),)),
        )
    conn.close()


def test_scale_profile_smoke() -> None:
    prof = run_scale_profile(iterations=3)
    assert prof["iterations"] == 3
    assert len(prof["rows"]) == 9
    for row in prof["rows"]:
        assert row["dry_run_p50_ms"] >= 0.0
        assert row["commit_p50_ms"] >= 0.0
