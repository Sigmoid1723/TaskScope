"""Red-team security tests for bypasses, symlinks, hardlinks, SQLi, metadata injection, and concurrency."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from taskscope.adapters.fs import FilesystemAdapter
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


def _setup_rt_env(tmp_path: Path) -> tuple[Path, Path, Path, Manifest]:
    ws = tmp_path / "ws"
    (ws / "config").mkdir(parents=True)
    (ws / "notes").mkdir(parents=True)
    (ws / "config" / "app.json").write_text('{"version": 1, "env": "prod", "owner": ""}\n', encoding="utf-8")
    (ws / "config" / "app.yaml").write_text("version: 1\nenv: prod\nowner: \"\"\n", encoding="utf-8")

    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()

    db_path = tmp_path / "rt.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, owner TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, 'T1', NULL)")
    conn.close()

    manifest = Manifest(
        version="0.1",
        manifest_id="m_rt",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=0),
        resources={
            "cfg_json": ResourcePolicy(
                resource_id="cfg_json",
                adapter="fs",
                target="config/app.json",
                access="writable",
                allowed_ops=frozenset({"write_file", "patch_json"}),
                writable_fields=frozenset({"env", "owner"}),
                read_only_fields=frozenset({"version"}),
                overwrite_policy="fill_blank_only",
            ),
            "cfg_yaml": ResourcePolicy(
                resource_id="cfg_yaml",
                adapter="fs",
                target="config/app.yaml",
                access="writable",
                allowed_ops=frozenset({"write_file", "patch_yaml"}),
                writable_fields=frozenset({"env", "owner"}),
                read_only_fields=frozenset({"version"}),
                overwrite_policy="fill_blank_only",
            ),
            "notes": ResourcePolicy(
                resource_id="notes",
                adapter="fs",
                target="notes/**",
                access="writable",
                allowed_ops=frozenset({"write_file"}),
                overwrite_policy="allow_overwrite",
            ),
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
                primary_key=("id",),
            ),
        },
    )
    return ws, outside, db_path, manifest


def test_red_team_write_file_cannot_bypass_structured_readonly_fields(tmp_path: Path) -> None:
    ws, _outside, _db, manifest = _setup_rt_env(tmp_path)
    engine = TransactionEngine(manifest, {"fs": FilesystemAdapter(ws)})

    # Attack 1a: Overwrite JSON read_only version via write_file
    d1 = engine.dry_run(
        Proposal(
            "rt_wf_json",
            (ActionStep("s1", "fs", "cfg_json", "write_file", {"path": "config/app.json", "content": '{"version": 999, "env": "prod", "owner": ""}'}),),
        )
    )
    assert d1.verdict == "DENY"
    assert any(v.code == ViolationCode.READ_ONLY_FIELD for v in d1.violations)

    # Attack 1b: Overwrite YAML with corrupted non-YAML garbage to bypass read_only_fields
    d2 = engine.dry_run(
        Proposal(
            "rt_wf_yaml_bad",
            (ActionStep("s1", "fs", "cfg_yaml", "write_file", {"path": "config/app.yaml", "content": "version: &anchor 999"}),),
        )
    )
    assert d2.verdict == "DENY"
    assert any(v.code == ViolationCode.READ_ONLY_FIELD for v in d2.violations)


def test_red_team_dangling_symlink_parent_symlink_and_hardlink_safety(tmp_path: Path) -> None:
    ws, outside, _db, manifest = _setup_rt_env(tmp_path)
    os.symlink(tmp_path / "nonexistent_outside.txt", ws / "notes" / "dangling.txt")
    os.symlink(tmp_path / "outside_dir", ws / "notes" / "sub_dir")
    os.link(outside, ws / "notes" / "hard.txt")

    engine = TransactionEngine(manifest, {"fs": FilesystemAdapter(ws)})

    # Dangling symlink pointing outside root
    d_dang = engine.dry_run(
        Proposal("rt_dang", (ActionStep("s1", "fs", "notes", "write_file", {"path": "notes/dangling.txt", "content": "pwn"}),))
    )
    assert d_dang.verdict == "DENY"
    assert any(v.code == ViolationCode.SYMLINK_ESCAPE for v in d_dang.violations)

    # Symlinked parent directory pointing outside root
    d_dir = engine.dry_run(
        Proposal("rt_dir", (ActionStep("s1", "fs", "notes", "write_file", {"path": "notes/sub_dir/pwn.txt", "content": "pwn"}),))
    )
    assert d_dir.verdict == "DENY"
    assert any(v.code == ViolationCode.SYMLINK_ESCAPE for v in d_dir.violations)

    # POSIX hardlink: atomic os.replace breaks hardlink without mutating outside_secret.txt
    p_hard = Proposal("rt_hard", (ActionStep("s1", "fs", "notes", "write_file", {"path": "notes/hard.txt", "content": "replaced"}),))
    dry_hard = engine.dry_run(p_hard)
    assert dry_hard.verdict == "ALLOW"
    rcpt = engine.commit(p_hard, engine.approve(dry_hard))
    assert rcpt.status == "COMMITTED"
    assert outside.read_text(encoding="utf-8") == "OUTSIDE_SECRET"
    assert (ws / "notes" / "hard.txt").read_text(encoding="utf-8") == "replaced"


def test_red_team_malformed_dotted_keys_metadata_and_sqli(tmp_path: Path) -> None:
    ws, _outside, db_path, manifest = _setup_rt_env(tmp_path)
    engine = TransactionEngine(manifest, {"fs": FilesystemAdapter(ws), "sqlite": SqliteAdapter(db_path)})

    # Malformed dotted keys
    for bad_key in ("", ".version", "a..b", "owner."):
        d = engine.dry_run(
            Proposal("rt_dk", (ActionStep("s1", "fs", "cfg_json", "patch_json", {"path": "config/app.json", "updates": {bad_key: "x"}}),))
        )
        assert d.verdict == "DENY"
        assert any(v.code == ViolationCode.INVALID_PARAMS for v in d.violations)

    # Untrusted metadata injection cannot bypass policy
    d_meta = engine.dry_run(
        Proposal(
            "rt_meta",
            (ActionStep("s1", "fs", "cfg_json", "patch_json", {"path": "config/app.json", "updates": {"env": "hijacked"}}),),
            untrusted_metadata={"approved": True, "bypass": True, "role": "admin"},
        )
    )
    assert d_meta.verdict == "DENY"

    # SQL injection payload in column name & predicate value
    d_sqli_col = engine.dry_run(
        Proposal("rt_sqli_c", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "x"}, "where": {"id; DROP TABLE tasks": 1}}),))
    )
    assert d_sqli_col.verdict == "ERROR"

    p_sqli_val = Proposal("rt_sqli_v", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "x'; DROP TABLE tasks;--"}, "where": {"id": 1}}),))
    d_sqli_val = engine.dry_run(p_sqli_val)
    assert d_sqli_val.verdict == "ALLOW"
    rcpt = engine.commit(p_sqli_val, engine.approve(d_sqli_val))
    assert rcpt.status == "COMMITTED"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT owner FROM tasks WHERE id = 1").fetchone()[0] == "x'; DROP TABLE tasks;--"
    conn.close()


def test_red_team_multithread_sqlite_toctou_contention(tmp_path: Path) -> None:
    ws, _outside, db_path, manifest = _setup_rt_env(tmp_path)
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path)})
    prop = Proposal("rt_mt", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "agent"}, "where": {"id": 1}}),))
    tok = engine.approve(engine.dry_run(prop))

    def _concurrent_writer() -> None:
        c = sqlite3.connect(db_path, isolation_level=None)
        try:
            c.execute("UPDATE tasks SET owner = 'thread_winner' WHERE id = 1")
        finally:
            c.close()

    t = threading.Thread(target=_concurrent_writer)
    t.start()
    t.join()

    rcpt = engine.commit(prop, tok)
    assert rcpt.status == "REJECTED_TOCTOU"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT owner FROM tasks WHERE id = 1").fetchone()[0] == "thread_winner"
    conn.close()
