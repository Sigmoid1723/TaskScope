"""Tests for v0.4.0 onboarding: taskscope init, optional --tools in mcp-serve, guard_sqlite, and guard_workspace."""

from __future__ import annotations

import io
import json
import sqlite3
from pathlib import Path

import pytest

import taskscope
from taskscope import (
    ActionStep,
    Proposal,
    SafeToolRunner,
    ViolationCode,
    cli,
    guard_sqlite,
    guard_workspace,
    tool_specs_from_manifest,
)
from taskscope.core.serialization import load_manifest_file


def test_version_0_4_0() -> None:
    assert taskscope.__version__ == "0.4.0"


def test_cli_init_introspects_sqlite_and_workspace_and_writes_mcp_config(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "workspace"
    (ws / "config").mkdir(parents=True)
    (ws / "notes").mkdir(parents=True)
    (ws / "config" / "app.yaml").write_text('env: prod\nowner: ""\n', encoding="utf-8")
    (ws / "settings.json").write_text('{"team": ""}\n', encoding="utf-8")
    (ws / "notes" / "todo.md").write_text("hello\n", encoding="utf-8")

    # Place DB and output files inside workspace to verify self-exclusion from FS resources.
    db_path = ws / "app.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, assignee TEXT)")
    conn.execute("CREATE TABLE memberships (org_id TEXT, user_id TEXT, role TEXT, PRIMARY KEY (org_id, user_id))")
    conn.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY, payload TEXT)")
    conn.execute("CREATE TABLE raw_log (msg TEXT)")
    conn.close()

    manifest_out = ws / "manifest.json"
    mcp_out = ws / "mcp.json"

    rc = cli.main(
        [
            "init",
            "--db",
            str(db_path),
            "--fs-root",
            str(ws),
            "--out",
            str(manifest_out),
            "--mcp-config-out",
            str(mcp_out),
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "uvx" in stdout

    manifest = load_manifest_file(manifest_out)
    assert manifest.limits.max_deletes == 0

    # SQLite tables: PKs auto-detected, fill_blank_only, deletes omitted, outbox insert-only.
    tasks_rp = manifest.resources["tasks"]
    assert tasks_rp.adapter == "sqlite"
    assert tasks_rp.primary_key == ("id",)
    assert tasks_rp.overwrite_policy == "fill_blank_only"
    assert tasks_rp.allowed_ops == frozenset({"insert", "update"})
    assert tasks_rp.read_only_fields == frozenset({"id"})
    assert tasks_rp.writable_fields == frozenset({"title", "assignee"})

    mem_rp = manifest.resources["memberships"]
    assert mem_rp.primary_key == ("org_id", "user_id")
    assert mem_rp.read_only_fields == frozenset({"org_id", "user_id"})
    assert mem_rp.writable_fields == frozenset({"role"})

    assert manifest.resources["outbox"].allowed_ops == frozenset({"insert"})

    # No-explicit-PK table leaves primary_key=None so SqliteAdapter falls back to rowid safely.
    assert manifest.resources["raw_log"].primary_key is None

    # Workspace files: structured config uses patch ops, notes uses write_file, DB/manifest/mcp excluded.
    fs_targets = {rp.target: rp for rp in manifest.resources.values() if rp.adapter == "fs"}
    assert "app.db" not in fs_targets
    assert "manifest.json" not in fs_targets
    assert "mcp.json" not in fs_targets
    assert fs_targets["config/app.yaml"].allowed_ops == frozenset({"patch_yaml"})
    assert fs_targets["settings.json"].allowed_ops == frozenset({"patch_json"})
    assert fs_targets["notes/**"].allowed_ops == frozenset({"write_file"})
    assert all(rp.overwrite_policy == "fill_blank_only" for rp in fs_targets.values())

    # MCP config snippet check.
    mcp_cfg = json.loads(mcp_out.read_text(encoding="utf-8"))
    srv = mcp_cfg["mcpServers"]["taskscope"]
    assert srv["command"] == "uvx"
    assert srv["args"][:3] == ["taskscope", "mcp-serve", "--manifest"]
    assert str(manifest_out.resolve()) in srv["args"]
    assert "--db" in srv["args"]
    assert "--fs-root" in srv["args"]


def test_cli_init_requires_db_or_fs_root(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["init", "--out", str(tmp_path / "m.json")])
    assert rc == 2
    assert "db_path" in capsys.readouterr().err


def test_cli_mcp_serve_without_tools_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "srv.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, note TEXT)")
    conn.execute("INSERT INTO items VALUES (1, NULL)")
    conn.close()

    m_path = tmp_path / "manifest.json"
    assert cli.main(["init", "--db", str(db_path), "--out", str(m_path)]) == 0

    req_stream = io.StringIO(
        "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
            ]
        )
        + "\n"
    )
    resp_stream = io.StringIO()
    monkeypatch.setattr("sys.stdin", req_stream)
    monkeypatch.setattr("sys.stdout", resp_stream)

    rc = cli.main(["mcp-serve", "--manifest", str(m_path), "--db", str(db_path)])
    assert rc == 0
    lines = [json.loads(line) for line in resp_stream.getvalue().splitlines() if line.strip()]
    assert [r["id"] for r in lines] == [1, 2, 3]
    assert lines[1]["result"] == {}
    tool_names = {t["name"] for t in lines[2]["result"]["tools"]}
    assert {"items_insert", "items_update", "taskscope_commit", "taskscope_rollback"} <= tool_names


def test_guard_sqlite_3line_workflow_and_safety(tmp_path: Path) -> None:
    db_path = tmp_path / "tasks.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT, owner TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, 'open', NULL)")
    conn.close()

    # 3-line Python guard with SafeToolRunner
    engine = guard_sqlite(db_path, receipt_log=tmp_path / "receipts.jsonl")
    runner = SafeToolRunner(engine, tool_specs_from_manifest(engine.manifest))
    res = runner.run_turn(
        [{"id": "c1", "type": "function", "function": {"name": "tasks_update", "arguments": '{"values":{"owner":"alice"},"where":{"id":1}}'}}]
    )
    assert res.committed is True
    assert res.receipt_id is not None

    # Populated field overwrite is blocked by default fill_blank_only policy.
    bad = runner.run_turn(
        [{"id": "c2", "type": "function", "function": {"name": "tasks_update", "arguments": '{"values":{"status":"closed"},"where":{"id":1}}'}}]
    )
    assert bad.committed is False
    assert bad.violations[0].code == ViolationCode.OVERWRITE_POPULATED

    # Rollback restores exact pre-image.
    rb = engine.rollback(res.receipt_id)
    assert rb.status == "ROLLED_BACK"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT owner FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()


def test_guard_workspace_3line_workflow_and_safety(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "config").mkdir(parents=True)
    (ws / "config" / "app.yaml").write_text('env: prod\nowner: ""\n', encoding="utf-8")

    engine = guard_workspace(ws, receipt_log=ws / "receipts.jsonl")
    assert "config_app_yaml" in engine.manifest.resources

    ok_prop = Proposal(
        "p_ok",
        (ActionStep("s1", "fs", "config_app_yaml", "patch_yaml", {"path": "config/app.yaml", "updates": {"owner": "alice"}}),),
    )
    dry = engine.dry_run(ok_prop)
    assert dry.verdict == "ALLOW"
    rcpt = engine.commit(ok_prop, engine.approve(dry))
    assert rcpt.status == "COMMITTED"

    # Overwriting populated 'env' is blocked by default fill_blank_only policy.
    bad_prop = Proposal(
        "p_bad",
        (ActionStep("s1", "fs", "config_app_yaml", "patch_yaml", {"path": "config/app.yaml", "updates": {"env": "dev"}}),),
    )
    bad_dry = engine.dry_run(bad_prop)
    assert bad_dry.verdict == "DENY"
    assert bad_dry.violations[0].code == ViolationCode.OVERWRITE_POPULATED

    # Path escape is blocked.
    esc_prop = Proposal(
        "p_esc",
        (ActionStep("s1", "fs", "config_app_yaml", "patch_yaml", {"path": "../secret.yaml", "updates": {"x": 1}}),),
    )
    esc_dry = engine.dry_run(esc_prop)
    assert esc_dry.verdict == "DENY"
    assert esc_dry.violations[0].code == ViolationCode.PATH_ESCAPE

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "ROLLED_BACK"
    assert 'owner: ""' in (ws / "config" / "app.yaml").read_text(encoding="utf-8")
