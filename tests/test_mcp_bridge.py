"""Tests for McpSafeBridge JSON-RPC 2.0 protocol wrapper and OpenAI/MCP tool translation."""

from __future__ import annotations

import io
import json
import sqlite3
from pathlib import Path

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import BlastRadiusLimits, Manifest, ResourcePolicy
from taskscope.mcp.bridge import (
    McpSafeBridge,
    fs_patch_json_tool,
    serve_stdio,
    sqlite_update_tool,
    tool_specs_from_manifest,
    translate_tool_calls,
)


def _setup_bridge(tmp_path: Path, mode: str = "preview_then_token") -> tuple[McpSafeBridge, Path, Path]:
    db_path = tmp_path / "mcp.db"
    fs_root = tmp_path / "ws"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, assignee TEXT, status TEXT)")
    conn.execute("INSERT INTO tasks (id, assignee, status) VALUES (1, NULL, 'open')")
    conn.close()

    fs_root.mkdir(parents=True)
    (fs_root / "cfg.json").write_text('{"owner": ""}\n', encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_mcp",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=0),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
                primary_key=("id",),
                overwrite_policy="fill_blank_only",
            ),
            "cfg": ResourcePolicy(
                resource_id="cfg",
                adapter="fs",
                target="cfg.json",
                access="writable",
                allowed_ops=frozenset({"patch_json"}),
                overwrite_policy="fill_blank_only",
            ),
            "email": ResourcePolicy(
                resource_id="email",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="explicit_human_approval",
            ),
        },
    )
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)})
    specs = [
        sqlite_update_tool("update_task", "tasks"),
        fs_patch_json_tool("patch_cfg", "cfg"),
    ]
    bridge = McpSafeBridge(engine, specs, default_mode=mode)  # type: ignore[arg-type]
    return bridge, db_path, fs_root


def test_mcp_initialize_list_and_preview_commit_rollback_stdio(tmp_path: Path) -> None:
    bridge, db_path, _ = _setup_bridge(tmp_path, mode="preview_then_token")

    init_resp = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "taskscope"
    assert init_resp["result"]["serverInfo"]["version"] == "0.4.0"

    list_resp = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"update_task", "patch_cfg", "taskscope_commit", "taskscope_rollback"} <= tool_names

    # Preview via tools/call (zero live mutation)
    prev_resp = bridge.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "update_task",
                "arguments": {"values": {"assignee": "alice"}, "where": {"id": 1}},
            },
        }
    )
    assert prev_resp is not None
    sc = prev_resp["result"]["structuredContent"]
    assert sc["verdict"] == "ALLOW"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()

    # Commit and rollback over serve_stdio
    commit_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "taskscope_commit",
                "arguments": {"proposal": sc["proposal"], "approval_token": sc["approval_token"]},
            },
        }
    )
    stdin = io.StringIO(commit_req + "\n")
    stdout = io.StringIO()
    serve_stdio(bridge, stdin=stdin, stdout=stdout)
    commit_res = json.loads(stdout.getvalue())["result"]["structuredContent"]
    assert commit_res["status"] == "COMMITTED"
    receipt_id = commit_res["receipt"]["receipt_id"]

    rb_resp = bridge.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "taskscope_rollback", "arguments": {"receipt_id": receipt_id}}}
    )
    assert rb_resp is not None
    assert rb_resp["result"]["structuredContent"]["status"] == "ROLLED_BACK"


def test_openai_tool_call_translation_and_auto_reversible_mode(tmp_path: Path) -> None:
    bridge, db_path, fs_root = _setup_bridge(tmp_path, mode="auto_reversible")
    specs = {
        "update_task": sqlite_update_tool("update_task", "tasks"),
        "patch_cfg": fs_patch_json_tool("patch_cfg", "cfg"),
    }
    prop = translate_tool_calls(
        [
            {"id": "call_1", "type": "function", "function": {"name": "update_task", "arguments": '{"values":{"assignee":"bob"},"where":{"id":1}}'}},
            {"id": "call_2", "type": "function", "function": {"name": "patch_cfg", "arguments": {"path": "cfg.json", "updates": {"owner": "bob"}}}},
        ],
        specs,
    )
    assert len(prop.steps) == 2

    resp = bridge.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "taskscope_batch",
                "arguments": {
                    "calls": [
                        {"name": "update_task", "arguments": {"values": {"assignee": "bob"}, "where": {"id": 1}}},
                        {"name": "patch_cfg", "arguments": {"path": "cfg.json", "updates": {"owner": "bob"}}},
                    ]
                },
            },
        }
    )
    assert resp is not None
    assert resp["result"]["structuredContent"]["status"] == "COMMITTED"
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] == "bob"
    conn.close()
    assert json.loads((fs_root / "cfg.json").read_text())["owner"] == "bob"


def test_strict_mcp_notifications_ping_and_full_handshake(tmp_path: Path) -> None:
    bridge, db_path, _ = _setup_bridge(tmp_path, mode="preview_then_token")

    # Direct notification checks: no response returned.
    assert bridge.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert (
        bridge.handle_jsonrpc(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99, "reason": "abort"}}
        )
        is None
    )
    assert bridge.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/custom", "params": "ignored"}) is None

    # Full stdio handshake: initialize -> notifications/initialized -> ping -> notifications/cancelled -> tools/list -> tools/call
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "update_task",
                "arguments": {"values": {"assignee": "carol"}, "where": {"id": 1}},
            },
        },
    ]
    stdin = io.StringIO("\n".join(json.dumps(m) for m in lines) + "\n")
    stdout = io.StringIO()
    serve_stdio(bridge, stdin=stdin, stdout=stdout)

    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    # Only the 4 requests with "id" produce response lines.
    assert [r["id"] for r in responses] == [1, 2, 3, 4]
    assert responses[0]["result"]["serverInfo"]["version"] == "0.4.0"
    assert responses[1]["result"] == {}
    assert {t["name"] for t in responses[2]["result"]["tools"]} >= {"update_task", "patch_cfg", "taskscope_commit", "taskscope_rollback"}

    preview_sc = responses[3]["result"]["structuredContent"]
    assert preview_sc["verdict"] == "ALLOW"

    # Follow up with commit and rollback over stdio.
    followup = [
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "taskscope_commit",
                "arguments": {"proposal": preview_sc["proposal"], "approval_token": preview_sc["approval_token"]},
            },
        },
    ]
    stdout2 = io.StringIO()
    serve_stdio(bridge, stdin=io.StringIO(json.dumps(followup[0]) + "\n"), stdout=stdout2)
    commit_sc = json.loads(stdout2.getvalue())["result"]["structuredContent"]
    assert commit_sc["status"] == "COMMITTED"
    receipt_id = commit_sc["receipt"]["receipt_id"]

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] == "carol"
    conn.close()

    stdout3 = io.StringIO()
    rb_req = {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "taskscope_rollback", "arguments": {"receipt_id": receipt_id}},
    }
    serve_stdio(bridge, stdin=io.StringIO(json.dumps(rb_req) + "\n"), stdout=stdout3)
    rb_sc = json.loads(stdout3.getvalue())["result"]["structuredContent"]
    assert rb_sc["status"] == "ROLLED_BACK"

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()


def test_tool_specs_from_manifest_skips_readonly_and_blocked(tmp_path: Path) -> None:
    db_path = tmp_path / "auto.db"
    fs_root = tmp_path / "ws"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, assignee TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, NULL)")
    conn.close()
    fs_root.mkdir(parents=True)
    (fs_root / "app.yaml").write_text("owner: \"\"\n", encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_auto",
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update"}),
                primary_key=("id",),
            ),
            "audit_ro": ResourcePolicy(
                resource_id="audit_ro",
                adapter="sqlite",
                target="audit",
                access="read_only",
                allowed_ops=frozenset({"insert"}),
            ),
            "secrets": ResourcePolicy(
                resource_id="secrets",
                adapter="fs",
                target="secrets/**",
                access="blocked",
                allowed_ops=frozenset({"write_file"}),
            ),
            "app_yaml": ResourcePolicy(
                resource_id="app_yaml",
                adapter="fs",
                target="app.yaml",
                access="writable",
                allowed_ops=frozenset({"patch_yaml"}),
            ),
            "email_blocked": ResourcePolicy(
                resource_id="email_blocked",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="block",
            ),
            "webhook_human": ResourcePolicy(
                resource_id="webhook_human",
                adapter="external",
                target="post_webhook",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="explicit_human_approval",
            ),
        },
    )
    specs = tool_specs_from_manifest(manifest)
    names = {s.name for s in specs}
    assert names == {"tasks_insert", "tasks_update", "app_yaml_patch_yaml", "webhook_human_exec_external"}

    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(fs_root)})
    bridge = McpSafeBridge(engine, specs, default_mode="preview_then_token")
    list_resp = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    listed = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"tasks_insert", "tasks_update", "app_yaml_patch_yaml", "taskscope_commit", "taskscope_rollback"} <= listed

    call_resp = bridge.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "tasks_update", "arguments": {"values": {"assignee": "dana"}, "where": {"id": 1}}},
        }
    )
    assert call_resp is not None
    assert call_resp["result"]["structuredContent"]["verdict"] == "ALLOW"
