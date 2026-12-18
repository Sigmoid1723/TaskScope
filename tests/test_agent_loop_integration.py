"""Tests for SafeToolRunner zero-dependency OpenAI, Anthropic, and MCP agent loop integration."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from taskscope import (
    ApprovalDecision,
    FilesystemAdapter,
    Manifest,
    ResourcePolicy,
    SafeToolRunner,
    SqliteAdapter,
    TransactionEngine,
)
from taskscope.mcp.bridge import fs_patch_json_tool, sqlite_update_tool


def _setup_runner_env(tmp_path: Path) -> tuple[TransactionEngine, Path, Path]:
    db_path = tmp_path / "agent.db"
    ws_path = tmp_path / "ws"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT, assignee TEXT, notes TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, 'open', NULL, 'Existing note')")
    conn.close()

    ws_path.mkdir(parents=True)
    (ws_path / "cfg.json").write_text('{"owner": "", "env": "prod"}\n', encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_loop",
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
                primary_key=("id",),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"status": "allow_overwrite"},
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
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(ws_path)})
    return engine, db_path, ws_path


def test_safe_tool_runner_openai_and_anthropic_self_correction_loop(tmp_path: Path) -> None:
    engine, db_path, ws_path = _setup_runner_env(tmp_path)
    runner = SafeToolRunner(
        engine,
        [sqlite_update_tool("update_task", "tasks"), fs_patch_json_tool("patch_cfg", "cfg")],
    )

    # Turn 1 (OpenAI format): attempts to overwrite populated notes -> DENIED, zero mutation
    t1 = runner.run_turn(
        [
            {
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": "update_task",
                    "arguments": json.dumps({"values": {"notes": "Wiped"}, "where": {"id": 1}}),
                },
            }
        ]
    )
    assert not t1.committed
    assert t1.verdict == "DENY"
    msgs = t1.to_openai_tool_messages()
    assert len(msgs) == 1
    assert msgs[0]["tool_call_id"] == "call_1"
    assert "OVERWRITE_POPULATED" in msgs[0]["content"]

    # Turn 2 (Anthropic format): self-corrects to blank assignee + allowed status + blank cfg owner
    t2 = runner.run_turn(
        [
            {
                "type": "tool_use",
                "id": "toolu_1",
                "name": "update_task",
                "input": {"values": {"assignee": "alice", "status": "in_progress"}, "where": {"id": 1}},
            },
            {
                "type": "tool_use",
                "id": "toolu_2",
                "name": "patch_cfg",
                "input": {"path": "cfg.json", "updates": {"owner": "alice"}},
            },
        ]
    )
    assert t2.committed
    assert t2.receipt_id is not None
    ant_blocks = t2.to_anthropic_tool_results()
    assert len(ant_blocks) == 2
    assert not ant_blocks[0]["is_error"]

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT status, assignee, notes FROM tasks WHERE id = 1").fetchone()
    conn.close()
    assert row == ("in_progress", "alice", "Existing note")
    assert json.loads((ws_path / "cfg.json").read_text())["owner"] == "alice"


def test_safe_tool_runner_approval_callback_gate(tmp_path: Path) -> None:
    engine, db_path, _ws_path = _setup_runner_env(tmp_path)
    seen_previews: list[str] = []

    def _reject_cb(preview: str, _dry: object) -> ApprovalDecision:
        seen_previews.append(preview)
        return ApprovalDecision(approved=False, reason="User rejected")

    runner = SafeToolRunner(engine, [sqlite_update_tool("update_task", "tasks")], on_approval=_reject_cb)
    res = runner.run_turn(
        [{"name": "update_task", "arguments": {"values": {"assignee": "bob"}, "where": {"id": 1}}}]
    )
    assert not res.committed
    assert res.status == "DENIED_APPROVAL"
    assert len(seen_previews) == 1
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT assignee FROM tasks WHERE id = 1").fetchone()[0] is None
    conn.close()
