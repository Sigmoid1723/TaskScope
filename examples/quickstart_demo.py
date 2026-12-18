"""Self-contained runnable quickstart demo for TaskScope."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

from taskscope import (
    ActionStep,
    BlastRadiusLimits,
    FilesystemAdapter,
    JsonlReceiptStore,
    Manifest,
    McpSafeBridge,
    Proposal,
    ResourcePolicy,
    SqliteAdapter,
    SqliteOutboxDispatcher,
    TransactionEngine,
    format_dry_run_preview,
)
from taskscope.mcp.bridge import fs_patch_yaml_tool, sqlite_update_tool


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="taskscope_demo_") as tmp:
        root = Path(tmp)
        db_path = root / "app.db"
        ws_path = root / "workspace"
        receipt_log = root / "host_receipts.jsonl"

        # 1. Initialize SQLite + Outbox + YAML workspace
        conn = sqlite3.connect(db_path, isolation_level=None)
        conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, status TEXT, assignee TEXT)")
        conn.execute("INSERT INTO tasks VALUES (1, 'Triage incident', 'open', NULL)")
        conn.close()
        SqliteOutboxDispatcher.ensure_outbox_table(db_path)

        (ws_path / "config").mkdir(parents=True)
        (ws_path / "config" / "app.yaml").write_text(
            "# Service config\nversion: 1\nenv: prod\nowner: \"\"\nlogging:\n  level: INFO\n",
            encoding="utf-8",
        )

        # 2. Host-owned Manifest
        manifest = Manifest(
            version="0.1",
            manifest_id="demo_manifest",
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
                    writable_fields=frozenset({"env", "owner", "logging.level"}),
                    read_only_fields=frozenset({"version"}),
                    overwrite_policy="fill_blank_only",
                    field_overwrite_policies={"logging.level": "allow_overwrite"},
                ),
            },
        )

        engine = TransactionEngine(
            manifest,
            {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(ws_path)},
            receipt_store=JsonlReceiptStore(receipt_log),
        )

        # 3. Valid cross-adapter proposal + Outbox insert
        prop = Proposal(
            "demo_1",
            (
                ActionStep("s1", "sqlite", "tasks", "update", {"values": {"assignee": "alice", "status": "in_progress"}, "where": {"id": 1}}),
                ActionStep("s2", "fs", "app_config", "patch_yaml", {"path": "config/app.yaml", "updates": {"owner": "alice", "logging.level": "DEBUG"}}),
                ActionStep(
                    "s3",
                    "sqlite",
                    "outbox",
                    "insert",
                    {"values": {"action_type": "notify", "payload_json": json.dumps({"msg": "assigned"}), "idempotency_key": "demo-1"}},
                ),
            ),
        )
        dry = engine.dry_run(prop)
        print(format_dry_run_preview(dry))
        assert dry.verdict == "ALLOW"

        rcpt = engine.commit(prop, engine.approve(dry))
        assert rcpt.status == "COMMITTED"
        print(f"\nCommitted receipt: {rcpt.receipt_id}")

        # 4. Dispatch outbox safely outside agent authority
        dispatched: list[dict[str, object]] = []
        dispatcher = SqliteOutboxDispatcher(db_path, handlers={"notify": lambda p: (dispatched.append(p), {"ok": True})[1]})
        rep = dispatcher.dispatch_pending()
        print(f"Outbox dispatched: {rep.dispatched} (keys={rep.dispatched_keys})")
        assert rep.dispatched == 1

        # 5. Blocked unsafe overwrite preview
        bad_prop = Proposal(
            "demo_bad",
            (ActionStep("s1", "fs", "app_config", "patch_yaml", {"path": "config/app.yaml", "updates": {"env": "dev"}}),),
        )
        bad_dry = engine.dry_run(bad_prop)
        print(f"\nBlocked unsafe proposal verdict: {bad_dry.verdict} ({bad_dry.violations[0].code})")
        assert bad_dry.verdict == "DENY"

        # 6. MCP JSON-RPC bridge check
        bridge = McpSafeBridge(engine, [sqlite_update_tool("update_task", "tasks"), fs_patch_yaml_tool("patch_cfg", "app_config")])
        mcp_resp = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        assert mcp_resp is not None
        print(f"MCP bridge tools exposed: {len(mcp_resp['result']['tools'])}")
        print("\nDemo completed successfully!")


if __name__ == "__main__":
    main()
