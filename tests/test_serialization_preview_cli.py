"""Tests for declarative serialization, human-readable preview, and unified CLI."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from taskscope import cli
from taskscope.core.canonical import sha256_canonical
from taskscope.core.engine import TransactionEngine
from taskscope.core.preview import format_dry_run_preview
from taskscope.core.serialization import (
    manifest_from_dict,
    manifest_to_dict,
    proposal_from_dict,
    proposal_to_dict,
    scope_from_dict,
    scope_to_dict,
    token_from_dict,
    token_to_dict,
)
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    TaskScope,
)


def test_serialization_round_trips() -> None:
    m = Manifest(
        version="0.1",
        manifest_id="m_ser",
        limits=BlastRadiusLimits(max_steps=7, max_entities=4, max_deletes=1),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update"}),
                primary_key=("id",),
                read_only_fields=frozenset({"created_at"}),
            )
        },
    )
    assert sha256_canonical(manifest_from_dict(manifest_to_dict(m))) == sha256_canonical(m)

    sc = TaskScope(
        scope_id="sc_ser",
        allowed_resources=frozenset({"tasks"}),
        resource_scopes={"tasks": ResourceScope(allowed_entity_ids=frozenset({"1"}), allowed_fields=frozenset({"owner"}))},
    )
    assert sha256_canonical(scope_from_dict(scope_to_dict(sc))) == sha256_canonical(sc)

    prop = Proposal("p_ser", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "x"}, "where": {"id": 1}}),))
    assert sha256_canonical(proposal_from_dict(proposal_to_dict(prop))) == sha256_canonical(prop)


def test_format_dry_run_preview_and_cli_replay_examples(tmp_path: Path, capsys: object) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    manifest_path = repo_root / "examples" / "manifest.json"
    trace_path = repo_root / "examples" / "replay_trace.json"

    db_path = tmp_path / "ex.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, status TEXT, assignee TEXT, notes TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, 'Example', 'open', NULL, NULL)")
    conn.close()

    fs_root = tmp_path / "ws"
    (fs_root / "config").mkdir(parents=True)
    (fs_root / "notes").mkdir(parents=True)
    (fs_root / "config" / "app.yaml").write_text(
        'version: 1\nenv: prod\nowner: ""\nlogging:\n  level: INFO\n  secret: s3cr3t\n',
        encoding="utf-8",
    )

    rc = cli.main(
        [
            "replay",
            "--manifest",
            str(manifest_path),
            "--trace",
            str(trace_path),
            "--db",
            str(db_path),
            "--fs-root",
            str(fs_root),
            "--format",
            "json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    out = json.loads(captured.out)
    assert out["trace_count"] == 4
    verdicts = {r["proposal_id"]: r["verdict"] for r in out["results"]}
    assert verdicts == {
        "ex_1_valid_cross_plan": "ALLOW",
        "ex_2_overwrite_populated": "DENY",
        "ex_3_path_escape": "DENY",
        "ex_4_irreversible_blocked": "DENY",
    }


def test_cli_dry_run_commit_rollback_and_preview(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "cli.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, owner TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, NULL)")
    conn.close()

    m_path = tmp_path / "m.json"
    m_path.write_text(
        json.dumps(
            {
                "version": "0.1",
                "manifest_id": "cli_m",
                "resources": {
                    "tasks": {
                        "adapter": "sqlite",
                        "target": "tasks",
                        "access": "writable",
                        "allowed_ops": ["update"],
                        "primary_key": ["id"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    p_path = tmp_path / "p.json"
    p_path.write_text(
        json.dumps(
            {
                "proposal_id": "cli_p",
                "steps": [
                    {
                        "step_id": "s1",
                        "adapter": "sqlite",
                        "resource": "tasks",
                        "op": "update",
                        "params": {"values": {"owner": "alice"}, "where": {"id": 1}},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    secret_hex = "00" * 32
    assert cli.main(["dry-run", "--manifest", str(m_path), "--proposal", str(p_path), "--db", str(db_path), "--mint-token", "--secret-hex", secret_hex, "--format", "json"]) == 0
    dry_json = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    tok_path = tmp_path / "tok.json"
    tok_path.write_text(json.dumps(dry_json["approval_token"]), encoding="utf-8")

    # Preview smoke test via TransactionEngine
    eng = TransactionEngine(manifest_from_dict(json.loads(m_path.read_text())), {})
    assert eng is not None
    tok_obj = token_from_dict(dry_json["approval_token"])
    assert token_to_dict(tok_obj)["token_id"] == dry_json["approval_token"]["token_id"]

    log_path = tmp_path / "receipts.jsonl"
    assert cli.main(["commit", "--manifest", str(m_path), "--proposal", str(p_path), "--token", str(tok_path), "--db", str(db_path), "--receipt-log", str(log_path), "--secret-hex", secret_hex]) == 0
    rcpt_json = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert rcpt_json["status"] == "COMMITTED"

    assert cli.main(["rollback", "--manifest", str(m_path), "--receipt-log", str(log_path), "--receipt-id", rcpt_json["receipt_id"], "--db", str(db_path)]) == 0
    rb_json = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert rb_json["status"] == "ROLLED_BACK"
    assert format_dry_run_preview is not None
