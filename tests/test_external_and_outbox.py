"""Tests for ExternalActionAdapter and SqliteOutboxDispatcher."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from taskscope.adapters.external import ExternalActionAdapter, SqliteOutboxDispatcher
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
)


def test_external_action_adapter_human_approval_idempotency_and_no_rollback() -> None:
    sent: list[dict[str, object]] = []

    def _send_email(params: dict[str, object]) -> dict[str, object]:
        sent.append(params)
        return {"message_id": f"msg_{len(sent)}"}

    manifest = Manifest(
        version="0.1",
        manifest_id="m_ext",
        resources={
            "email": ResourcePolicy(
                resource_id="email",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="explicit_human_approval",
            )
        },
    )
    ext = ExternalActionAdapter({"send_email": _send_email})
    engine = TransactionEngine(manifest, {"external": ext})

    prop = Proposal(
        "p_ext",
        (
            ActionStep(
                "s1",
                "external",
                "email",
                "exec_external",
                {"to": "ops@example.com", "subject": "Alert", "idempotency_key": "alert-001"},
            ),
        ),
    )
    dry = engine.dry_run(prop)
    assert dry.verdict == "ALLOW"
    assert dry.reversibility == "irreversible"
    assert len(dry.effect_previews) == 1
    assert sent == []

    # Auto approval must be rejected
    with pytest.raises(ValueError, match="human"):
        engine.approve(dry, approved_by="policy:auto")

    tok = engine.approve(dry, approved_by="human:alice")
    rcpt = engine.commit(prop, tok)
    assert rcpt.status == "COMMITTED"
    assert len(sent) == 1

    # Duplicate idempotency_key rejected even with a fresh token
    dry2 = engine.dry_run(prop)
    tok2 = engine.approve(dry2, approved_by="human:alice")
    rcpt2 = engine.commit(prop, tok2)
    assert rcpt2.status == "ABORTED_ERROR"
    assert len(sent) == 1

    # Irreversible actions cannot be rolled back
    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "UNSUPPORTED_IRREVERSIBLE"


def test_sqlite_outbox_dispatcher_lifecycle_and_idempotency(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.db"
    SqliteOutboxDispatcher.ensure_outbox_table(db_path)

    manifest = Manifest(
        version="0.1",
        manifest_id="m_outbox",
        limits=BlastRadiusLimits(max_steps=5, max_entities=5),
        resources={
            "outbox": ResourcePolicy(
                resource_id="outbox",
                adapter="sqlite",
                target="outbox",
                access="writable",
                allowed_ops=frozenset({"insert"}),
                primary_key=("id",),
            )
        },
    )
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path)})

    prop = Proposal(
        "p_ob",
        (
            ActionStep(
                "s1",
                "sqlite",
                "outbox",
                "insert",
                {
                    "values": {
                        "action_type": "send_email",
                        "payload_json": json.dumps({"to": "user@example.com", "body": "Hi"}),
                        "idempotency_key": "ob-100",
                    }
                },
            ),
        ),
    )
    dry = engine.dry_run(prop)
    assert dry.verdict == "ALLOW"
    rcpt = engine.commit(prop, engine.approve(dry))
    assert rcpt.status == "COMMITTED"

    dispatched_calls: list[dict[str, object]] = []
    dispatcher = SqliteOutboxDispatcher(
        db_path,
        handlers={"send_email": lambda p: (dispatched_calls.append(p), {"ok": True})[1]},
    )
    rep1 = dispatcher.dispatch_pending()
    assert rep1.dispatched == 1
    assert rep1.failed == 0
    assert rep1.dispatched_keys == ("ob-100",)
    assert len(dispatched_calls) == 1

    # Re-running is idempotent
    rep2 = dispatcher.dispatch_pending()
    assert rep2.dispatched == 0
    assert rep2.skipped == 1
    assert len(dispatched_calls) == 1

    conn = sqlite3.connect(db_path)
    status = conn.execute("SELECT status FROM outbox WHERE idempotency_key = 'ob-100'").fetchone()[0]
    conn.close()
    assert status == "dispatched"
