"""End-to-end TransactionEngine tests including irreversible gating."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    Manifest,
    Proposal,
    ResourcePolicy,
    ViolationCode,
)


def test_irreversible_gating_modes(tmp_path: Path) -> None:
    db_path = tmp_path / "irrev.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY, recipient TEXT)")
    conn.close()

    manifest = Manifest(
        version="0.1",
        manifest_id="m_irrev",
        resources={
            "email_block": ResourcePolicy(
                resource_id="email_block",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="block",
            ),
            "email_outbox": ResourcePolicy(
                resource_id="email_outbox",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="outbox_only",
            ),
            "email_human": ResourcePolicy(
                resource_id="email_human",
                adapter="external",
                target="send_email",
                access="writable",
                allowed_ops=frozenset({"exec_external"}),
                reversibility="irreversible",
                irreversible_gate="explicit_human_approval",
            ),
        },
    )
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path)})

    d1 = engine.dry_run(Proposal("p1", (ActionStep("s1", "external", "email_block", "exec_external", {"to": "a@b.com"}),)))
    assert d1.verdict == "DENY"
    assert d1.violations[0].code == ViolationCode.IRREVERSIBLE_BLOCKED

    d2 = engine.dry_run(Proposal("p2", (ActionStep("s1", "external", "email_outbox", "exec_external", {"to": "a@b.com"}),)))
    assert d2.verdict == "DENY"
    assert d2.violations[0].code == ViolationCode.IRREVERSIBLE_REQUIRES_OUTBOX

    d3 = engine.dry_run(Proposal("p3", (ActionStep("s1", "external", "email_human", "exec_external", {"to": "a@b.com"}),)))
    assert d3.verdict == "ALLOW"
    assert d3.reversibility == "irreversible"
    assert len(d3.effect_previews) == 1
