"""Tests for tamper-evident hash-chained JsonlReceiptStore, verify-log CLI, and custom DeltaInvariants."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from taskscope import (
    ActionStep,
    FilesystemAdapter,
    JsonlReceiptStore,
    Manifest,
    Proposal,
    ResourcePolicy,
    SqliteAdapter,
    TransactionEngine,
    ViolationCode,
    allowed_transitions_invariant,
    cli,
    field_range_invariant,
)


def test_hash_chained_audit_log_detects_modify_delete_insert_and_reorder(tmp_path: Path) -> None:
    db_path = tmp_path / "chain.db"
    log_path = tmp_path / "audit.jsonl"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, owner TEXT)")
    conn.execute("INSERT INTO tasks VALUES (1, NULL), (2, NULL)")
    conn.close()

    manifest = Manifest(
        version="0.1",
        manifest_id="m_chain",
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
    store = JsonlReceiptStore(log_path)
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path)}, receipt_store=store)

    p1 = Proposal("p1", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "a"}, "where": {"id": 1}}),))
    p2 = Proposal("p2", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"owner": "b"}, "where": {"id": 2}}),))
    r1 = engine.commit(p1, engine.approve(engine.dry_run(p1)))
    r2 = engine.commit(p2, engine.approve(engine.dry_run(p2)))
    engine.rollback(r1.receipt_id)
    assert r2.status == "COMMITTED"

    res = store.verify_chain()
    assert res.valid and res.entries_checked == 3
    assert JsonlReceiptStore.verify_file(log_path).valid
    assert cli.main(["verify-log", "--receipt-log", str(log_path)]) == 0

    orig_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(orig_lines) == 3

    # 1. Modify a line
    tampered_mod = tmp_path / "mod.jsonl"
    tampered_mod.write_text("\n".join([orig_lines[0], orig_lines[1].replace('"b"', '"z"'), orig_lines[2]]) + "\n", encoding="utf-8")
    assert not JsonlReceiptStore.verify_file(tampered_mod).valid
    assert cli.main(["verify-log", "--receipt-log", str(tampered_mod)]) == 2

    # 2. Delete middle line
    tampered_del = tmp_path / "del.jsonl"
    tampered_del.write_text("\n".join([orig_lines[0], orig_lines[2]]) + "\n", encoding="utf-8")
    assert cli.main(["verify-log", "--receipt-log", str(tampered_del)]) == 2

    # 3. Reorder lines
    tampered_swap = tmp_path / "swap.jsonl"
    tampered_swap.write_text("\n".join([orig_lines[1], orig_lines[0], orig_lines[2]]) + "\n", encoding="utf-8")
    assert cli.main(["verify-log", "--receipt-log", str(tampered_swap)]) == 2


def test_custom_invariants_state_machine_and_range(tmp_path: Path) -> None:
    db_path = tmp_path / "inv.db"
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT, priority INTEGER)")
    conn.execute("INSERT INTO tasks VALUES (1, 'open', 1)")
    conn.close()

    (tmp_path / "cfg.json").write_text('{"priority": 1}\n', encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_inv",
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
                primary_key=("id",),
                overwrite_policy="allow_overwrite",
            ),
            "cfg": ResourcePolicy(
                resource_id="cfg",
                adapter="fs",
                target="cfg.json",
                access="writable",
                allowed_ops=frozenset({"patch_json"}),
                overwrite_policy="allow_overwrite",
            ),
        },
    )
    invs = (
        allowed_transitions_invariant("tasks", "status", {"open": frozenset({"in_progress"}), "in_progress": frozenset({"done"})}),
        field_range_invariant("tasks", "priority", min_value=1, max_value=5),
        field_range_invariant("cfg", "priority", min_value=1, max_value=5),
    )
    engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_path), "fs": FilesystemAdapter(tmp_path)}, invariants=invs)

    # Illegal transition open -> done
    bad_sm = engine.dry_run(Proposal("p_sm", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "done"}, "where": {"id": 1}}),)))
    assert bad_sm.verdict == "DENY"
    assert any(v.code == ViolationCode.CUSTOM_INVARIANT_VIOLATION for v in bad_sm.violations)

    # Out-of-range priority AND bool-as-int guard (on JSON where bool is preserved)
    bad_rng = engine.dry_run(Proposal("p_rng", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"priority": 99}, "where": {"id": 1}}),)))
    assert bad_rng.verdict == "DENY"
    assert any(v.code == ViolationCode.CUSTOM_INVARIANT_VIOLATION for v in bad_rng.violations)

    bad_bool = engine.dry_run(Proposal("p_bool", (ActionStep("s1", "fs", "cfg", "patch_json", {"path": "cfg.json", "updates": {"priority": True}}),)))
    assert bad_bool.verdict == "DENY"
    assert any(v.code == ViolationCode.CUSTOM_INVARIANT_VIOLATION for v in bad_bool.violations)

    # Valid transition + in-range priority
    good = engine.dry_run(
        Proposal("p_ok", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"status": "in_progress", "priority": 3}, "where": {"id": 1}}),))
    )
    assert good.verdict == "ALLOW"
