"""Tests for HMAC ApprovalTokens and append-only JSONL ReceiptStore."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from taskscope.core.canonical import sha256_canonical
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.tokens import TokenService
from taskscope.core.types import (
    ActionStep,
    CommitReceipt,
    DiffSummary,
    DryRunResult,
    Manifest,
    Proposal,
    ResourcePolicy,
)


def _sample_objects() -> tuple[Manifest, Proposal, DryRunResult]:
    manifest = Manifest(
        version="0.1",
        manifest_id="m1",
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"update"}),
            )
        },
    )
    proposal = Proposal("p1", (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"a": 1}, "where": {"id": 1}}),))
    dry = DryRunResult(
        proposal_id="p1",
        proposal_hash=sha256_canonical(proposal),
        manifest_hash=sha256_canonical(manifest),
        scope_hash=None,
        verdict="ALLOW",
        violations=(),
        deltas=(),
        summary=DiffSummary(0, 0, 0, 0, 0, 0),
        diff_hash=sha256_canonical(()),
        pre_state_hashes={},
        duration_ms=1.0,
    )
    return manifest, proposal, dry


def test_token_tamper_expiry_and_replay() -> None:
    manifest, proposal, dry = _sample_objects()
    svc = TokenService(secret_key=b"0" * 32, default_ttl_seconds=10.0)
    tok = svc.mint(dry, now=1000.0)

    # Tampered signature fails
    bad_tok = replace(tok, signature="deadbeef")
    ok, _ = svc.verify(bad_tok, proposal, manifest, now=1001.0)
    assert not ok

    # Expired fails
    ok, _ = svc.verify(tok, proposal, manifest, now=1011.0)
    assert not ok

    # Valid + consume succeeds once, then replay fails
    ok, _ = svc.verify(tok, proposal, manifest, now=1005.0, consume=True)
    assert ok
    ok2, err2 = svc.verify(tok, proposal, manifest, now=1005.0, consume=True)
    assert not ok2
    assert err2 is not None and "already been used" in err2


def test_irreversible_token_requires_human_approver() -> None:
    _manifest, _proposal, dry = _sample_objects()
    irrev = replace(dry, reversibility="irreversible")
    svc = TokenService()
    with pytest.raises(ValueError):
        svc.mint(irrev, approved_by="policy:auto")
    tok = svc.mint(irrev, approved_by="human:alice")
    assert tok.approved_by == "human:alice"


def test_jsonl_receipt_store_persistence_and_integrity(tmp_path: Path) -> None:
    log_path = tmp_path / "receipts.jsonl"
    store = JsonlReceiptStore(log_path)
    rcpt = CommitReceipt(
        receipt_id="r1",
        proposal_id="p1",
        proposal_hash="abc",
        token_id="t1",
        status="COMMITTED",
        committed_at=1000.0,
        deltas=(),
        pre_state_hashes={},
        post_state_hashes={},
    )
    sealed = store.append(rcpt)
    assert sealed.receipt_hash != ""

    # Reload from disk
    reloaded = JsonlReceiptStore(log_path)
    got = reloaded.get("r1")
    assert got is not None
    assert got.receipt_hash == sealed.receipt_hash

    # Tamper detection
    log_path.write_text(log_path.read_text().replace('"p1"', '"p_tampered"'), encoding="utf-8")
    with pytest.raises(ValueError):
        JsonlReceiptStore(log_path)
