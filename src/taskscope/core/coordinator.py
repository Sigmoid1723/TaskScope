"""Honest Cross-Adapter WAL Coordinator & Crash Recovery (SQLite + Filesystem)."""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

from taskscope.adapters.fs import FilesystemAdapter, StagedFileOp
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.adapter import AdapterDryRunOutput, StepWrite, SubstrateAdapter
from taskscope.core.canonical import ABSENT_HASH, sha256_canonical
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.types import (
    ActionStep,
    ApprovalToken,
    CommitReceipt,
    DriftRecord,
    EntityDelta,
    Manifest,
    PendingCommitIntent,
    Proposal,
    RecoveryReport,
    RollbackResult,
    Violation,
)


class SimulatedCrashError(RuntimeError):
    """Raised intentionally in tests to simulate a crash mid-commit."""


def _partition_steps(proposal: Proposal) -> dict[str, tuple[ActionStep, ...]]:
    grouped: dict[str, list[ActionStep]] = {}
    for step in proposal.steps:
        grouped.setdefault(step.adapter, []).append(step)
    return {k: tuple(v) for k, v in grouped.items()}


def _sha256_file(path: Path) -> str:
    if not os.path.lexists(path):
        return ABSENT_HASH
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CrossAdapterCoordinator:
    """WAL-backed coordinator for atomic multi-adapter (SQLite + FS) commits and recovery."""

    def dry_run_multi(
        self,
        manifest: Manifest,
        adapters: dict[str, SubstrateAdapter],
        proposal: Proposal,
    ) -> tuple[AdapterDryRunOutput, dict[str, str]]:
        """Run dry_run on each involved adapter and merge deltas, hashes, and per-adapter diff_hashes."""
        grouped = _partition_steps(proposal)
        all_deltas: list[EntityDelta] = []
        all_writes: list[StepWrite] = []
        all_pre_hashes: dict[str, str] = {}
        all_violations: list[Violation] = []
        adapter_diff_hashes: dict[str, str] = {}
        schema_changed = False

        for adapter_name, steps in grouped.items():
            adapter = adapters.get(adapter_name)
            if adapter is None:
                return (
                    AdapterDryRunOutput(
                        deltas=(),
                        step_writes=(),
                        pre_state_hashes={},
                        execution_error=(steps[0].step_id, f"No adapter registered for '{adapter_name}'"),
                    ),
                    {},
                )
            sub_prop = Proposal(proposal.proposal_id, steps, proposal.untrusted_metadata)
            out = adapter.dry_run(manifest, sub_prop)
            if out.execution_error is not None:
                return out, {}
            if out.violations:
                all_violations.extend(out.violations)
            if out.schema_changed:
                schema_changed = True

            sorted_sub = tuple(sorted(out.deltas, key=lambda d: d.entity_key))
            adapter_diff_hashes[adapter_name] = sha256_canonical(sorted_sub)
            all_deltas.extend(sorted_sub)
            all_writes.extend(out.step_writes)

            for k, v in out.pre_state_hashes.items():
                if k == "schema:__all__":
                    all_pre_hashes[f"schema:{adapter_name}:__all__"] = v
                else:
                    all_pre_hashes[k] = v

        merged = AdapterDryRunOutput(
            deltas=tuple(sorted(all_deltas, key=lambda d: d.entity_key)),
            step_writes=tuple(all_writes),
            pre_state_hashes=all_pre_hashes,
            schema_changed=schema_changed,
            violations=tuple(all_violations),
        )
        return merged, adapter_diff_hashes

    def commit_multi(
        self,
        manifest: Manifest,
        adapters: dict[str, SubstrateAdapter],
        receipt_store: JsonlReceiptStore,
        proposal: Proposal,
        token: ApprovalToken,
        receipt_id: str,
        cur_time: float,
        crash_after_sqlite_commit: bool = False,
    ) -> CommitReceipt:
        """Prepare FS staging, write WAL intent, commit SQLite, then finalize FS."""
        sqlite_adapter = adapters.get("sqlite")
        fs_adapter = adapters.get("fs")
        if not isinstance(sqlite_adapter, SqliteAdapter) or not isinstance(fs_adapter, FilesystemAdapter):
            return receipt_store.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status="ABORTED_ERROR",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error="Cross-adapter commit requires both SqliteAdapter and FilesystemAdapter",
                )
            )

        grouped = _partition_steps(proposal)
        fs_prop = Proposal(proposal.proposal_id, grouped.get("fs", ()), proposal.untrusted_metadata)
        sql_prop = Proposal(proposal.proposal_id, grouped.get("sqlite", ()), proposal.untrusted_metadata)

        fs_pre_h = {k: v for k, v in token.pre_state_hashes.items() if k.startswith("fs:")}
        fs_diff_h = token.adapter_diff_hashes.get("fs", "")

        # 1. Prepare & fsync FS staging files (zero live disk mutation)
        batch = fs_adapter.prepare_staged(manifest, fs_prop, fs_pre_h, fs_diff_h, receipt_id=receipt_id)
        if not batch.ok:
            return receipt_store.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status="REJECTED_TOCTOU" if batch.status == "REJECTED_TOCTOU" else "ABORTED_ERROR",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error=batch.error,
                )
            )

        # 2. Preview SQLite deltas so the WAL intent records exact expected post_state_hashes
        sql_preview = sqlite_adapter.dry_run(manifest, sql_prop)
        if sql_preview.execution_error is not None:
            fs_adapter.cleanup_staged(batch.staged_ops)
            return receipt_store.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status="ABORTED_ERROR",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error=sql_preview.execution_error[1],
                )
            )

        expected_deltas = tuple(sorted(list(sql_preview.deltas) + list(batch.deltas), key=lambda d: d.entity_key))
        expected_post_hashes = {d.entity_key: d.post_hash for d in expected_deltas}
        if "schema:sqlite:__all__" in token.pre_state_hashes:
            expected_post_hashes["schema:sqlite:__all__"] = token.pre_state_hashes["schema:sqlite:__all__"]

        # 3. Write & fsync durable PENDING_COMMIT WAL intent
        intent = PendingCommitIntent(
            receipt_id=receipt_id,
            proposal_id=proposal.proposal_id,
            proposal_hash=sha256_canonical(proposal),
            token_id=token.token_id,
            created_at=cur_time,
            deltas=expected_deltas,
            pre_state_hashes=dict(token.pre_state_hashes),
            post_state_hashes=expected_post_hashes,
            adapter_names=("sqlite", "fs"),
            staged_fs_ops=tuple(op.to_dict() for op in batch.staged_ops),
        )
        receipt_store.append_intent(intent)

        # 4. Commit SQLite (single atomic durability point)
        sql_pre_h = {
            k: v
            for k, v in token.pre_state_hashes.items()
            if k.startswith("sqlite:") or k in ("schema:__all__", "schema:sqlite:__all__")
        }
        sql_diff_h = token.adapter_diff_hashes.get("sqlite", "")
        sql_out = sqlite_adapter.commit_checked(
            manifest,
            sql_prop,
            token,
            expected_diff_hash=sql_diff_h,
            expected_pre_hashes=sql_pre_h,
        )
        if sql_out.status != "COMMITTED":
            fs_adapter.cleanup_staged(batch.staged_ops)
            receipt_store.resolve_intent(receipt_id, sql_out.status)
            return receipt_store.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status=sql_out.status,
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error=sql_out.error,
                )
            )

        if crash_after_sqlite_commit:
            raise SimulatedCrashError("Simulated crash immediately after SQLite commit and before FS replace")

        # 5. Finalize FS atomic replacements
        ok, fs_err = fs_adapter.finalize_staged(batch.staged_ops)
        if not ok:
            fs_adapter.cleanup_staged(batch.staged_ops)
            # Attempt clean SQLite compensating rollback to avoid partial state
            rb = sqlite_adapter.surgical_rollback(
                manifest,
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status="COMMITTED",
                    committed_at=cur_time,
                    deltas=sql_out.deltas,
                    pre_state_hashes=sql_out.pre_state_hashes,
                    post_state_hashes=sql_out.post_state_hashes,
                ),
            )
            if rb.status == "ROLLED_BACK":
                receipt_store.resolve_intent(receipt_id, "ABORTED_ERROR")
                return receipt_store.append(
                    CommitReceipt(
                        receipt_id=receipt_id,
                        proposal_id=proposal.proposal_id,
                        proposal_hash=sha256_canonical(proposal),
                        token_id=token.token_id,
                        status="ABORTED_ERROR",
                        committed_at=cur_time,
                        deltas=(),
                        pre_state_hashes=dict(token.pre_state_hashes),
                        post_state_hashes={},
                        reversibility=token.reversibility,
                        error=f"FS finalize failed ({fs_err}); SQLite rolled back cleanly",
                    )
                )
            receipt_store.resolve_intent(receipt_id, "INCONSISTENT_NEEDS_REVIEW")
            return receipt_store.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=sha256_canonical(proposal),
                    token_id=token.token_id,
                    status="INCONSISTENT_NEEDS_REVIEW",
                    committed_at=cur_time,
                    deltas=expected_deltas,
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes=expected_post_hashes,
                    reversibility=token.reversibility,
                    error=f"FS finalize failed ({fs_err}) and SQLite rollback blocked ({rb.status})",
                )
            )

        combined_deltas = tuple(sorted(list(sql_out.deltas) + list(batch.deltas), key=lambda d: d.entity_key))
        combined_post_h = dict(sql_out.post_state_hashes)
        combined_post_h.update(batch.post_state_hashes)
        receipt_store.resolve_intent(receipt_id, "COMMITTED")
        return receipt_store.append(
            CommitReceipt(
                receipt_id=receipt_id,
                proposal_id=proposal.proposal_id,
                proposal_hash=sha256_canonical(proposal),
                token_id=token.token_id,
                status="COMMITTED",
                committed_at=cur_time,
                deltas=combined_deltas,
                pre_state_hashes=dict(token.pre_state_hashes),
                post_state_hashes=combined_post_h,
                reversibility=token.reversibility,
            )
        )

    def recover(
        self,
        manifest: Manifest,
        adapters: dict[str, SubstrateAdapter],
        receipt_store: JsonlReceiptStore,
    ) -> RecoveryReport:
        """Deterministically recover any unresolved PENDING_COMMIT intents after a crash."""
        sqlite_adapter = adapters.get("sqlite")
        fs_adapter = adapters.get("fs")
        recovered_committed: list[str] = []
        recovered_aborted: list[str] = []
        recovered_rolled_back: list[str] = []
        inconsistent: list[str] = []

        for intent in receipt_store.list_pending_intents():
            staged_ops = [
                StagedFileOp(
                    entity_key=op["entity_key"],
                    rel_path=op["rel_path"],
                    target_path=Path(op["target_path"]),
                    staged_path=Path(op["staged_path"]) if op["staged_path"] is not None else None,
                    kind=op["kind"],
                    pre_hash=op["pre_hash"],
                    post_hash=op["post_hash"],
                )
                for op in intent.staged_fs_ops
            ]

            if not isinstance(sqlite_adapter, SqliteAdapter) or not isinstance(fs_adapter, FilesystemAdapter):
                inconsistent.append(intent.receipt_id)
                continue

            sql_post = {k: v for k, v in intent.post_state_hashes.items() if k.startswith("sqlite:")}
            sql_committed, _ = sqlite_adapter.verify_state_matches(manifest, sql_post)

            if not sql_committed:
                # SQLite did not commit: purge staging files and abort cleanly
                fs_adapter.cleanup_staged(staged_ops)
                receipt_store.resolve_intent(intent.receipt_id, "ABORTED_RECOVERED")
                recovered_aborted.append(intent.receipt_id)
                continue

            # SQLite DID commit: inspect FS targets
            can_roll_forward = True
            fs_untouched = True
            for op in staged_ops:
                cur_h = _sha256_file(op.target_path)
                if cur_h != op.pre_hash:
                    fs_untouched = False
                if cur_h == op.post_hash:
                    continue
                if cur_h == op.pre_hash:
                    if op.kind in ("insert", "update") and (op.staged_path is None or not op.staged_path.exists()):
                        can_roll_forward = False
                else:
                    can_roll_forward = False

            if can_roll_forward:
                ok, err = fs_adapter.finalize_staged(staged_ops)
                if ok:
                    receipt_store.resolve_intent(intent.receipt_id, "RECOVERED_COMMITTED")
                    receipt_store.append(
                        CommitReceipt(
                            receipt_id=intent.receipt_id,
                            proposal_id=intent.proposal_id,
                            proposal_hash=intent.proposal_hash,
                            token_id=intent.token_id,
                            status="RECOVERED_COMMITTED",
                            committed_at=intent.created_at,
                            deltas=intent.deltas,
                            pre_state_hashes=intent.pre_state_hashes,
                            post_state_hashes=intent.post_state_hashes,
                        )
                    )
                    recovered_committed.append(intent.receipt_id)
                    continue

            # Cannot roll forward (e.g., concurrent human edit on FS target):
            # If FS is untouched, roll back SQLite; otherwise mark INCONSISTENT_NEEDS_REVIEW
            fs_adapter.cleanup_staged(staged_ops)
            if fs_untouched:
                sql_deltas = tuple(d for d in intent.deltas if d.adapter == "sqlite")
                rb = sqlite_adapter.surgical_rollback(
                    manifest,
                    CommitReceipt(
                        receipt_id=intent.receipt_id,
                        proposal_id=intent.proposal_id,
                        proposal_hash=intent.proposal_hash,
                        token_id=intent.token_id,
                        status="COMMITTED",
                        committed_at=intent.created_at,
                        deltas=sql_deltas,
                        pre_state_hashes=intent.pre_state_hashes,
                        post_state_hashes=intent.post_state_hashes,
                    ),
                )
                if rb.status == "ROLLED_BACK":
                    receipt_store.resolve_intent(intent.receipt_id, "RECOVERED_ROLLED_BACK")
                    receipt_store.append(
                        CommitReceipt(
                            receipt_id=intent.receipt_id,
                            proposal_id=intent.proposal_id,
                            proposal_hash=intent.proposal_hash,
                            token_id=intent.token_id,
                            status="RECOVERED_ROLLED_BACK",
                            committed_at=intent.created_at,
                            deltas=intent.deltas,
                            pre_state_hashes=intent.pre_state_hashes,
                            post_state_hashes=intent.post_state_hashes,
                        )
                    )
                    recovered_rolled_back.append(intent.receipt_id)
                    continue

            receipt_store.resolve_intent(intent.receipt_id, "INCONSISTENT_NEEDS_REVIEW")
            receipt_store.append(
                CommitReceipt(
                    receipt_id=intent.receipt_id,
                    proposal_id=intent.proposal_id,
                    proposal_hash=intent.proposal_hash,
                    token_id=intent.token_id,
                    status="INCONSISTENT_NEEDS_REVIEW",
                    committed_at=intent.created_at,
                    deltas=intent.deltas,
                    pre_state_hashes=intent.pre_state_hashes,
                    post_state_hashes=intent.post_state_hashes,
                    error="Concurrent modification during crash window prevented automatic roll-forward or rollback",
                )
            )
            inconsistent.append(intent.receipt_id)

        return RecoveryReport(
            recovered_committed=tuple(recovered_committed),
            recovered_aborted=tuple(recovered_aborted),
            recovered_rolled_back=tuple(recovered_rolled_back),
            inconsistent_needs_review=tuple(inconsistent),
        )

    def rollback_multi(
        self,
        manifest: Manifest,
        adapters: dict[str, SubstrateAdapter],
        receipt: CommitReceipt,
    ) -> RollbackResult:
        """Check drift across ALL involved adapters before reverting ANY adapter."""
        now = time.time()
        all_drifted: list[DriftRecord] = []

        sqlite_adapter = adapters.get("sqlite")
        fs_adapter = adapters.get("fs")
        sql_deltas = tuple(d for d in receipt.deltas if d.adapter == "sqlite")
        fs_deltas = tuple(d for d in receipt.deltas if d.adapter == "fs")

        if sql_deltas:
            if not isinstance(sqlite_adapter, SqliteAdapter):
                return RollbackResult(receipt.receipt_id, "ERROR", (), (), now, "Missing SqliteAdapter")
            exp_schema = receipt.post_state_hashes.get(
                "schema:sqlite:__all__",
                receipt.post_state_hashes.get("schema:__all__"),
            )
            all_drifted.extend(sqlite_adapter.check_rollback_drift(manifest, sql_deltas, exp_schema))

        if fs_deltas:
            if not isinstance(fs_adapter, FilesystemAdapter):
                return RollbackResult(receipt.receipt_id, "ERROR", (), (), now, "Missing FilesystemAdapter")
            all_drifted.extend(fs_adapter.check_rollback_drift(manifest, fs_deltas))

        if all_drifted:
            return RollbackResult(
                receipt_id=receipt.receipt_id,
                status="BLOCKED_DRIFT",
                reverted_entities=(),
                drifted_entities=tuple(all_drifted),
                rolled_back_at=now,
                error="Cross-adapter drift detected; rollback aborted with zero mutations",
            )

        reverted: list[str] = []
        if sql_deltas:
            assert isinstance(sqlite_adapter, SqliteAdapter)
            rb_sql = sqlite_adapter.surgical_rollback(manifest, receipt)
            if rb_sql.status != "ROLLED_BACK":
                return rb_sql
            reverted.extend(rb_sql.reverted_entities)

        if fs_deltas:
            assert isinstance(fs_adapter, FilesystemAdapter)
            rb_fs = fs_adapter.surgical_rollback(manifest, receipt)
            if rb_fs.status != "ROLLED_BACK":
                return rb_fs
            reverted.extend(rb_fs.reverted_entities)

        return RollbackResult(
            receipt_id=receipt.receipt_id,
            status="ROLLED_BACK",
            reverted_entities=tuple(reverted),
            drifted_entities=(),
            rolled_back_at=now,
        )
