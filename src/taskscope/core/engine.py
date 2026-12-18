"""Core TransactionEngine orchestrating dry-run, approval, commit, and surgical rollback."""

from __future__ import annotations

import time
import uuid
from typing import Sequence

from taskscope.core.adapter import SubstrateAdapter
from taskscope.core.canonical import sha256_canonical
from taskscope.core.coordinator import CrossAdapterCoordinator
from taskscope.core.policy import check_proposal_static, resolve_effective_policy
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.tokens import TokenService
from taskscope.core.types import (
    ApprovalToken,
    CommitReceipt,
    DiffSummary,
    DryRunResult,
    Manifest,
    Proposal,
    RecoveryReport,
    Reversibility,
    RollbackResult,
    TaskScope,
)
from taskscope.core.verifier import DeltaInvariant, compute_diff_summary, verify_deltas

_EMPTY_SUMMARY = DiffSummary(
    entities_affected=0,
    inserts=0,
    updates=0,
    deletes=0,
    fields_affected=0,
    bytes_delta=0,
)


class TransactionEngine:
    """Deterministic host boundary between untrusted proposals and mutable state."""

    def __init__(
        self,
        manifest: Manifest,
        adapters: dict[str, SubstrateAdapter],
        token_service: TokenService | None = None,
        receipt_store: JsonlReceiptStore | None = None,
        invariants: Sequence[DeltaInvariant] = (),
    ) -> None:
        self._manifest = manifest
        self._adapters = dict(adapters)
        self._tokens = token_service if token_service is not None else TokenService()
        self._receipts = receipt_store if receipt_store is not None else JsonlReceiptStore()
        self._coordinator = CrossAdapterCoordinator()
        self._invariants = tuple(invariants)

    @property
    def manifest(self) -> Manifest:
        return self._manifest

    @property
    def receipt_store(self) -> JsonlReceiptStore:
        return self._receipts

    def dry_run(
        self,
        proposal: Proposal,
        scope: TaskScope | None = None,
        now: float | None = None,
    ) -> DryRunResult:
        """Execute zero-mutation dry-run and verify state-delta invariants."""
        t0 = time.perf_counter_ns()
        proposal_hash = sha256_canonical(proposal)
        manifest_hash = sha256_canonical(self._manifest)
        scope_hash = sha256_canonical(scope) if scope is not None else None

        effective = resolve_effective_policy(self._manifest, scope)
        static_violations = check_proposal_static(effective, proposal, now=now)
        if static_violations:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return DryRunResult(
                proposal_id=proposal.proposal_id,
                proposal_hash=proposal_hash,
                manifest_hash=manifest_hash,
                scope_hash=scope_hash,
                verdict="DENY",
                violations=static_violations,
                deltas=(),
                summary=_EMPTY_SUMMARY,
                diff_hash=sha256_canonical(()),
                pre_state_hashes={},
                duration_ms=elapsed_ms,
            )

        first_res = self._manifest.resources[proposal.steps[0].resource]
        reversibility: Reversibility = first_res.reversibility

        if reversibility == "irreversible":
            # explicit_human_approval gate: emit non-mutating effect preview
            previews = tuple(
                {
                    "step_id": s.step_id,
                    "resource": s.resource,
                    "op": s.op,
                    "params_hash": sha256_canonical(s.params),
                }
                for s in proposal.steps
            )
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            return DryRunResult(
                proposal_id=proposal.proposal_id,
                proposal_hash=proposal_hash,
                manifest_hash=manifest_hash,
                scope_hash=scope_hash,
                verdict="ALLOW",
                violations=(),
                deltas=(),
                summary=_EMPTY_SUMMARY,
                diff_hash=sha256_canonical(previews),
                pre_state_hashes={},
                duration_ms=elapsed_ms,
                reversibility="irreversible",
                effect_previews=previews,
            )

        adapters_used = {self._manifest.resources[s.resource].adapter for s in proposal.steps}
        if len(adapters_used) > 1:
            output, adapter_diff_hashes = self._coordinator.dry_run_multi(
                self._manifest, self._adapters, proposal
            )
        else:
            adapter_name = first_res.adapter
            adapter = self._adapters.get(adapter_name)
            if adapter is None:
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                return DryRunResult(
                    proposal_id=proposal.proposal_id,
                    proposal_hash=proposal_hash,
                    manifest_hash=manifest_hash,
                    scope_hash=scope_hash,
                    verdict="ERROR",
                    violations=(),
                    deltas=(),
                    summary=_EMPTY_SUMMARY,
                    diff_hash=sha256_canonical(()),
                    pre_state_hashes={},
                    duration_ms=elapsed_ms,
                )
            output = adapter.dry_run(self._manifest, proposal)
            sorted_sub = tuple(sorted(output.deltas, key=lambda d: d.entity_key))
            adapter_diff_hashes = {adapter_name: sha256_canonical(sorted_sub)}

        sorted_deltas = tuple(sorted(output.deltas, key=lambda d: d.entity_key))
        normalized_output = type(output)(
            deltas=sorted_deltas,
            step_writes=output.step_writes,
            pre_state_hashes=output.pre_state_hashes,
            schema_changed=output.schema_changed,
            execution_error=output.execution_error,
            effect_previews=output.effect_previews,
            violations=output.violations,
        )
        delta_violations = verify_deltas(effective, normalized_output, invariants=self._invariants)
        summary = compute_diff_summary(sorted_deltas)
        diff_hash = sha256_canonical(sorted_deltas)

        if output.execution_error is not None:
            verdict = "ERROR"
        elif delta_violations:
            verdict = "DENY"
        else:
            verdict = "ALLOW"

        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return DryRunResult(
            proposal_id=proposal.proposal_id,
            proposal_hash=proposal_hash,
            manifest_hash=manifest_hash,
            scope_hash=scope_hash,
            verdict=verdict,
            violations=delta_violations,
            deltas=sorted_deltas,
            summary=summary,
            diff_hash=diff_hash,
            pre_state_hashes=dict(output.pre_state_hashes),
            duration_ms=elapsed_ms,
            reversibility=reversibility,
            effect_previews=output.effect_previews,
            adapter_diff_hashes=adapter_diff_hashes,
        )

    def approve(
        self,
        dry_run: DryRunResult,
        approved_by: str = "policy:auto",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> ApprovalToken:
        """Mint an ApprovalToken for an ALLOWed DryRunResult."""
        return self._tokens.mint(dry_run, approved_by=approved_by, ttl_seconds=ttl_seconds, now=now)

    def commit(
        self,
        proposal: Proposal,
        token: ApprovalToken,
        scope: TaskScope | None = None,
        now: float | None = None,
        crash_after_sqlite_commit: bool = False,
    ) -> CommitReceipt:
        """Verify ApprovalToken and commit atomically with TOCTOU protection."""
        receipt_id = f"rcpt_{uuid.uuid4().hex}"
        proposal_hash = sha256_canonical(proposal)
        cur_time = time.time() if now is None else now

        ok, err = self._tokens.verify(
            token,
            proposal,
            self._manifest,
            scope=scope,
            now=cur_time,
            consume=True,
        )
        if not ok:
            return self._receipts.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=proposal_hash,
                    token_id=token.token_id,
                    status="REJECTED_TOKEN",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error=err,
                )
            )

        effective = resolve_effective_policy(self._manifest, scope)
        static_violations = check_proposal_static(effective, proposal, now=cur_time)
        if static_violations:
            return self._receipts.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=proposal_hash,
                    token_id=token.token_id,
                    status="REJECTED_TOKEN",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error="; ".join(v.message for v in static_violations),
                )
            )

        adapters_used = {self._manifest.resources[s.resource].adapter for s in proposal.steps}
        if len(adapters_used) > 1:
            return self._coordinator.commit_multi(
                self._manifest,
                self._adapters,
                self._receipts,
                proposal,
                token,
                receipt_id,
                cur_time,
                crash_after_sqlite_commit=crash_after_sqlite_commit,
            )

        first_res = self._manifest.resources[proposal.steps[0].resource]
        adapter = self._adapters.get(first_res.adapter)
        if adapter is None:
            return self._receipts.append(
                CommitReceipt(
                    receipt_id=receipt_id,
                    proposal_id=proposal.proposal_id,
                    proposal_hash=proposal_hash,
                    token_id=token.token_id,
                    status="ABORTED_ERROR",
                    committed_at=cur_time,
                    deltas=(),
                    pre_state_hashes=dict(token.pre_state_hashes),
                    post_state_hashes={},
                    reversibility=token.reversibility,
                    error=f"No adapter registered for '{first_res.adapter}'",
                )
            )

        commit_out = adapter.commit_checked(self._manifest, proposal, token)
        return self._receipts.append(
            CommitReceipt(
                receipt_id=receipt_id,
                proposal_id=proposal.proposal_id,
                proposal_hash=proposal_hash,
                token_id=token.token_id,
                status=commit_out.status,
                committed_at=cur_time,
                deltas=commit_out.deltas,
                pre_state_hashes=commit_out.pre_state_hashes,
                post_state_hashes=commit_out.post_state_hashes,
                reversibility=token.reversibility,
                error=commit_out.error,
            )
        )

    def rollback(self, receipt_id: str) -> RollbackResult:
        """Surgically undo a committed receipt if no post-commit drift occurred."""
        now = time.time()
        receipt = self._receipts.get(receipt_id)
        if receipt is None:
            return RollbackResult(
                receipt_id=receipt_id,
                status="ERROR",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
                error=f"Unknown receipt_id '{receipt_id}'",
            )
        if receipt.status not in ("COMMITTED", "RECOVERED_COMMITTED"):
            return RollbackResult(
                receipt_id=receipt_id,
                status="ERROR",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
                error=f"Cannot rollback receipt with status={receipt.status}",
            )
        if receipt.reversibility == "irreversible":
            return RollbackResult(
                receipt_id=receipt_id,
                status="UNSUPPORTED_IRREVERSIBLE",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
                error="Irreversible external actions cannot be rolled back",
            )
        if self._receipts.is_rolled_back(receipt_id):
            return RollbackResult(
                receipt_id=receipt_id,
                status="ALREADY_ROLLED_BACK",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
            )
        if not receipt.deltas:
            res = RollbackResult(
                receipt_id=receipt_id,
                status="ROLLED_BACK",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
            )
            self._receipts.mark_rolled_back(receipt_id, res)
            return res

        delta_adapters = {d.adapter for d in receipt.deltas}
        if len(delta_adapters) > 1:
            res = self._coordinator.rollback_multi(self._manifest, self._adapters, receipt)
        else:
            adapter_name = receipt.deltas[0].adapter
            adapter = self._adapters.get(adapter_name)
            if adapter is None:
                return RollbackResult(
                    receipt_id=receipt_id,
                    status="ERROR",
                    reverted_entities=(),
                    drifted_entities=(),
                    rolled_back_at=now,
                    error=f"No adapter registered for '{adapter_name}'",
                )
            res = adapter.surgical_rollback(self._manifest, receipt)
        if res.status == "ROLLED_BACK":
            self._receipts.mark_rolled_back(receipt_id, res)
        return res

    def recover(self) -> RecoveryReport:
        """Recover any unresolved cross-adapter WAL intents after a crash."""
        return self._coordinator.recover(self._manifest, self._adapters, self._receipts)
