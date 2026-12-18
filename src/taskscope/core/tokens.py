"""Cryptographic HMAC-SHA256 ApprovalToken minting and single-use verification."""

from __future__ import annotations

import hmac
import secrets
import time
import uuid

from taskscope.core.canonical import hmac_sha256_canonical, sha256_canonical
from taskscope.core.types import ApprovalToken, DryRunResult, Manifest, Proposal, TaskScope


class TokenService:
    """Host-owned service for minting and verifying single-use ApprovalTokens."""

    def __init__(
        self,
        secret_key: bytes | None = None,
        default_ttl_seconds: float = 300.0,
    ) -> None:
        self._secret_key = secret_key if secret_key is not None else secrets.token_bytes(32)
        self._default_ttl_seconds = default_ttl_seconds
        self._spent_token_ids: set[str] = set()

    def mint(
        self,
        dry_run: DryRunResult,
        approved_by: str = "policy:auto",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> ApprovalToken:
        """Mint an HMAC-signed ApprovalToken bound to dry-run plan, diff, and pre-state hashes."""
        if dry_run.verdict != "ALLOW":
            raise ValueError(f"Cannot mint ApprovalToken for DryRunResult with verdict={dry_run.verdict}")
        if dry_run.reversibility == "irreversible" and not approved_by.startswith("human:"):
            raise ValueError("Irreversible proposals require explicit human approval (approved_by='human:...')")

        issued_at = time.time() if now is None else now
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        token_id = f"tok_{uuid.uuid4().hex}"

        unsigned = ApprovalToken(
            token_id=token_id,
            proposal_hash=dry_run.proposal_hash,
            manifest_hash=dry_run.manifest_hash,
            scope_hash=dry_run.scope_hash,
            diff_hash=dry_run.diff_hash,
            pre_state_hashes=dict(dry_run.pre_state_hashes),
            issued_at=issued_at,
            expires_at=issued_at + ttl,
            approved_by=approved_by,
            reversibility=dry_run.reversibility,
            signature="",
            adapter_diff_hashes=dict(dry_run.adapter_diff_hashes),
        )
        sig = hmac_sha256_canonical(self._secret_key, unsigned.payload_for_signing())
        return ApprovalToken(
            token_id=unsigned.token_id,
            proposal_hash=unsigned.proposal_hash,
            manifest_hash=unsigned.manifest_hash,
            scope_hash=unsigned.scope_hash,
            diff_hash=unsigned.diff_hash,
            pre_state_hashes=unsigned.pre_state_hashes,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            approved_by=unsigned.approved_by,
            reversibility=unsigned.reversibility,
            signature=sig,
            adapter_diff_hashes=unsigned.adapter_diff_hashes,
        )

    def verify(
        self,
        token: ApprovalToken,
        proposal: Proposal,
        manifest: Manifest,
        scope: TaskScope | None = None,
        now: float | None = None,
        consume: bool = False,
    ) -> tuple[bool, str | None]:
        """Verify token signature, expiry, replay status, and bound hashes."""
        expected_sig = hmac_sha256_canonical(self._secret_key, token.payload_for_signing())
        if not hmac.compare_digest(token.signature, expected_sig):
            return False, "Invalid approval token signature"

        cur_time = time.time() if now is None else now
        if cur_time > token.expires_at:
            return False, "Approval token has expired"

        if token.token_id in self._spent_token_ids:
            return False, f"Approval token '{token.token_id}' has already been used"

        proposal_hash = sha256_canonical(proposal)
        if not hmac.compare_digest(token.proposal_hash, proposal_hash):
            return False, "Approval token proposal_hash mismatch"

        manifest_hash = sha256_canonical(manifest)
        if not hmac.compare_digest(token.manifest_hash, manifest_hash):
            return False, "Approval token manifest_hash mismatch"

        scope_hash = sha256_canonical(scope) if scope is not None else None
        if token.scope_hash != scope_hash:
            return False, "Approval token scope_hash mismatch"

        if token.reversibility == "irreversible" and not token.approved_by.startswith("human:"):
            return False, "Irreversible token missing human approval"

        if consume:
            self._spent_token_ids.add(token.token_id)

        return True, None
