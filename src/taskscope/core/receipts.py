"""Host-isolated append-only JSONL CommitReceipt store."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from taskscope.core.canonical import canonical_dumps, denormalize_from_json, sha256_canonical
from taskscope.core.types import (
    CommitReceipt,
    EntityDelta,
    FieldDelta,
    PendingCommitIntent,
    RollbackResult,
)

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of verifying tamper-evident hash chain in JsonlReceiptStore."""

    valid: bool
    entries_checked: int
    broken_at_seq: int | None = None
    error: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries_checked": self.entries_checked,
            "broken_at_seq": self.broken_at_seq,
            "error": self.error,
        }


def _deserialize_entity_delta(raw: dict[str, Any]) -> EntityDelta:
    return EntityDelta(
        entity_key=raw["entity_key"],
        adapter=raw["adapter"],
        resource=raw["resource"],
        entity_id=raw["entity_id"],
        kind=raw["kind"],
        pre_image=denormalize_from_json(raw["pre_image"]),
        post_image=denormalize_from_json(raw["post_image"]),
        field_deltas=tuple(
            FieldDelta(
                field=fd["field"],
                before=denormalize_from_json(fd["before"]),
                after=denormalize_from_json(fd["after"]),
            )
            for fd in raw["field_deltas"]
        ),
        pre_hash=raw["pre_hash"],
        post_hash=raw["post_hash"],
    )


def _deserialize_receipt(raw: dict[str, Any]) -> CommitReceipt:
    return CommitReceipt(
        receipt_id=raw["receipt_id"],
        proposal_id=raw["proposal_id"],
        proposal_hash=raw["proposal_hash"],
        token_id=raw["token_id"],
        status=raw["status"],
        committed_at=raw["committed_at"],
        deltas=tuple(_deserialize_entity_delta(d) for d in raw["deltas"]),
        pre_state_hashes=dict(raw["pre_state_hashes"]),
        post_state_hashes=dict(raw["post_state_hashes"]),
        reversibility=raw.get("reversibility", "reversible"),
        error=raw.get("error"),
        receipt_hash=raw["receipt_hash"],
    )


class JsonlReceiptStore:
    """Append-only receipt store backed by a JSONL file or in-memory log."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else None
        self._receipts: dict[str, CommitReceipt] = {}
        self._order: list[str] = []
        self._rolled_back: dict[str, RollbackResult] = {}
        self._pending_intents: dict[str, PendingCommitIntent] = {}
        self._seq: int = 0
        self._last_entry_hash: str = GENESIS_HASH
        self._in_memory_log: list[dict[str, Any]] = []

        if self._path is not None and self._path.exists():
            self._load()

    def _load(self) -> None:
        assert self._path is not None
        with self._path.open("r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                record = json.loads(stripped)
                if "seq" in record and "entry_hash" in record:
                    self._seq = int(record["seq"])
                    self._last_entry_hash = str(record["entry_hash"])
                rec_type = record.get("record_type")
                if rec_type == "commit":
                    receipt = _deserialize_receipt(record["receipt"])
                    expected = sha256_canonical(receipt.payload_for_hashing())
                    if receipt.receipt_hash != expected:
                        raise ValueError(f"Receipt '{receipt.receipt_id}' failed integrity hash check")
                    self._receipts[receipt.receipt_id] = receipt
                    if receipt.receipt_id not in self._order:
                        self._order.append(receipt.receipt_id)
                elif rec_type == "rollback":
                    rid = record["receipt_id"]
                    self._rolled_back[rid] = RollbackResult(
                        receipt_id=rid,
                        status=record["status"],
                        reverted_entities=tuple(record["reverted_entities"]),
                        drifted_entities=(),
                        rolled_back_at=record["rolled_back_at"],
                        error=record.get("error"),
                    )
                elif rec_type == "intent":
                    raw_i = record["intent"]
                    intent = PendingCommitIntent(
                        receipt_id=raw_i["receipt_id"],
                        proposal_id=raw_i["proposal_id"],
                        proposal_hash=raw_i["proposal_hash"],
                        token_id=raw_i["token_id"],
                        created_at=raw_i["created_at"],
                        deltas=tuple(_deserialize_entity_delta(d) for d in raw_i["deltas"]),
                        pre_state_hashes=dict(raw_i["pre_state_hashes"]),
                        post_state_hashes=dict(raw_i["post_state_hashes"]),
                        adapter_names=tuple(raw_i["adapter_names"]),
                        staged_fs_ops=tuple(raw_i["staged_fs_ops"]),
                        status=raw_i.get("status", "PENDING_COMMIT"),
                    )
                    self._pending_intents[intent.receipt_id] = intent
                elif rec_type == "intent_resolved":
                    self._pending_intents.pop(record["receipt_id"], None)

    def _append_line(self, obj: dict[str, Any]) -> None:
        entry = dict(obj)
        self._seq += 1
        entry["seq"] = self._seq
        entry["prev_entry_hash"] = self._last_entry_hash
        entry_hash = sha256_canonical(entry)
        entry["entry_hash"] = entry_hash
        self._last_entry_hash = entry_hash

        if self._path is None:
            self._in_memory_log.append(entry)
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as f:
            f.write(canonical_dumps(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def verify_chain(self) -> ChainVerificationResult:
        """Verify monotonic seq, prev_entry_hash, entry_hash, and commit receipt_hash across all log entries."""
        entries: list[dict[str, Any]] = []
        if self._path is None:
            entries = list(self._in_memory_log)
        elif self._path.exists():
            with self._path.open("r", encoding="utf-8") as f:
                for idx, line in enumerate(f, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        entries.append(json.loads(stripped))
                    except json.JSONDecodeError as exc:
                        return ChainVerificationResult(
                            valid=False,
                            entries_checked=idx - 1,
                            broken_at_seq=idx,
                            error=f"Invalid JSON at line {idx}: {exc}",
                        )

        expected_seq = 0
        expected_prev = GENESIS_HASH
        for record in entries:
            expected_seq += 1
            seq = record.get("seq")
            prev_h = record.get("prev_entry_hash")
            entry_h = record.get("entry_hash")
            if seq != expected_seq:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_at_seq=expected_seq,
                    error=f"Sequence gap/reorder: expected seq={expected_seq}, got {seq!r}",
                )
            if prev_h != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_at_seq=expected_seq,
                    error=f"Broken prev_entry_hash at seq={expected_seq}",
                )
            payload = {k: v for k, v in record.items() if k != "entry_hash"}
            recomputed = sha256_canonical(payload)
            if entry_h != recomputed:
                return ChainVerificationResult(
                    valid=False,
                    entries_checked=expected_seq - 1,
                    broken_at_seq=expected_seq,
                    error=f"Tampered entry_hash at seq={expected_seq}",
                )
            if record.get("record_type") == "commit":
                receipt = _deserialize_receipt(record["receipt"])
                if receipt.receipt_hash != sha256_canonical(receipt.payload_for_hashing()):
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=expected_seq - 1,
                        broken_at_seq=expected_seq,
                        error=f"Tampered commit receipt_hash at seq={expected_seq}",
                    )
            expected_prev = str(entry_h)

        return ChainVerificationResult(valid=True, entries_checked=expected_seq)

    @classmethod
    def verify_file(cls, path: str | Path) -> ChainVerificationResult:
        """Verify a JSONL receipt log file on disk without loading receipts into memory."""
        store = cls(path=None)
        store._path = Path(path)
        return store.verify_chain()

    def append(self, receipt: CommitReceipt) -> CommitReceipt:
        """Seal receipt with receipt_hash and store it."""
        digest = sha256_canonical(receipt.payload_for_hashing())
        sealed = CommitReceipt(
            receipt_id=receipt.receipt_id,
            proposal_id=receipt.proposal_id,
            proposal_hash=receipt.proposal_hash,
            token_id=receipt.token_id,
            status=receipt.status,
            committed_at=receipt.committed_at,
            deltas=receipt.deltas,
            pre_state_hashes=receipt.pre_state_hashes,
            post_state_hashes=receipt.post_state_hashes,
            reversibility=receipt.reversibility,
            error=receipt.error,
            receipt_hash=digest,
        )
        self._receipts[sealed.receipt_id] = sealed
        self._order.append(sealed.receipt_id)
        self._append_line({"record_type": "commit", "receipt": sealed.to_canonical_dict()})
        return sealed

    def get(self, receipt_id: str) -> CommitReceipt | None:
        return self._receipts.get(receipt_id)

    def mark_rolled_back(self, receipt_id: str, result: RollbackResult) -> None:
        self._rolled_back[receipt_id] = result
        self._append_line(
            {
                "record_type": "rollback",
                "receipt_id": receipt_id,
                "status": result.status,
                "reverted_entities": list(result.reverted_entities),
                "rolled_back_at": result.rolled_back_at,
                "error": result.error,
            }
        )

    def is_rolled_back(self, receipt_id: str) -> bool:
        return receipt_id in self._rolled_back

    def list_receipts(self) -> list[CommitReceipt]:
        return [self._receipts[rid] for rid in self._order]

    def append_intent(self, intent: PendingCommitIntent) -> None:
        """Persist a durable PENDING_COMMIT WAL intent before cross-adapter commit."""
        self._pending_intents[intent.receipt_id] = intent
        self._append_line({"record_type": "intent", "intent": intent.to_canonical_dict()})

    def resolve_intent(self, receipt_id: str, final_status: str) -> None:
        """Mark a WAL intent resolved once commit or recovery completes."""
        self._pending_intents.pop(receipt_id, None)
        self._append_line(
            {
                "record_type": "intent_resolved",
                "receipt_id": receipt_id,
                "final_status": final_status,
            }
        )

    def list_pending_intents(self) -> list[PendingCommitIntent]:
        """Return unresolved PENDING_COMMIT intents."""
        return list(self._pending_intents.values())
