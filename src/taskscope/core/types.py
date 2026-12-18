"""Core substrate-agnostic data model for TaskScope."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from taskscope.core.canonical import normalize_for_json

JsonScalar = None | bool | int | float | str
JsonValue = Any
OpKind = Literal[
    "insert",
    "update",
    "delete",
    "write_file",
    "patch_json",
    "patch_yaml",
    "delete_file",
    "exec_external",
]
OverwritePolicy = Literal["fill_blank_only", "allow_overwrite"]
Reversibility = Literal["reversible", "irreversible"]
IrreversibleGate = Literal["block", "outbox_only", "explicit_human_approval"]
EntityKey = str


class ViolationCode:
    """Standardized violation codes emitted by static and delta verifiers."""

    EMPTY_PROPOSAL = "EMPTY_PROPOSAL"
    SCOPE_EXPIRED = "SCOPE_EXPIRED"
    UNKNOWN_RESOURCE = "UNKNOWN_RESOURCE"
    ADAPTER_MISMATCH = "ADAPTER_MISMATCH"
    BLOCKED_RESOURCE = "BLOCKED_RESOURCE"
    READ_ONLY_TARGET = "READ_ONLY_TARGET"
    OUT_OF_SCOPE_RESOURCE = "OUT_OF_SCOPE_RESOURCE"
    DISALLOWED_OP = "DISALLOWED_OP"
    IRREVERSIBLE_BLOCKED = "IRREVERSIBLE_BLOCKED"
    IRREVERSIBLE_REQUIRES_OUTBOX = "IRREVERSIBLE_REQUIRES_OUTBOX"
    MIXED_REVERSIBILITY_FORBIDDEN = "MIXED_REVERSIBILITY_FORBIDDEN"
    READ_ONLY_FIELD = "READ_ONLY_FIELD"
    PRIMARY_KEY_MUTATION = "PRIMARY_KEY_MUTATION"
    OUT_OF_SCOPE_FIELD = "OUT_OF_SCOPE_FIELD"
    OUT_OF_SCOPE_ENTITY = "OUT_OF_SCOPE_ENTITY"
    OVERWRITE_POPULATED = "OVERWRITE_POPULATED"
    BLAST_RADIUS_EXCEEDED = "BLAST_RADIUS_EXCEEDED"
    SELF_CONFLICT = "SELF_CONFLICT"
    SCHEMA_DRIFT = "SCHEMA_DRIFT"
    INVALID_PARAMS = "INVALID_PARAMS"
    EXECUTION_ERROR = "EXECUTION_ERROR"
    MULTI_ADAPTER_DEFERRED_M2 = "MULTI_ADAPTER_DEFERRED_M2"
    PATH_ESCAPE = "PATH_ESCAPE"
    SYMLINK_ESCAPE = "SYMLINK_ESCAPE"
    CUSTOM_INVARIANT_VIOLATION = "CUSTOM_INVARIANT_VIOLATION"


@dataclass(frozen=True)
class BlastRadiusLimits:
    """Global or narrowed blast-radius bounds."""

    max_steps: int = 20
    max_entities: int = 10
    max_deletes: int = 0
    max_bytes_delta: int = 65_536
    allow_schema_change: bool = False
    allow_self_conflict: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_entities": self.max_entities,
            "max_deletes": self.max_deletes,
            "max_bytes_delta": self.max_bytes_delta,
            "allow_schema_change": self.allow_schema_change,
            "allow_self_conflict": self.allow_self_conflict,
        }


@dataclass(frozen=True)
class ResourcePolicy:
    """Host-declared policy for a single resource (table, path, or external tool)."""

    resource_id: str
    adapter: Literal["sqlite", "fs", "external"]
    target: str
    access: Literal["read_only", "writable", "blocked"]
    allowed_ops: frozenset[OpKind]
    primary_key: tuple[str, ...] | None = None
    writable_fields: frozenset[str] | None = None
    read_only_fields: frozenset[str] = frozenset()
    overwrite_policy: OverwritePolicy = "fill_blank_only"
    field_overwrite_policies: dict[str, OverwritePolicy] = field(default_factory=dict)
    reversibility: Reversibility = "reversible"
    irreversible_gate: IrreversibleGate = "block"

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "adapter": self.adapter,
            "target": self.target,
            "access": self.access,
            "allowed_ops": sorted(self.allowed_ops),
            "primary_key": list(self.primary_key) if self.primary_key is not None else None,
            "writable_fields": sorted(self.writable_fields) if self.writable_fields is not None else None,
            "read_only_fields": sorted(self.read_only_fields),
            "overwrite_policy": self.overwrite_policy,
            "field_overwrite_policies": dict(sorted(self.field_overwrite_policies.items())),
            "reversibility": self.reversibility,
            "irreversible_gate": self.irreversible_gate,
        }


@dataclass(frozen=True)
class Manifest:
    """Host-owned root capability and invariant manifest."""

    version: str
    manifest_id: str
    resources: dict[str, ResourcePolicy]
    limits: BlastRadiusLimits = field(default_factory=BlastRadiusLimits)
    blank_values: tuple[JsonScalar, ...] = (None, "")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "manifest_id": self.manifest_id,
            "resources": {k: self.resources[k].to_canonical_dict() for k in sorted(self.resources)},
            "limits": self.limits.to_canonical_dict(),
            "blank_values": list(self.blank_values),
        }


@dataclass(frozen=True)
class ResourceScope:
    """Per-resource narrowing constraints within a TaskScope."""

    allowed_entity_ids: frozenset[str] | None = None
    allowed_fields: frozenset[str] | None = None
    allowed_ops: frozenset[OpKind] | None = None
    overwrite_policy: OverwritePolicy | None = None
    max_entities: int | None = None
    max_deletes: int | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_entity_ids": sorted(self.allowed_entity_ids) if self.allowed_entity_ids is not None else None,
            "allowed_fields": sorted(self.allowed_fields) if self.allowed_fields is not None else None,
            "allowed_ops": sorted(self.allowed_ops) if self.allowed_ops is not None else None,
            "overwrite_policy": self.overwrite_policy,
            "max_entities": self.max_entities,
            "max_deletes": self.max_deletes,
        }


@dataclass(frozen=True)
class TaskScope:
    """Optional per-request narrowing (monotonically restrictive relative to Manifest)."""

    scope_id: str
    allowed_resources: frozenset[str] | None = None
    resource_scopes: dict[str, ResourceScope] = field(default_factory=dict)
    limits: BlastRadiusLimits | None = None
    expires_at: float | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "scope_id": self.scope_id,
            "allowed_resources": sorted(self.allowed_resources) if self.allowed_resources is not None else None,
            "resource_scopes": {k: self.resource_scopes[k].to_canonical_dict() for k in sorted(self.resource_scopes)},
            "limits": self.limits.to_canonical_dict() if self.limits is not None else None,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class ActionStep:
    """Single typed operation inside an untrusted Proposal."""

    step_id: str
    adapter: str
    resource: str
    op: OpKind
    params: dict[str, JsonValue]

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "adapter": self.adapter,
            "resource": self.resource,
            "op": self.op,
            "params": normalize_for_json(self.params),
        }


@dataclass(frozen=True)
class Proposal:
    """Untrusted structured action plan from an agent, model, or replay trace."""

    proposal_id: str
    steps: tuple[ActionStep, ...]
    untrusted_metadata: dict[str, JsonValue] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        # untrusted_metadata is excluded from trust decisions, but included in proposal_hash
        # so the exact proposal object is bound.
        return {
            "proposal_id": self.proposal_id,
            "steps": [s.to_canonical_dict() for s in self.steps],
            "untrusted_metadata": normalize_for_json(self.untrusted_metadata),
        }


@dataclass(frozen=True)
class FieldDelta:
    """Field-level before/after change within an EntityDelta."""

    field: str
    before: JsonValue
    after: JsonValue

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "before": normalize_for_json(self.before),
            "after": normalize_for_json(self.after),
        }


@dataclass(frozen=True)
class EntityDelta:
    """Exact pre-image / post-image diff for one entity."""

    entity_key: EntityKey
    adapter: str
    resource: str
    entity_id: str
    kind: Literal["insert", "update", "delete"]
    pre_image: dict[str, JsonValue] | None
    post_image: dict[str, JsonValue] | None
    field_deltas: tuple[FieldDelta, ...]
    pre_hash: str
    post_hash: str

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "entity_key": self.entity_key,
            "adapter": self.adapter,
            "resource": self.resource,
            "entity_id": self.entity_id,
            "kind": self.kind,
            "pre_image": normalize_for_json(self.pre_image) if self.pre_image is not None else None,
            "post_image": normalize_for_json(self.post_image) if self.post_image is not None else None,
            "field_deltas": [fd.to_canonical_dict() for fd in self.field_deltas],
            "pre_hash": self.pre_hash,
            "post_hash": self.post_hash,
        }


@dataclass(frozen=True)
class Violation:
    """Single policy or invariant violation."""

    code: str
    message: str
    step_id: str | None = None
    entity_key: EntityKey | None = None
    field: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "step_id": self.step_id,
            "entity_key": self.entity_key,
            "field": self.field,
        }


@dataclass(frozen=True)
class DiffSummary:
    """Aggregate statistics over computed EntityDeltas."""

    entities_affected: int
    inserts: int
    updates: int
    deletes: int
    fields_affected: int
    bytes_delta: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "entities_affected": self.entities_affected,
            "inserts": self.inserts,
            "updates": self.updates,
            "deletes": self.deletes,
            "fields_affected": self.fields_affected,
            "bytes_delta": self.bytes_delta,
        }


@dataclass(frozen=True)
class DryRunResult:
    """Output of zero-mutation dry-run and state-delta verification."""

    proposal_id: str
    proposal_hash: str
    manifest_hash: str
    scope_hash: str | None
    verdict: Literal["ALLOW", "DENY", "ERROR"]
    violations: tuple[Violation, ...]
    deltas: tuple[EntityDelta, ...]
    summary: DiffSummary
    diff_hash: str
    pre_state_hashes: dict[str, str]
    duration_ms: float
    reversibility: Reversibility = "reversible"
    effect_previews: tuple[dict[str, JsonValue], ...] = ()
    adapter_diff_hashes: dict[str, str] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "manifest_hash": self.manifest_hash,
            "scope_hash": self.scope_hash,
            "verdict": self.verdict,
            "violations": [v.to_canonical_dict() for v in self.violations],
            "deltas": [d.to_canonical_dict() for d in self.deltas],
            "summary": self.summary.to_canonical_dict(),
            "diff_hash": self.diff_hash,
            "pre_state_hashes": dict(sorted(self.pre_state_hashes.items())),
            "duration_ms": self.duration_ms,
            "reversibility": self.reversibility,
            "effect_previews": [normalize_for_json(p) for p in self.effect_previews],
            "adapter_diff_hashes": dict(sorted(self.adapter_diff_hashes.items())),
        }


@dataclass(frozen=True)
class ApprovalToken:
    """Host-minted HMAC-SHA256 token binding plan, diff, and pre-state hashes."""

    token_id: str
    proposal_hash: str
    manifest_hash: str
    scope_hash: str | None
    diff_hash: str
    pre_state_hashes: dict[str, str]
    issued_at: float
    expires_at: float
    approved_by: str
    reversibility: Reversibility
    signature: str
    adapter_diff_hashes: dict[str, str] = field(default_factory=dict)

    def payload_for_signing(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "proposal_hash": self.proposal_hash,
            "manifest_hash": self.manifest_hash,
            "scope_hash": self.scope_hash,
            "diff_hash": self.diff_hash,
            "pre_state_hashes": dict(sorted(self.pre_state_hashes.items())),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "approved_by": self.approved_by,
            "reversibility": self.reversibility,
            "adapter_diff_hashes": dict(sorted(self.adapter_diff_hashes.items())),
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        d = self.payload_for_signing()
        d["signature"] = self.signature
        return d


@dataclass(frozen=True)
class CommitReceipt:
    """Durable host-side receipt with self-contained pre/post images for surgical rollback."""

    receipt_id: str
    proposal_id: str
    proposal_hash: str
    token_id: str
    status: Literal[
        "COMMITTED",
        "REJECTED_TOKEN",
        "REJECTED_TOCTOU",
        "ABORTED_ERROR",
        "RECOVERED_COMMITTED",
        "RECOVERED_ROLLED_BACK",
        "INCONSISTENT_NEEDS_REVIEW",
    ]
    committed_at: float
    deltas: tuple[EntityDelta, ...]
    pre_state_hashes: dict[str, str]
    post_state_hashes: dict[str, str]
    reversibility: Reversibility = "reversible"
    error: str | None = None
    receipt_hash: str = ""

    def payload_for_hashing(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "token_id": self.token_id,
            "status": self.status,
            "committed_at": self.committed_at,
            "deltas": [d.to_canonical_dict() for d in self.deltas],
            "pre_state_hashes": dict(sorted(self.pre_state_hashes.items())),
            "post_state_hashes": dict(sorted(self.post_state_hashes.items())),
            "reversibility": self.reversibility,
            "error": self.error,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        d = self.payload_for_hashing()
        d["receipt_hash"] = self.receipt_hash
        return d


@dataclass(frozen=True)
class DriftRecord:
    """Details of post-commit concurrent drift detected during rollback."""

    entity_key: EntityKey
    expected_post_hash: str
    current_hash: str
    changed_fields: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "entity_key": self.entity_key,
            "expected_post_hash": self.expected_post_hash,
            "current_hash": self.current_hash,
            "changed_fields": list(self.changed_fields),
        }


@dataclass(frozen=True)
class RollbackResult:
    """Outcome of a surgical drift-checked rollback."""

    receipt_id: str
    status: Literal[
        "ROLLED_BACK",
        "BLOCKED_DRIFT",
        "ALREADY_ROLLED_BACK",
        "UNSUPPORTED_IRREVERSIBLE",
        "ERROR",
    ]
    reverted_entities: tuple[EntityKey, ...]
    drifted_entities: tuple[DriftRecord, ...]
    rolled_back_at: float
    error: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "status": self.status,
            "reverted_entities": list(self.reverted_entities),
            "drifted_entities": [d.to_canonical_dict() for d in self.drifted_entities],
            "rolled_back_at": self.rolled_back_at,
            "error": self.error,
        }


@dataclass(frozen=True)
class PendingCommitIntent:
    """Durable WAL intent written before committing across multiple adapters."""

    receipt_id: str
    proposal_id: str
    proposal_hash: str
    token_id: str
    created_at: float
    deltas: tuple[EntityDelta, ...]
    pre_state_hashes: dict[str, str]
    post_state_hashes: dict[str, str]
    adapter_names: tuple[str, ...]
    staged_fs_ops: tuple[dict[str, Any], ...]
    status: str = "PENDING_COMMIT"

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "token_id": self.token_id,
            "created_at": self.created_at,
            "deltas": [d.to_canonical_dict() for d in self.deltas],
            "pre_state_hashes": dict(sorted(self.pre_state_hashes.items())),
            "post_state_hashes": dict(sorted(self.post_state_hashes.items())),
            "adapter_names": list(self.adapter_names),
            "staged_fs_ops": [normalize_for_json(op) for op in self.staged_fs_ops],
            "status": self.status,
        }


@dataclass(frozen=True)
class RecoveryReport:
    """Summary of deterministic crash recovery over unresolved WAL intents."""

    recovered_committed: tuple[str, ...]
    recovered_aborted: tuple[str, ...]
    recovered_rolled_back: tuple[str, ...]
    inconsistent_needs_review: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "recovered_committed": list(self.recovered_committed),
            "recovered_aborted": list(self.recovered_aborted),
            "recovered_rolled_back": list(self.recovered_rolled_back),
            "inconsistent_needs_review": list(self.inconsistent_needs_review),
        }
