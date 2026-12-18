"""SubstrateAdapter protocol and adapter output structures."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from taskscope.core.types import (
    ApprovalToken,
    CommitReceipt,
    EntityDelta,
    EntityKey,
    JsonValue,
    Manifest,
    Proposal,
    RollbackResult,
    Violation,
)


@dataclass(frozen=True)
class StepWrite:
    """Tracks which step touched which entity/field for self-conflict detection."""

    step_id: str
    entity_key: EntityKey
    field: str | None  # None for row-level insert/delete
    kind: Literal["insert", "update", "delete"]


@dataclass(frozen=True)
class AdapterDryRunOutput:
    """Raw delta and pre-state hashes returned by an adapter dry-run."""

    deltas: tuple[EntityDelta, ...]
    step_writes: tuple[StepWrite, ...]
    pre_state_hashes: dict[str, str]
    schema_changed: bool = False
    execution_error: tuple[str | None, str] | None = None
    effect_previews: tuple[dict[str, JsonValue], ...] = ()
    violations: tuple[Violation, ...] = ()


@dataclass(frozen=True)
class AdapterCommitOutput:
    """Outcome of an adapter's TOCTOU-checked atomic commit."""

    status: Literal["COMMITTED", "REJECTED_TOCTOU", "ABORTED_ERROR"]
    deltas: tuple[EntityDelta, ...]
    pre_state_hashes: dict[str, str]
    post_state_hashes: dict[str, str]
    error: str | None = None


class SubstrateAdapter(Protocol):
    """Protocol implemented by every mutable state substrate adapter."""

    adapter_name: str

    def dry_run(self, manifest: Manifest, proposal: Proposal) -> AdapterDryRunOutput:
        """Execute proposal in an isolated zero-mutation context and return exact deltas."""
        ...

    def commit_checked(
        self,
        manifest: Manifest,
        proposal: Proposal,
        token: ApprovalToken,
    ) -> AdapterCommitOutput:
        """Atomically verify pre-state & diff against token, then commit."""
        ...

    def surgical_rollback(self, manifest: Manifest, receipt: CommitReceipt) -> RollbackResult:
        """Verify post-state hashes for drift and surgically restore pre-images."""
        ...
