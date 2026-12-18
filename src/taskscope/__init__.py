"""TaskScope: State-Aware Safe Action Layer and reproducible benchmark for AI agents."""

from taskscope.adapters.external import (
    ExternalActionAdapter,
    OutboxDispatchReport,
    SqliteOutboxDispatcher,
)
from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.policy import ScopeTemplate
from taskscope.core.preview import format_dry_run_preview
from taskscope.core.receipts import ChainVerificationResult, JsonlReceiptStore
from taskscope.core.serialization import (
    manifest_from_dict,
    manifest_to_dict,
    proposal_from_dict,
    proposal_to_dict,
    scope_from_dict,
    scope_to_dict,
)
from taskscope.core.tokens import TokenService
from taskscope.core.types import (
    ActionStep,
    ApprovalToken,
    BlastRadiusLimits,
    CommitReceipt,
    DryRunResult,
    Manifest,
    Proposal,
    RecoveryReport,
    ResourcePolicy,
    ResourceScope,
    RollbackResult,
    TaskScope,
    ViolationCode,
)
from taskscope.core.verifier import (
    DeltaInvariant,
    allowed_transitions_invariant,
    field_range_invariant,
)
from taskscope.integrations.agent_loop import (
    ApprovalDecision,
    SafeToolRunner,
    TurnExecutionResult,
)
from taskscope.mcp.bridge import McpSafeBridge, McpToolSpec, tool_specs_from_manifest
from taskscope.onboarding import guard_sqlite, guard_workspace

__version__ = "0.4.0"

__all__ = [
    "ActionStep",
    "ApprovalDecision",
    "ApprovalToken",
    "BlastRadiusLimits",
    "ChainVerificationResult",
    "CommitReceipt",
    "DeltaInvariant",
    "DryRunResult",
    "ExternalActionAdapter",
    "FilesystemAdapter",
    "JsonlReceiptStore",
    "Manifest",
    "McpSafeBridge",
    "McpToolSpec",
    "OutboxDispatchReport",
    "Proposal",
    "RecoveryReport",
    "ResourcePolicy",
    "ResourceScope",
    "RollbackResult",
    "SafeToolRunner",
    "ScopeTemplate",
    "SqliteAdapter",
    "SqliteOutboxDispatcher",
    "TaskScope",
    "TokenService",
    "TransactionEngine",
    "TurnExecutionResult",
    "ViolationCode",
    "__version__",
    "allowed_transitions_invariant",
    "field_range_invariant",
    "format_dry_run_preview",
    "guard_sqlite",
    "guard_workspace",
    "manifest_from_dict",
    "manifest_to_dict",
    "proposal_from_dict",
    "proposal_to_dict",
    "scope_from_dict",
    "scope_to_dict",
    "tool_specs_from_manifest",
]
