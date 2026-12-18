"""Zero-dependency multi-provider agent tool loop integrations for TaskScope."""

from taskscope.integrations.agent_loop import (
    ApprovalDecision,
    SafeToolRunner,
    TurnExecutionResult,
    normalize_provider_tool_calls,
)

__all__ = [
    "ApprovalDecision",
    "SafeToolRunner",
    "TurnExecutionResult",
    "normalize_provider_tool_calls",
]
