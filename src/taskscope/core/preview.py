"""Human-readable diff preview formatter for DryRunResult."""

from __future__ import annotations

from typing import Any

from taskscope.core.types import DryRunResult


def _truncate_val(val: Any, max_len: int = 120) -> str:
    if isinstance(val, bytes):
        return f"<bytes len={len(val)}>"
    s = repr(val)
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def format_dry_run_preview(result: DryRunResult) -> str:
    """Format a DryRunResult as a crisp human-readable approval preview."""
    lines: list[str] = [
        f"Proposal: {result.proposal_id} | Verdict: {result.verdict} | Reversibility: {result.reversibility.upper()}",
        f"Duration: {result.duration_ms:.2f} ms | Diff Hash: {result.diff_hash[:16]}...",
    ]

    if result.reversibility == "irreversible" and result.effect_previews:
        lines.append("WARNING: Irreversible external side effect (requires explicit human: approval):")
        for ep in result.effect_previews:
            lines.append(
                f"  - step={ep.get('step_id')} resource={ep.get('resource')} "
                f"op={ep.get('op')} params_hash={str(ep.get('params_hash', ''))[:16]}..."
            )

    s = result.summary
    lines.append(
        f"Summary: {s.entities_affected} entities "
        f"(+{s.inserts} ~{s.updates} -{s.deletes}), "
        f"{s.fields_affected} fields, {s.bytes_delta} bytes"
    )

    if result.deltas:
        lines.append("Deltas:")
        for d in result.deltas:
            lines.append(f"  [{d.kind.upper()}] {d.entity_key}")
            if d.field_deltas:
                for fd in d.field_deltas:
                    lines.append(
                        f"    {fd.field}: {_truncate_val(fd.before)} -> {_truncate_val(fd.after)}"
                    )
            elif d.kind == "delete" and d.pre_image is not None:
                lines.append(f"    (pre_hash={d.pre_hash[:16]}...)")

    if result.violations:
        lines.append("Violations:")
        for v in result.violations:
            loc_parts = [p for p in (v.step_id, v.entity_key, v.field) if p is not None]
            loc = f" ({', '.join(loc_parts)})" if loc_parts else ""
            lines.append(f"  - [{v.code}]{loc}: {v.message}")

    return "\n".join(lines)
