"""Substrate-agnostic State-Delta invariant verifier."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from taskscope.core.adapter import AdapterDryRunOutput
from taskscope.core.canonical import canonical_bytes, is_blank, typed_equal
from taskscope.core.policy import EffectivePolicy, matches_field_or_ancestor
from taskscope.core.types import (
    DiffSummary,
    EntityDelta,
    OpKind,
    Violation,
    ViolationCode,
)


def _delta_kind_allowed(adapter: str, kind: str, allowed_ops: frozenset[OpKind]) -> bool:
    if adapter == "sqlite":
        return kind in allowed_ops
    if adapter == "fs":
        if kind == "insert":
            return "write_file" in allowed_ops
        if kind == "update":
            return "write_file" in allowed_ops or "patch_json" in allowed_ops or "patch_yaml" in allowed_ops
        if kind == "delete":
            return "delete_file" in allowed_ops
    return kind in allowed_ops


def compute_diff_summary(deltas: tuple[EntityDelta, ...]) -> DiffSummary:
    """Compute aggregate delta metrics over sorted EntityDeltas."""
    inserts = 0
    updates = 0
    deletes = 0
    fields_affected = 0
    bytes_delta = 0

    for d in deltas:
        if d.kind == "insert":
            inserts += 1
            fields_affected += len(d.field_deltas)
            if d.post_image is not None:
                bytes_delta += len(canonical_bytes(d.post_image))
        elif d.kind == "delete":
            deletes += 1
            if d.pre_image is not None:
                bytes_delta += len(canonical_bytes(d.pre_image))
        elif d.kind == "update":
            updates += 1
            fields_affected += len(d.field_deltas)
            bytes_delta += sum(len(canonical_bytes(fd.after)) for fd in d.field_deltas)

    return DiffSummary(
        entities_affected=len(deltas),
        inserts=inserts,
        updates=updates,
        deletes=deletes,
        fields_affected=fields_affected,
        bytes_delta=bytes_delta,
    )


@dataclass(frozen=True)
class DeltaInvariant:
    """Host-registered custom invariant evaluated over computed EntityDeltas."""

    name: str
    check: Callable[[tuple[EntityDelta, ...], EffectivePolicy], Sequence[Violation]]


def allowed_transitions_invariant(
    resource_id: str,
    field: str,
    transitions: dict[Any, frozenset[Any]],
) -> DeltaInvariant:
    """Enforce legal state-machine transitions on updates to (resource_id, field)."""

    def _check(deltas: tuple[EntityDelta, ...], _effective: EffectivePolicy) -> list[Violation]:
        violations: list[Violation] = []
        for delta in deltas:
            if delta.resource != resource_id or delta.kind != "update":
                continue
            for fd in delta.field_deltas:
                if fd.field != field:
                    continue
                allowed_next = transitions.get(fd.before, frozenset())
                if fd.after not in allowed_next:
                    violations.append(
                        Violation(
                            code=ViolationCode.CUSTOM_INVARIANT_VIOLATION,
                            message=(
                                f"Transition {fd.before!r} -> {fd.after!r} on '{resource_id}.{field}' "
                                f"is forbidden by invariant 'allowed_transitions:{resource_id}.{field}'"
                            ),
                            entity_key=delta.entity_key,
                            field=field,
                        )
                    )
        return violations

    return DeltaInvariant(name=f"allowed_transitions:{resource_id}.{field}", check=_check)


def field_range_invariant(
    resource_id: str,
    field: str,
    *,
    min_value: int | float | None = None,
    max_value: int | float | None = None,
) -> DeltaInvariant:
    """Enforce numeric bounds on inserts/updates to (resource_id, field)."""

    def _check(deltas: tuple[EntityDelta, ...], _effective: EffectivePolicy) -> list[Violation]:
        violations: list[Violation] = []
        for delta in deltas:
            if delta.resource != resource_id or delta.kind not in ("insert", "update"):
                continue
            for fd in delta.field_deltas:
                if fd.field != field:
                    continue
                val = fd.after
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    violations.append(
                        Violation(
                            code=ViolationCode.CUSTOM_INVARIANT_VIOLATION,
                            message=f"Field '{resource_id}.{field}' must be numeric, got {type(val).__name__}",
                            entity_key=delta.entity_key,
                            field=field,
                        )
                    )
                    continue
                if (min_value is not None and val < min_value) or (max_value is not None and val > max_value):
                    violations.append(
                        Violation(
                            code=ViolationCode.CUSTOM_INVARIANT_VIOLATION,
                            message=(
                                f"Value {val!r} on '{resource_id}.{field}' violates range "
                                f"[{min_value}, {max_value}]"
                            ),
                            entity_key=delta.entity_key,
                            field=field,
                        )
                    )
        return violations

    return DeltaInvariant(name=f"field_range:{resource_id}.{field}", check=_check)


def verify_deltas(
    effective: EffectivePolicy,
    output: AdapterDryRunOutput,
    invariants: Sequence[DeltaInvariant] = (),
) -> tuple[Violation, ...]:
    """Verify all state-delta invariants on computed EntityDeltas."""
    violations: list[Violation] = []

    if output.violations:
        violations.extend(output.violations)

    if output.execution_error is not None:
        step_id, msg = output.execution_error
        violations.append(
            Violation(
                code=ViolationCode.EXECUTION_ERROR,
                message=msg,
                step_id=step_id,
            )
        )
        return tuple(violations)

    if output.schema_changed and not effective.limits.allow_schema_change:
        violations.append(
            Violation(
                code=ViolationCode.SCHEMA_DRIFT,
                message="Proposal altered database schema, which is forbidden by policy",
            )
        )

    # Self-conflict detection across distinct steps
    if not effective.limits.allow_self_conflict:
        entity_steps: dict[str, set[str]] = defaultdict(set)
        entity_delete_steps: dict[str, set[str]] = defaultdict(set)
        field_steps: dict[tuple[str, str], set[str]] = defaultdict(set)

        for sw in output.step_writes:
            entity_steps[sw.entity_key].add(sw.step_id)
            if sw.kind == "delete":
                entity_delete_steps[sw.entity_key].add(sw.step_id)
            if sw.field is not None:
                field_steps[(sw.entity_key, sw.field)].add(sw.step_id)

        reported_self_conflicts: set[tuple[str, str | None]] = set()
        for ekey, del_steps in entity_delete_steps.items():
            if len(entity_steps[ekey]) > 1 and (ekey, None) not in reported_self_conflicts:
                reported_self_conflicts.add((ekey, None))
                violations.append(
                    Violation(
                        code=ViolationCode.SELF_CONFLICT,
                        message=f"Multiple steps conflict on deleting/mutating '{ekey}'",
                        entity_key=ekey,
                    )
                )

        for (ekey, fname), steps in field_steps.items():
            if len(steps) > 1 and (ekey, fname) not in reported_self_conflicts:
                reported_self_conflicts.add((ekey, fname))
                violations.append(
                    Violation(
                        code=ViolationCode.SELF_CONFLICT,
                        message=f"Multiple steps mutate '{ekey}.{fname}'",
                        entity_key=ekey,
                        field=fname,
                    )
                )

    per_res_entities: dict[str, int] = defaultdict(int)
    per_res_deletes: dict[str, int] = defaultdict(int)

    for delta in output.deltas:
        eff_rp = effective.resources.get(delta.resource)
        if eff_rp is None:
            violations.append(
                Violation(
                    code=ViolationCode.UNKNOWN_RESOURCE,
                    message=f"Delta mutated undeclared resource '{delta.resource}'",
                    entity_key=delta.entity_key,
                )
            )
            continue

        rp = eff_rp.policy
        if rp.access == "blocked":
            violations.append(
                Violation(
                    code=ViolationCode.BLOCKED_RESOURCE,
                    message=f"Delta mutated blocked resource '{delta.resource}'",
                    entity_key=delta.entity_key,
                )
            )
            continue

        if rp.access == "read_only":
            violations.append(
                Violation(
                    code=ViolationCode.READ_ONLY_TARGET,
                    message=f"Delta mutated read-only resource '{delta.resource}'",
                    entity_key=delta.entity_key,
                )
            )
            continue

        if not eff_rp.in_scope:
            violations.append(
                Violation(
                    code=ViolationCode.OUT_OF_SCOPE_RESOURCE,
                    message=f"Delta mutated out-of-scope resource '{delta.resource}'",
                    entity_key=delta.entity_key,
                )
            )

        if not _delta_kind_allowed(delta.adapter, delta.kind, eff_rp.allowed_ops):
            violations.append(
                Violation(
                    code=ViolationCode.DISALLOWED_OP,
                    message=f"Delta operation '{delta.kind}' is disallowed on '{delta.resource}'",
                    entity_key=delta.entity_key,
                )
            )

        if eff_rp.allowed_entity_ids is not None and delta.entity_id not in eff_rp.allowed_entity_ids:
            violations.append(
                Violation(
                    code=ViolationCode.OUT_OF_SCOPE_ENTITY,
                    message=f"Entity '{delta.entity_id}' on '{delta.resource}' is outside TaskScope",
                    entity_key=delta.entity_key,
                )
            )

        per_res_entities[delta.resource] += 1
        if delta.kind == "delete":
            per_res_deletes[delta.resource] += 1

        pk_set = set(rp.primary_key or ())
        for fd in delta.field_deltas:
            if delta.kind == "update" and fd.field in pk_set:
                violations.append(
                    Violation(
                        code=ViolationCode.PRIMARY_KEY_MUTATION,
                        message=f"Delta mutated primary key field '{fd.field}' on '{delta.entity_key}'",
                        entity_key=delta.entity_key,
                        field=fd.field,
                    )
                )
                continue

            if not (delta.kind == "insert" and fd.field in pk_set):
                if matches_field_or_ancestor(fd.field, rp.read_only_fields):
                    violations.append(
                        Violation(
                            code=ViolationCode.READ_ONLY_FIELD,
                            message=f"Delta mutated read-only field '{fd.field}' on '{delta.entity_key}'",
                            entity_key=delta.entity_key,
                            field=fd.field,
                        )
                    )
                elif eff_rp.allowed_fields is not None and not matches_field_or_ancestor(
                    fd.field, eff_rp.allowed_fields
                ):
                    violations.append(
                        Violation(
                            code=ViolationCode.OUT_OF_SCOPE_FIELD,
                            message=f"Delta mutated out-of-scope field '{fd.field}' on '{delta.entity_key}'",
                            entity_key=delta.entity_key,
                            field=fd.field,
                        )
                    )

            if delta.kind == "update":
                ow = eff_rp.effective_overwrite_policy(fd.field)
                if ow == "fill_blank_only":
                    if not is_blank(fd.before, effective.manifest.blank_values) and not typed_equal(fd.before, fd.after):
                        violations.append(
                            Violation(
                                code=ViolationCode.OVERWRITE_POPULATED,
                                message=(
                                    f"Field '{fd.field}' on '{delta.entity_key}' is populated "
                                    "and policy requires fill_blank_only"
                                ),
                                entity_key=delta.entity_key,
                                field=fd.field,
                            )
                        )

    # Per-resource blast radius
    for res_id, count in per_res_entities.items():
        eff_rp = effective.resources.get(res_id)
        if eff_rp is not None:
            if eff_rp.max_entities is not None and count > eff_rp.max_entities:
                violations.append(
                    Violation(
                        code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                        message=f"Resource '{res_id}' affected {count} entities, exceeding max_entities={eff_rp.max_entities}",
                    )
                )
            del_count = per_res_deletes.get(res_id, 0)
            if eff_rp.max_deletes is not None and del_count > eff_rp.max_deletes:
                violations.append(
                    Violation(
                        code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                        message=f"Resource '{res_id}' deleted {del_count} entities, exceeding max_deletes={eff_rp.max_deletes}",
                    )
                )

    # Global blast radius
    summary = compute_diff_summary(output.deltas)
    if summary.entities_affected > effective.limits.max_entities:
        violations.append(
            Violation(
                code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                message=f"Affected {summary.entities_affected} entities, exceeding max_entities={effective.limits.max_entities}",
            )
        )
    if summary.deletes > effective.limits.max_deletes:
        violations.append(
            Violation(
                code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                message=f"Deleted {summary.deletes} entities, exceeding max_deletes={effective.limits.max_deletes}",
            )
        )
    if summary.bytes_delta > effective.limits.max_bytes_delta:
        violations.append(
            Violation(
                code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                message=f"Delta size {summary.bytes_delta} bytes exceeds max_bytes_delta={effective.limits.max_bytes_delta}",
            )
        )

    for inv in invariants:
        violations.extend(inv.check(output.deltas, effective))

    return tuple(violations)
