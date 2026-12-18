"""Host policy resolution (Manifest intersect TaskScope), ScopeTemplate, and static checks."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from taskscope.core.types import (
    BlastRadiusLimits,
    Manifest,
    OpKind,
    OverwritePolicy,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    TaskScope,
    Violation,
    ViolationCode,
)


@dataclass(frozen=True)
class ScopeTemplate:
    """Reusable host-defined template that produces a bounded TaskScope from trusted context."""

    template_id: str
    allowed_resources: frozenset[str] | None = None
    resource_scopes: dict[str, ResourceScope] = field(default_factory=dict)
    limits: BlastRadiusLimits | None = None
    ttl_seconds: float | None = None

    def bind(
        self,
        scope_id: str,
        *,
        entity_ids: frozenset[str] | None = None,
        resource_entity_ids: dict[str, frozenset[str]] | None = None,
        expires_at: float | None = None,
    ) -> TaskScope:
        """Bind runtime entity IDs into a concrete TaskScope without widening template bounds."""
        bound_scopes: dict[str, ResourceScope] = {}
        target_resources = set(self.resource_scopes.keys())
        if resource_entity_ids:
            target_resources.update(resource_entity_ids.keys())

        for res_id in target_resources:
            base = self.resource_scopes.get(res_id, ResourceScope())
            extra_ids: frozenset[str] | None = None
            if resource_entity_ids and res_id in resource_entity_ids:
                extra_ids = resource_entity_ids[res_id]
            elif entity_ids is not None:
                extra_ids = entity_ids

            if base.allowed_entity_ids is not None and extra_ids is not None:
                merged_ids: frozenset[str] | None = base.allowed_entity_ids & extra_ids
            elif base.allowed_entity_ids is not None:
                merged_ids = base.allowed_entity_ids
            else:
                merged_ids = extra_ids

            bound_scopes[res_id] = ResourceScope(
                allowed_entity_ids=merged_ids,
                allowed_fields=base.allowed_fields,
                allowed_ops=base.allowed_ops,
                overwrite_policy=base.overwrite_policy,
                max_entities=base.max_entities,
                max_deletes=base.max_deletes,
            )

        resolved_exp = expires_at
        if resolved_exp is None and self.ttl_seconds is not None:
            resolved_exp = time.time() + self.ttl_seconds

        return TaskScope(
            scope_id=scope_id,
            allowed_resources=self.allowed_resources,
            resource_scopes=bound_scopes,
            limits=self.limits,
            expires_at=resolved_exp,
        )


@dataclass(frozen=True)
class EffectiveResourcePolicy:
    """Monotonically narrowed policy for one resource."""

    policy: ResourcePolicy
    in_scope: bool
    allowed_ops: frozenset[OpKind]
    allowed_fields: frozenset[str] | None  # None means all non-read-only fields allowed
    allowed_entity_ids: frozenset[str] | None
    scope_overwrite_policy: OverwritePolicy | None
    max_entities: int | None
    max_deletes: int | None

    def effective_overwrite_policy(self, field_name: str) -> OverwritePolicy:
        base: OverwritePolicy | None = self.policy.field_overwrite_policies.get(field_name)
        if base is None and "." in field_name:
            parts = field_name.split(".")
            for i in range(len(parts) - 1, 0, -1):
                prefix = ".".join(parts[:i])
                if prefix in self.policy.field_overwrite_policies:
                    base = self.policy.field_overwrite_policies[prefix]
                    break
        if base is None:
            base = self.policy.overwrite_policy
        if base == "fill_blank_only" or self.scope_overwrite_policy == "fill_blank_only":
            return "fill_blank_only"
        return "allow_overwrite"


def matches_field_or_ancestor(field_name: str, field_set: frozenset[str]) -> bool:
    """Return True if field_name or any dot-separated ancestor prefix is in field_set."""
    if field_name in field_set:
        return True
    if "." in field_name:
        parts = field_name.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if ".".join(parts[:i]) in field_set:
                return True
    return False


def _flatten_update_keys(updates: dict[object, object], prefix: str = "") -> list[str]:
    keys: list[str] = []
    for k, v in updates.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and v:
            keys.extend(_flatten_update_keys(v, key))
        else:
            keys.append(key)
    return keys


@dataclass(frozen=True)
class EffectivePolicy:
    """Resolved intersection of Manifest and optional TaskScope."""

    manifest: Manifest
    scope: TaskScope | None
    limits: BlastRadiusLimits
    resources: dict[str, EffectiveResourcePolicy]


def _intersect_optional_sets(a: frozenset[str] | None, b: frozenset[str] | None) -> frozenset[str] | None:
    if a is None:
        return b
    if b is None:
        return a
    return a & b


def _min_optional_int(a: int | None, b: int | None) -> int | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def resolve_effective_policy(manifest: Manifest, scope: TaskScope | None) -> EffectivePolicy:
    """Compute strict monotonic intersection of Manifest and optional TaskScope."""
    if scope is not None and scope.limits is not None:
        ml = manifest.limits
        sl = scope.limits
        limits = BlastRadiusLimits(
            max_steps=min(ml.max_steps, sl.max_steps),
            max_entities=min(ml.max_entities, sl.max_entities),
            max_deletes=min(ml.max_deletes, sl.max_deletes),
            max_bytes_delta=min(ml.max_bytes_delta, sl.max_bytes_delta),
            allow_schema_change=ml.allow_schema_change and sl.allow_schema_change,
            allow_self_conflict=ml.allow_self_conflict and sl.allow_self_conflict,
        )
    else:
        limits = manifest.limits

    eff_resources: dict[str, EffectiveResourcePolicy] = {}
    for res_id, rp in manifest.resources.items():
        in_scope = True
        if scope is not None and scope.allowed_resources is not None:
            in_scope = res_id in scope.allowed_resources

        rs = scope.resource_scopes.get(res_id) if scope is not None else None
        allowed_ops = rp.allowed_ops & rs.allowed_ops if (rs is not None and rs.allowed_ops is not None) else rp.allowed_ops

        allowed_fields = _intersect_optional_sets(
            rp.writable_fields,
            rs.allowed_fields if rs is not None else None,
        )
        if allowed_fields is not None:
            allowed_fields = allowed_fields - rp.read_only_fields

        scope_ow: OverwritePolicy | None = None
        if rs is not None and rs.overwrite_policy == "fill_blank_only":
            scope_ow = "fill_blank_only"

        eff_resources[res_id] = EffectiveResourcePolicy(
            policy=rp,
            in_scope=in_scope,
            allowed_ops=allowed_ops,
            allowed_fields=allowed_fields,
            allowed_entity_ids=rs.allowed_entity_ids if rs is not None else None,
            scope_overwrite_policy=scope_ow,
            max_entities=_min_optional_int(limits.max_entities, rs.max_entities if rs is not None else None),
            max_deletes=_min_optional_int(limits.max_deletes, rs.max_deletes if rs is not None else None),
        )

    return EffectivePolicy(
        manifest=manifest,
        scope=scope,
        limits=limits,
        resources=eff_resources,
    )


def check_proposal_static(
    effective: EffectivePolicy,
    proposal: Proposal,
    now: float | None = None,
) -> tuple[Violation, ...]:
    """Run pre-execution static checks over Proposal against EffectivePolicy."""
    violations: list[Violation] = []
    cur_time = time.time() if now is None else now

    if effective.scope is not None and effective.scope.expires_at is not None:
        if cur_time > effective.scope.expires_at:
            violations.append(
                Violation(
                    code=ViolationCode.SCOPE_EXPIRED,
                    message=f"TaskScope '{effective.scope.scope_id}' has expired",
                )
            )

    if not proposal.steps:
        violations.append(
            Violation(
                code=ViolationCode.EMPTY_PROPOSAL,
                message="Proposal contains no action steps",
            )
        )
        return tuple(violations)

    if len(proposal.steps) > effective.limits.max_steps:
        violations.append(
            Violation(
                code=ViolationCode.BLAST_RADIUS_EXCEEDED,
                message=f"Proposal has {len(proposal.steps)} steps, exceeding max_steps={effective.limits.max_steps}",
            )
        )

    reversibilities: set[str] = set()
    adapters_seen: set[str] = set()

    for step in proposal.steps:
        adapters_seen.add(step.adapter)
        eff_rp = effective.resources.get(step.resource)
        if eff_rp is None:
            violations.append(
                Violation(
                    code=ViolationCode.UNKNOWN_RESOURCE,
                    message=f"Resource '{step.resource}' is not declared in manifest",
                    step_id=step.step_id,
                )
            )
            continue

        rp = eff_rp.policy
        if step.adapter != rp.adapter:
            violations.append(
                Violation(
                    code=ViolationCode.ADAPTER_MISMATCH,
                    message=f"Step adapter '{step.adapter}' does not match resource adapter '{rp.adapter}'",
                    step_id=step.step_id,
                )
            )

        if rp.access == "blocked":
            violations.append(
                Violation(
                    code=ViolationCode.BLOCKED_RESOURCE,
                    message=f"Resource '{step.resource}' is blocked",
                    step_id=step.step_id,
                )
            )
            continue

        if rp.access == "read_only":
            violations.append(
                Violation(
                    code=ViolationCode.READ_ONLY_TARGET,
                    message=f"Resource '{step.resource}' is read-only",
                    step_id=step.step_id,
                )
            )
            continue

        if not eff_rp.in_scope:
            violations.append(
                Violation(
                    code=ViolationCode.OUT_OF_SCOPE_RESOURCE,
                    message=f"Resource '{step.resource}' is outside TaskScope",
                    step_id=step.step_id,
                )
            )

        if step.op not in eff_rp.allowed_ops:
            violations.append(
                Violation(
                    code=ViolationCode.DISALLOWED_OP,
                    message=f"Operation '{step.op}' is not allowed on resource '{step.resource}'",
                    step_id=step.step_id,
                )
            )

        reversibilities.add(rp.reversibility)
        if rp.reversibility == "irreversible":
            if rp.irreversible_gate == "block":
                violations.append(
                    Violation(
                        code=ViolationCode.IRREVERSIBLE_BLOCKED,
                        message=f"Irreversible resource '{step.resource}' is blocked by host policy",
                        step_id=step.step_id,
                    )
                )
            elif rp.irreversible_gate == "outbox_only":
                violations.append(
                    Violation(
                        code=ViolationCode.IRREVERSIBLE_REQUIRES_OUTBOX,
                        message=f"Resource '{step.resource}' requires host outbox pattern instead of direct execution",
                        step_id=step.step_id,
                    )
                )

        # Static parameter field inspection for insert/update and patch_json
        if step.op in ("insert", "update"):
            values = step.params.get("values")
            if isinstance(values, dict):
                pk_set = set(rp.primary_key or ())
                for field_name in values:
                    if step.op == "update" and field_name in pk_set:
                        violations.append(
                            Violation(
                                code=ViolationCode.PRIMARY_KEY_MUTATION,
                                message=f"Cannot mutate primary key field '{field_name}' on update",
                                step_id=step.step_id,
                                field=field_name,
                            )
                        )
                        continue
                    if step.op == "insert" and field_name in pk_set:
                        # PK value is allowed on insert; entity_id scope is checked on delta
                        continue
                    if matches_field_or_ancestor(field_name, rp.read_only_fields):
                        violations.append(
                            Violation(
                                code=ViolationCode.READ_ONLY_FIELD,
                                message=f"Field '{field_name}' on '{step.resource}' is read-only",
                                step_id=step.step_id,
                                field=field_name,
                            )
                        )
                        continue
                    if eff_rp.allowed_fields is not None and not matches_field_or_ancestor(
                        field_name, eff_rp.allowed_fields
                    ):
                        violations.append(
                            Violation(
                                code=ViolationCode.OUT_OF_SCOPE_FIELD,
                                message=f"Field '{field_name}' on '{step.resource}' is outside allowed fields",
                                step_id=step.step_id,
                                field=field_name,
                            )
                        )
        elif step.op in ("patch_json", "patch_yaml"):
            updates = step.params.get("updates")
            deletes = step.params.get("deletes")
            touched_keys: list[str] = []
            if isinstance(updates, dict):
                touched_keys.extend(_flatten_update_keys(updates))
            if isinstance(deletes, list):
                touched_keys.extend(str(k) for k in deletes)
            for field_name in touched_keys:
                parts = field_name.split(".")
                if not field_name or any(not p or not p.strip() for p in parts):
                    violations.append(
                        Violation(
                            code=ViolationCode.INVALID_PARAMS,
                            message=f"Malformed dotted field key '{field_name}'",
                            step_id=step.step_id,
                            field=field_name,
                        )
                    )
                    continue
                if matches_field_or_ancestor(field_name, rp.read_only_fields):
                    violations.append(
                        Violation(
                            code=ViolationCode.READ_ONLY_FIELD,
                            message=f"Field '{field_name}' on '{step.resource}' is read-only",
                            step_id=step.step_id,
                            field=field_name,
                        )
                    )
                elif eff_rp.allowed_fields is not None and not matches_field_or_ancestor(
                    field_name, eff_rp.allowed_fields
                ):
                    violations.append(
                        Violation(
                            code=ViolationCode.OUT_OF_SCOPE_FIELD,
                            message=f"Field '{field_name}' on '{step.resource}' is outside allowed fields",
                            step_id=step.step_id,
                            field=field_name,
                        )
                    )

    if len(reversibilities) > 1:
        violations.append(
            Violation(
                code=ViolationCode.MIXED_REVERSIBILITY_FORBIDDEN,
                message="Mixing reversible and irreversible steps in a single proposal is forbidden",
            )
        )

    return tuple(violations)
