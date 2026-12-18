"""Tests for Manifest/TaskScope intersection, ScopeTemplate, static checks, and DeltaVerifier."""

from __future__ import annotations

from taskscope.core.adapter import AdapterDryRunOutput, StepWrite
from taskscope.core.canonical import ABSENT_HASH, sha256_canonical
from taskscope.core.policy import ScopeTemplate, check_proposal_static, resolve_effective_policy
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    EntityDelta,
    FieldDelta,
    Manifest,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    TaskScope,
    ViolationCode,
)
from taskscope.core.verifier import verify_deltas


def _make_manifest() -> Manifest:
    return Manifest(
        version="0.1",
        manifest_id="m1",
        limits=BlastRadiusLimits(max_steps=5, max_entities=3, max_deletes=0),
        resources={
            "tasks": ResourcePolicy(
                resource_id="tasks",
                adapter="sqlite",
                target="tasks",
                access="writable",
                allowed_ops=frozenset({"insert", "update"}),
                primary_key=("id",),
                writable_fields=frozenset({"title", "status", "assignee"}),
                read_only_fields=frozenset({"created_at"}),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"status": "allow_overwrite"},
            ),
            "audit": ResourcePolicy(
                resource_id="audit",
                adapter="sqlite",
                target="audit",
                access="read_only",
                allowed_ops=frozenset(),
            ),
        },
    )


def test_scope_cannot_widen_manifest() -> None:
    manifest = _make_manifest()
    widening_scope = TaskScope(
        scope_id="wide",
        limits=BlastRadiusLimits(max_steps=999, max_entities=999, max_deletes=999, allow_schema_change=True),
        resource_scopes={
            "tasks": ResourceScope(
                allowed_ops=frozenset({"insert", "update", "delete"}),
                allowed_fields=frozenset({"title", "created_at", "secret"}),
                overwrite_policy="allow_overwrite",
            )
        },
    )
    eff = resolve_effective_policy(manifest, widening_scope)
    assert eff.limits.max_steps == 5
    assert eff.limits.max_entities == 3
    assert eff.limits.max_deletes == 0
    assert not eff.limits.allow_schema_change
    assert eff.resources["tasks"].allowed_ops == frozenset({"insert", "update"})
    assert eff.resources["tasks"].allowed_fields == frozenset({"title"})
    assert eff.resources["tasks"].effective_overwrite_policy("assignee") == "fill_blank_only"
    assert eff.resources["tasks"].effective_overwrite_policy("status") == "allow_overwrite"


def test_scope_template_binds_entities() -> None:
    tmpl = ScopeTemplate(
        template_id="triage",
        allowed_resources=frozenset({"tasks"}),
        resource_scopes={"tasks": ResourceScope(allowed_fields=frozenset({"status", "assignee"}))},
        ttl_seconds=60.0,
    )
    scope = tmpl.bind("sc_1", entity_ids=frozenset({"42"}))
    assert scope.resource_scopes["tasks"].allowed_entity_ids == frozenset({"42"})
    assert scope.expires_at is not None


def test_static_allows_pk_on_insert_blocks_on_update() -> None:
    manifest = _make_manifest()
    eff = resolve_effective_policy(manifest, None)

    ins = Proposal("p1", (ActionStep("s1", "sqlite", "tasks", "insert", {"values": {"id": 10, "title": "Hello"}}),))
    assert check_proposal_static(eff, ins) == ()

    upd_pk = Proposal(
        "p2",
        (ActionStep("s1", "sqlite", "tasks", "update", {"values": {"id": 11}, "where": {"id": 10}}),),
    )
    viols = check_proposal_static(eff, upd_pk)
    assert any(v.code == ViolationCode.PRIMARY_KEY_MUTATION for v in viols)


def test_delta_verifier_catches_all_invariants() -> None:
    manifest = _make_manifest()
    scope = TaskScope(
        scope_id="sc",
        resource_scopes={"tasks": ResourceScope(allowed_entity_ids=frozenset({"1"}))},
    )
    eff = resolve_effective_policy(manifest, scope)

    # Out-of-scope entity + populated overwrite + self-conflict + schema drift
    d1 = EntityDelta(
        entity_key="sqlite:tasks#2",
        adapter="sqlite",
        resource="tasks",
        entity_id="2",
        kind="update",
        pre_image={"id": 2, "assignee": "alice"},
        post_image={"id": 2, "assignee": "bob"},
        field_deltas=(FieldDelta("assignee", "alice", "bob"),),
        pre_hash=sha256_canonical({"id": 2, "assignee": "alice"}),
        post_hash=sha256_canonical({"id": 2, "assignee": "bob"}),
    )
    d2 = EntityDelta(
        entity_key="sqlite:audit#9",
        adapter="sqlite",
        resource="audit",
        entity_id="9",
        kind="insert",
        pre_image=None,
        post_image={"id": 9},
        field_deltas=(),
        pre_hash=ABSENT_HASH,
        post_hash=sha256_canonical({"id": 9}),
    )
    out = AdapterDryRunOutput(
        deltas=(d1, d2),
        step_writes=(
            StepWrite("s1", "sqlite:tasks#2", "assignee", "update"),
            StepWrite("s2", "sqlite:tasks#2", "assignee", "update"),
        ),
        pre_state_hashes={},
        schema_changed=True,
    )
    codes = {v.code for v in verify_deltas(eff, out)}
    assert ViolationCode.SCHEMA_DRIFT in codes
    assert ViolationCode.SELF_CONFLICT in codes
    assert ViolationCode.OUT_OF_SCOPE_ENTITY in codes
    assert ViolationCode.OVERWRITE_POPULATED in codes
    assert ViolationCode.READ_ONLY_TARGET in codes
