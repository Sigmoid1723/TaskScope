"""Tests for zero-dependency safe YAML subset, patch_yaml, and nested-prefix field hardening."""

from __future__ import annotations

from pathlib import Path

import pytest

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.yaml_subset import dump_yaml, parse_yaml
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
    ViolationCode,
)


def test_yaml_subset_roundtrip_norway_immunity_and_unsafe_rejections() -> None:
    doc = {
        "env": "prod",
        "enabled": True,
        "count": 42,
        "country": "no",
        "answer": "yes",
        "logging": {"level": "INFO", "tags": ["a", "b"]},
    }
    dumped = dump_yaml(doc)
    parsed = parse_yaml(dumped)
    assert parsed == doc
    assert parsed["country"] == "no"
    assert parsed["answer"] == "yes"
    assert parsed["enabled"] is True

    # Comments inside quotes preserved, outside quotes stripped
    commented = '# Header\nenv: "prod#1" # inline comment\ncount: 5\n'
    assert parse_yaml(commented) == {"env": "prod#1", "count": 5}

    for bad in (
        "a: &anchor val\n",
        "a: *alias\n",
        "<<: *base\n",
        "a: !custom tag\n",
        "\tbad: 1\n",
    ):
        with pytest.raises(ValueError):
            parse_yaml(bad)


def test_patch_yaml_preserves_comments_on_rollback_and_blocks_nested_prefix(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir(parents=True)
    orig_yaml = (
        "# Production settings\n"
        "version: 1\n"
        "env: prod\n"
        "owner: \"\"\n"
        "logging:\n"
        "  level: INFO\n"
        "  secret: top_secret\n"
    )
    (tmp_path / "config" / "app.yaml").write_text(orig_yaml, encoding="utf-8")

    manifest = Manifest(
        version="0.1",
        manifest_id="m_yaml",
        limits=BlastRadiusLimits(max_steps=5, max_entities=5),
        resources={
            "cfg": ResourcePolicy(
                resource_id="cfg",
                adapter="fs",
                target="config/app.yaml",
                access="writable",
                allowed_ops=frozenset({"patch_yaml"}),
                writable_fields=frozenset({"env", "owner", "logging"}),
                read_only_fields=frozenset({"version", "logging.secret"}),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"logging.level": "allow_overwrite"},
            )
        },
    )
    engine = TransactionEngine(manifest, {"fs": FilesystemAdapter(tmp_path)})

    # Nested dict smuggling into read-only logging.secret must be blocked!
    smuggled = Proposal(
        "p_smuggle",
        (
            ActionStep(
                "s1",
                "fs",
                "cfg",
                "patch_yaml",
                {"path": "config/app.yaml", "updates": {"logging": {"level": "DEBUG", "secret": "stolen"}}},
            ),
        ),
    )
    d_smug = engine.dry_run(smuggled)
    assert d_smug.verdict == "DENY"
    assert any(v.code == ViolationCode.READ_ONLY_FIELD and v.field == "logging.secret" for v in d_smug.violations)

    # Valid patch_yaml + byte-exact rollback preserving comments
    good = Proposal(
        "p_good",
        (
            ActionStep(
                "s1",
                "fs",
                "cfg",
                "patch_yaml",
                {"path": "config/app.yaml", "updates": {"owner": "alice", "logging.level": "DEBUG"}},
            ),
        ),
    )
    dry = engine.dry_run(good)
    assert dry.verdict == "ALLOW"
    rcpt = engine.commit(good, engine.approve(dry))
    assert rcpt.status == "COMMITTED"
    assert parse_yaml((tmp_path / "config" / "app.yaml").read_text())["owner"] == "alice"

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "ROLLED_BACK"
    assert (tmp_path / "config" / "app.yaml").read_text(encoding="utf-8") == orig_yaml
