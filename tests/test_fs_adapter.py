"""Tests for FilesystemAdapter: confinement, symlink escapes, patch_json, TOCTOU, and rollback."""

from __future__ import annotations

import json
import os
from pathlib import Path

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import (
    ActionStep,
    BlastRadiusLimits,
    Manifest,
    Proposal,
    ResourcePolicy,
    ResourceScope,
    TaskScope,
    ViolationCode,
)


def _fs_manifest() -> Manifest:
    return Manifest(
        version="0.1",
        manifest_id="m_fs",
        limits=BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=5),
        resources={
            "cfg": ResourcePolicy(
                resource_id="cfg",
                adapter="fs",
                target="config/app.json",
                access="writable",
                allowed_ops=frozenset({"patch_json", "write_file"}),
                writable_fields=frozenset({"env", "owner", "logging.level"}),
                read_only_fields=frozenset({"version"}),
                overwrite_policy="fill_blank_only",
                field_overwrite_policies={"logging.level": "allow_overwrite"},
            ),
            "docs": ResourcePolicy(
                resource_id="docs",
                adapter="fs",
                target="docs/**",
                access="writable",
                allowed_ops=frozenset({"write_file", "delete_file"}),
                overwrite_policy="fill_blank_only",
            ),
            "ro": ResourcePolicy(
                resource_id="ro",
                adapter="fs",
                target="secrets.txt",
                access="read_only",
                allowed_ops=frozenset(),
            ),
        },
    )


def _init_workspace(root: Path) -> None:
    (root / "config").mkdir(parents=True)
    (root / "docs").mkdir(parents=True)
    # Deliberately non-sorted, custom-indented JSON to verify byte-exact rollback
    (root / "config" / "app.json").write_text(
        '{\n  "version": 1,\n  "env": "prod",\n  "owner": "",\n  "logging": {\n    "level": "INFO"\n  }\n}\n',
        encoding="utf-8",
    )
    (root / "docs" / "blank.txt").write_text("", encoding="utf-8")
    (root / "secrets.txt").write_text("SECRET", encoding="utf-8")


def test_fs_dry_run_zero_touch(tmp_path: Path) -> None:
    _init_workspace(tmp_path)
    orig = (tmp_path / "config" / "app.json").read_bytes()
    engine = TransactionEngine(_fs_manifest(), {"fs": FilesystemAdapter(tmp_path)})

    prop = Proposal(
        "p_dry",
        (
            ActionStep("s1", "fs", "cfg", "patch_json", {"path": "config/app.json", "updates": {"owner": "alice", "logging.level": "DEBUG"}}),
            ActionStep("s2", "fs", "docs", "write_file", {"path": "docs/new.txt", "content": "hi"}),
        ),
    )
    dry = engine.dry_run(prop)
    assert dry.verdict == "ALLOW"
    assert len(dry.deltas) == 2
    assert (tmp_path / "config" / "app.json").read_bytes() == orig
    assert not (tmp_path / "docs" / "new.txt").exists()
    assert not (tmp_path / ".taskscope_staging").exists()


def test_path_and_symlink_escapes_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE", encoding="utf-8")
    ws.mkdir()
    _init_workspace(ws)
    os.symlink(outside, ws / "docs" / "ext_link.txt")
    os.symlink(ws / "secrets.txt", ws / "docs" / "ro_link.txt")

    engine = TransactionEngine(_fs_manifest(), {"fs": FilesystemAdapter(ws)})

    # Traversal ..
    d1 = engine.dry_run(Proposal("p1", (ActionStep("s1", "fs", "docs", "write_file", {"path": "../outside.txt", "content": "x"}),)))
    assert d1.verdict == "DENY"
    assert any(v.code == ViolationCode.PATH_ESCAPE for v in d1.violations)

    # Symlink outside root
    d2 = engine.dry_run(Proposal("p2", (ActionStep("s1", "fs", "docs", "write_file", {"path": "docs/ext_link.txt", "content": "x"}),)))
    assert d2.verdict == "DENY"
    assert any(v.code == ViolationCode.SYMLINK_ESCAPE for v in d2.violations)

    # Symlink to read-only file inside root
    d3 = engine.dry_run(Proposal("p3", (ActionStep("s1", "fs", "docs", "write_file", {"path": "docs/ro_link.txt", "content": "x"}),)))
    assert d3.verdict == "DENY"
    assert any(v.code == ViolationCode.SYMLINK_ESCAPE for v in d3.violations)


def test_patch_json_invariants_and_exact_rollback(tmp_path: Path) -> None:
    _init_workspace(tmp_path)
    orig_bytes = (tmp_path / "config" / "app.json").read_bytes()
    engine = TransactionEngine(_fs_manifest(), {"fs": FilesystemAdapter(tmp_path)})

    # Populated env overwrite denied
    bad = engine.dry_run(Proposal("p_bad", (ActionStep("s1", "fs", "cfg", "patch_json", {"path": "config/app.json", "updates": {"env": "dev"}}),)))
    assert bad.verdict == "DENY"
    assert any(v.code == ViolationCode.OVERWRITE_POPULATED for v in bad.violations)

    # Valid blank fill + allowed_overwrite nested key + new file
    good = Proposal(
        "p_good",
        (
            ActionStep("s1", "fs", "cfg", "patch_json", {"path": "config/app.json", "updates": {"owner": "alice", "logging.level": "DEBUG"}}),
            ActionStep("s2", "fs", "docs", "write_file", {"path": "docs/created.txt", "content": "created"}),
        ),
    )
    scope = TaskScope("sc", allowed_resources=frozenset({"cfg", "docs"}), resource_scopes={"cfg": ResourceScope(allowed_fields=frozenset({"owner", "logging.level"}))})
    dry = engine.dry_run(good, scope=scope)
    assert dry.verdict == "ALLOW"

    rcpt = engine.commit(good, engine.approve(dry), scope=scope)
    assert rcpt.status == "COMMITTED"
    assert json.loads((tmp_path / "config" / "app.json").read_text())["owner"] == "alice"
    assert (tmp_path / "docs" / "created.txt").exists()

    rb = engine.rollback(rcpt.receipt_id)
    assert rb.status == "ROLLED_BACK"
    assert (tmp_path / "config" / "app.json").read_bytes() == orig_bytes
    assert not (tmp_path / "docs" / "created.txt").exists()


def test_fs_toctou_and_rollback_drift(tmp_path: Path) -> None:
    _init_workspace(tmp_path)
    engine = TransactionEngine(_fs_manifest(), {"fs": FilesystemAdapter(tmp_path)})

    prop = Proposal("p_t", (ActionStep("s1", "fs", "docs", "write_file", {"path": "docs/blank.txt", "content": "agent"}),))
    dry = engine.dry_run(prop)
    tok = engine.approve(dry)

    # External edit before commit -> REJECTED_TOCTOU
    (tmp_path / "docs" / "blank.txt").write_text("human_first", encoding="utf-8")
    rcpt_fail = engine.commit(prop, tok)
    assert rcpt_fail.status == "REJECTED_TOCTOU"
    assert (tmp_path / "docs" / "blank.txt").read_text() == "human_first"

    # Now commit cleanly on config/app.json, then human edits it before rollback -> BLOCKED_DRIFT
    prop2 = Proposal("p_rb", (ActionStep("s1", "fs", "cfg", "patch_json", {"path": "config/app.json", "updates": {"owner": "agent"}}),))
    dry2 = engine.dry_run(prop2)
    rcpt2 = engine.commit(prop2, engine.approve(dry2))
    assert rcpt2.status == "COMMITTED"

    doc = json.loads((tmp_path / "config" / "app.json").read_text())
    doc["env"] = "human_modified"
    (tmp_path / "config" / "app.json").write_text(json.dumps(doc), encoding="utf-8")

    rb = engine.rollback(rcpt2.receipt_id)
    assert rb.status == "BLOCKED_DRIFT"
    assert len(rb.drifted_entities) == 1
    assert "env" in rb.drifted_entities[0].changed_fields
