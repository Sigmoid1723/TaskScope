"""Zero-boilerplate onboarding: schema/workspace introspection, MCP config generation, and 3-line guards."""

from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Collection, Literal, Sequence

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter, _inspect_tables
from taskscope.core.engine import TransactionEngine
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.tokens import TokenService
from taskscope.core.types import (
    BlastRadiusLimits,
    Manifest,
    OpKind,
    OverwritePolicy,
    ResourcePolicy,
)
from taskscope.core.verifier import DeltaInvariant

_SQLITE_FILE_SUFFIXES = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite3",
    ".sqlite3-wal",
    ".sqlite3-shm",
)
_STRUCTURED_SUFFIXES = (".json", ".yaml", ".yml")
_MAX_INDIVIDUAL_DIR_FILES = 20


def _sanitize_resource_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw).strip("_")
    return cleaned or "resource"


def _unique_resource_id(base: str, used: set[str]) -> str:
    candidate = base
    idx = 2
    while candidate in used:
        candidate = f"{base}_{idx}"
        idx += 1
    used.add(candidate)
    return candidate


def _is_excluded_file(path: Path, excluded: set[Path]) -> bool:
    if path.name.startswith("."):
        return True
    if path.name.lower().endswith(_SQLITE_FILE_SUFFIXES):
        return True
    resolved = path.resolve(strict=False)
    return resolved in excluded


def _structured_op_for_suffix(path: Path) -> OpKind | None:
    lower = path.name.lower()
    if lower.endswith(".json"):
        return "patch_json"
    if lower.endswith((".yaml", ".yml")):
        return "patch_yaml"
    return None


def introspect_sqlite_resources(
    db_path: str | Path,
    *,
    overwrite_policy: OverwritePolicy = "fill_blank_only",
    used_ids: set[str] | None = None,
) -> dict[str, ResourcePolicy]:
    """Introspect SQLite tables, columns, and primary keys read-only into safe-by-default ResourcePolicies."""
    resolved_db = Path(db_path).resolve(strict=False)
    if not resolved_db.exists():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")

    used = used_ids if used_ids is not None else set()
    resources: dict[str, ResourcePolicy] = {}

    conn = sqlite3.connect(f"{resolved_db.as_uri()}?mode=ro", uri=True, isolation_level=None)
    try:
        conn.execute("PRAGMA query_only = ON")
        empty_manifest = Manifest(version="0.1", manifest_id="_introspect", resources={})
        tables, _ = _inspect_tables(conn, empty_manifest)
    finally:
        conn.close()

    for tbl in sorted(tables):
        if tbl.startswith("_ts_"):
            continue
        tinfo = tables[tbl]
        pk_set = set(tinfo.pk_columns) if tinfo.has_explicit_pk else set()
        non_pk_cols = frozenset(c for c in tinfo.columns if c not in pk_set)
        allowed_ops: frozenset[OpKind] = frozenset({"insert"}) if tbl == "outbox" else frozenset({"insert", "update"})
        res_id = _unique_resource_id(_sanitize_resource_id(tbl), used)
        resources[res_id] = ResourcePolicy(
            resource_id=res_id,
            adapter="sqlite",
            target=tbl,
            access="writable",
            allowed_ops=allowed_ops,
            primary_key=tinfo.pk_columns if tinfo.has_explicit_pk else None,
            writable_fields=non_pk_cols if (tinfo.has_explicit_pk and non_pk_cols) else None,
            read_only_fields=frozenset(pk_set),
            overwrite_policy=overwrite_policy,
        )

    return resources


def introspect_workspace_resources(
    root_dir: str | Path,
    *,
    overwrite_policy: OverwritePolicy = "fill_blank_only",
    exclude_paths: Collection[str | Path] = (),
    used_ids: set[str] | None = None,
) -> dict[str, ResourcePolicy]:
    """Introspect a workspace directory layout into safe-by-default ResourcePolicies."""
    root = Path(root_dir).resolve(strict=False)
    if not root.exists():
        raise FileNotFoundError(f"Workspace directory not found: {root_dir}")
    if not root.is_dir():
        raise NotADirectoryError(f"Workspace path is not a directory: {root_dir}")

    excluded = {Path(p).resolve(strict=False) for p in exclude_paths}
    used = used_ids if used_ids is not None else set()
    resources: dict[str, ResourcePolicy] = {}

    entries = sorted(root.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.name.startswith(".") or entry.name == "__pycache__" or entry.is_symlink():
            continue

        if entry.is_file():
            if _is_excluded_file(entry, excluded):
                continue
            op = _structured_op_for_suffix(entry) or "write_file"
            res_id = _unique_resource_id(_sanitize_resource_id(entry.name), used)
            resources[res_id] = ResourcePolicy(
                resource_id=res_id,
                adapter="fs",
                target=entry.name,
                access="writable",
                allowed_ops=frozenset({op}),
                overwrite_policy=overwrite_policy,
            )
            continue

        if entry.is_dir():
            nested_files: list[Path] = []
            for dirpath, dirnames, filenames in os.walk(entry, followlinks=False):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if not d.startswith(".") and d != "__pycache__" and not (Path(dirpath) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if fpath.is_symlink() or _is_excluded_file(fpath, excluded):
                        continue
                    nested_files.append(fpath)

            if (
                nested_files
                and len(nested_files) <= _MAX_INDIVIDUAL_DIR_FILES
                and all(f.name.lower().endswith(_STRUCTURED_SUFFIXES) for f in nested_files)
            ):
                for fpath in nested_files:
                    rel = fpath.relative_to(root).as_posix()
                    op = _structured_op_for_suffix(fpath)
                    assert op is not None
                    res_id = _unique_resource_id(_sanitize_resource_id(rel), used)
                    resources[res_id] = ResourcePolicy(
                        resource_id=res_id,
                        adapter="fs",
                        target=rel,
                        access="writable",
                        allowed_ops=frozenset({op}),
                        overwrite_policy=overwrite_policy,
                    )
            else:
                res_id = _unique_resource_id(_sanitize_resource_id(entry.name), used)
                resources[res_id] = ResourcePolicy(
                    resource_id=res_id,
                    adapter="fs",
                    target=f"{entry.name}/**",
                    access="writable",
                    allowed_ops=frozenset({"write_file"}),
                    overwrite_policy=overwrite_policy,
                )

    return resources


def generate_manifest(
    *,
    db_path: str | Path | None = None,
    fs_root: str | Path | None = None,
    manifest_id: str | None = None,
    limits: BlastRadiusLimits | None = None,
    overwrite_policy: OverwritePolicy = "fill_blank_only",
    exclude_paths: Collection[str | Path] = (),
) -> Manifest:
    """Build a safe-by-default Manifest by introspecting SQLite and/or workspace layout."""
    if db_path is None and fs_root is None:
        raise ValueError("Provide at least one of db_path or fs_root")

    used_ids: set[str] = set()
    resources: dict[str, ResourcePolicy] = {}

    if db_path is not None:
        resources.update(
            introspect_sqlite_resources(
                db_path,
                overwrite_policy=overwrite_policy,
                used_ids=used_ids,
            )
        )

    if fs_root is not None:
        fs_excludes = list(exclude_paths)
        if db_path is not None:
            fs_excludes.append(db_path)
        resources.update(
            introspect_workspace_resources(
                fs_root,
                overwrite_policy=overwrite_policy,
                exclude_paths=fs_excludes,
                used_ids=used_ids,
            )
        )

    if manifest_id is not None:
        mid = manifest_id
    elif fs_root is not None:
        mid = f"{_sanitize_resource_id(Path(fs_root).resolve(strict=False).name)}_manifest"
    else:
        assert db_path is not None
        mid = f"{_sanitize_resource_id(Path(db_path).stem)}_manifest"

    return Manifest(
        version="0.1",
        manifest_id=mid,
        resources=resources,
        limits=limits if limits is not None else BlastRadiusLimits(max_steps=10, max_entities=10, max_deletes=0),
    )


def build_mcp_config(
    manifest_path: str | Path,
    *,
    db_path: str | Path | None = None,
    fs_root: str | Path | None = None,
    receipt_log: str | Path | None = None,
    server_name: str = "taskscope",
) -> dict[str, Any]:
    """Build a ready-to-paste MCP client configuration snippet (Claude Desktop / Cursor / Antigravity)."""
    args = [
        "taskscope",
        "mcp-serve",
        "--manifest",
        str(Path(manifest_path).resolve(strict=False)),
    ]
    if db_path is not None:
        args.extend(["--db", str(Path(db_path).resolve(strict=False))])
    if fs_root is not None:
        args.extend(["--fs-root", str(Path(fs_root).resolve(strict=False))])
    if receipt_log is not None:
        args.extend(["--receipt-log", str(Path(receipt_log).resolve(strict=False))])

    return {
        "mcpServers": {
            server_name: {
                "command": "uvx",
                "args": args,
            }
        }
    }


def guard_sqlite(
    db_path: str | Path,
    *,
    manifest: Manifest | None = None,
    receipt_log: str | Path | None = None,
    secret_key: bytes | None = None,
    isolation: Literal["memory_backup", "savepoint"] = "memory_backup",
    max_backup_bytes: int = 32 * 1024 * 1024,
    limits: BlastRadiusLimits | None = None,
    overwrite_policy: OverwritePolicy = "fill_blank_only",
    invariants: Sequence[DeltaInvariant] = (),
) -> TransactionEngine:
    """Create a safe-by-default TransactionEngine guarding a SQLite database in one call."""
    eff_manifest = (
        manifest
        if manifest is not None
        else generate_manifest(
            db_path=db_path,
            limits=limits,
            overwrite_policy=overwrite_policy,
        )
    )
    adapter = SqliteAdapter(db_path, isolation=isolation, max_backup_bytes=max_backup_bytes)
    tokens = TokenService(secret_key=secret_key)
    store = JsonlReceiptStore(receipt_log)
    return TransactionEngine(
        eff_manifest,
        {"sqlite": adapter},
        token_service=tokens,
        receipt_store=store,
        invariants=invariants,
    )


def guard_workspace(
    root_dir: str | Path,
    *,
    manifest: Manifest | None = None,
    receipt_log: str | Path | None = None,
    secret_key: bytes | None = None,
    staging_dir: str | Path | None = None,
    limits: BlastRadiusLimits | None = None,
    overwrite_policy: OverwritePolicy = "fill_blank_only",
    invariants: Sequence[DeltaInvariant] = (),
) -> TransactionEngine:
    """Create a safe-by-default TransactionEngine guarding a local filesystem workspace in one call."""
    eff_manifest = (
        manifest
        if manifest is not None
        else generate_manifest(
            fs_root=root_dir,
            limits=limits,
            overwrite_policy=overwrite_policy,
            exclude_paths=(receipt_log,) if receipt_log is not None else (),
        )
    )
    adapter = FilesystemAdapter(root_dir, staging_dir=staging_dir)
    tokens = TokenService(secret_key=secret_key)
    store = JsonlReceiptStore(receipt_log)
    return TransactionEngine(
        eff_manifest,
        {"fs": adapter},
        token_service=tokens,
        receipt_store=store,
        invariants=invariants,
    )
