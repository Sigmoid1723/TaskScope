"""Local Filesystem & Structured JSON/Text adapter with symlink confinement, atomic staging, and drift-checked rollback."""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from taskscope.adapters.yaml_subset import dump_yaml, parse_yaml
from taskscope.core.adapter import AdapterCommitOutput, AdapterDryRunOutput, StepWrite
from taskscope.core.canonical import (
    ABSENT_HASH,
    make_entity_key,
    sha256_canonical,
    typed_equal,
)
from taskscope.core.types import (
    ApprovalToken,
    CommitReceipt,
    DriftRecord,
    EntityDelta,
    FieldDelta,
    Manifest,
    Proposal,
    RollbackResult,
    Violation,
    ViolationCode,
)

_MISSING = object()


class PathEscapeError(ValueError):
    """Raised when a path traverses outside the confined root or target pattern."""


class SymlinkEscapeError(ValueError):
    """Raised when a symlink points outside root or outside the authorized target."""


@dataclass(frozen=True)
class StagedFileOp:
    """Represents a staged atomic filesystem mutation."""

    entity_key: str
    rel_path: str
    target_path: Path
    staged_path: Path | None
    kind: Literal["insert", "update", "delete"]
    pre_hash: str
    post_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_key": self.entity_key,
            "rel_path": self.rel_path,
            "target_path": str(self.target_path),
            "staged_path": str(self.staged_path) if self.staged_path is not None else None,
            "kind": self.kind,
            "pre_hash": self.pre_hash,
            "post_hash": self.post_hash,
        }


@dataclass(frozen=True)
class PreparedFsBatch:
    """Result of staging filesystem mutations prior to commit."""

    ok: bool
    status: Literal["PREPARED", "REJECTED_TOCTOU", "ABORTED_ERROR"]
    deltas: tuple[EntityDelta, ...]
    pre_state_hashes: dict[str, str]
    post_state_hashes: dict[str, str]
    staged_ops: tuple[StagedFileOp, ...]
    error: str | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _matches_target(norm_rel: str, pattern: str) -> bool:
    if norm_rel == pattern:
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        if not prefix:
            return True
        return norm_rel == prefix or norm_rel.startswith(prefix + "/")
    if "*" in pattern or "?" in pattern or "[" in pattern:
        return fnmatch.fnmatch(norm_rel, pattern) or PurePosixPath(norm_rel).match(pattern)
    return False


def _flatten_json(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON dicts into dotted key paths for key-level FieldDelta checks."""
    if not isinstance(obj, dict):
        return {prefix: obj} if prefix else {}
    out: dict[str, Any] = {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and v:
            out.update(_flatten_json(v, key))
        else:
            out[key] = v
    return out


def _validate_dotted_key(dotted_key: str) -> None:
    if not isinstance(dotted_key, str) or not dotted_key:
        raise ValueError("Dotted key must be a non-empty string")
    parts = dotted_key.split(".")
    if any(not p or not p.strip() for p in parts):
        raise ValueError(f"Malformed dotted key '{dotted_key}'")


def _set_dotted(doc: dict[str, Any], dotted_key: str, value: Any) -> None:
    _validate_dotted_key(dotted_key)
    parts = dotted_key.split(".")
    cur = doc
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _delete_dotted(doc: dict[str, Any], dotted_key: str) -> None:
    _validate_dotted_key(dotted_key)
    parts = dotted_key.split(".")
    cur: Any = doc
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return
        cur = cur[p]
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def _decode_content_for_image(raw: bytes) -> str | bytes:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


def _fsync_dir(dir_path: Path) -> None:
    try:
        fd = os.open(str(dir_path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


class FilesystemAdapter:
    """Confined local filesystem & structured JSON/text adapter."""

    adapter_name: str = "fs"

    def __init__(
        self,
        root_dir: str | Path,
        staging_dir: str | Path | None = None,
    ) -> None:
        self._root = Path(root_dir).resolve(strict=False)
        self._staging_dir = (
            Path(staging_dir).resolve(strict=False)
            if staging_dir is not None
            else (self._root / ".taskscope_staging")
        )

    @property
    def root_dir(self) -> Path:
        return self._root

    @property
    def staging_dir(self) -> Path:
        return self._staging_dir

    def _resolve_confined(self, rel_path: Any, target_pattern: str | None = None) -> tuple[str, Path]:
        if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
            raise PathEscapeError("Path must be a non-empty string without NUL bytes")
        if os.path.isabs(rel_path) or rel_path.startswith("/") or rel_path.startswith("\\"):
            raise PathEscapeError(f"Absolute path forbidden: '{rel_path}'")

        pure = PurePosixPath(rel_path.replace("\\", "/"))
        parts = [p for p in pure.parts if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts):
            raise PathEscapeError(f"Path traversal forbidden: '{rel_path}'")
        if parts[0] == ".taskscope_staging":
            raise PathEscapeError("Access to internal staging directory is forbidden")

        # Walk every existing component to detect symlinks escaping root or target
        cur = self._root
        for part in parts:
            cur = cur / part
            if os.path.islink(cur):
                real_target = Path(os.path.realpath(cur))
                if not real_target.is_relative_to(self._root):
                    raise SymlinkEscapeError(f"Symlink '{rel_path}' escapes workspace root")
                if target_pattern is not None:
                    sym_rel = real_target.relative_to(self._root).as_posix()
                    if not _matches_target(sym_rel, target_pattern):
                        raise SymlinkEscapeError(
                            f"Symlink '{rel_path}' resolves to '{sym_rel}', outside target '{target_pattern}'"
                        )

        resolved = (self._root / PurePosixPath(*parts)).resolve(strict=False)
        if not resolved.is_relative_to(self._root):
            raise PathEscapeError(f"Resolved path '{resolved}' escapes workspace root")

        norm_rel = resolved.relative_to(self._root).as_posix()
        if norm_rel == ".taskscope_staging" or norm_rel.startswith(".taskscope_staging/"):
            raise PathEscapeError("Access to internal staging directory is forbidden")

        if target_pattern is not None and not _matches_target(norm_rel, target_pattern):
            raise PathEscapeError(f"Path '{norm_rel}' does not match resource target '{target_pattern}'")

        return norm_rel, resolved

    def _read_live_bytes(self, resolved: Path) -> bytes | None:
        if not os.path.lexists(resolved):
            return None
        if os.path.islink(resolved):
            real_target = Path(os.path.realpath(resolved))
            if not real_target.is_relative_to(self._root):
                raise SymlinkEscapeError(f"Symlink '{resolved}' escapes workspace root")
        if resolved.is_dir():
            raise ValueError(f"Target '{resolved}' is a directory, not a file")
        return resolved.read_bytes()

    def _execute_virtual(
        self,
        manifest: Manifest,
        proposal: Proposal,
    ) -> tuple[AdapterDryRunOutput, dict[str, bytes | None]]:
        """Execute FS steps against an in-memory virtual overlay (zero disk mutation)."""
        overlay: dict[str, bytes | None] = {}
        initial_raw: dict[str, bytes | None] = {}
        entity_res: dict[str, str] = {}
        entity_paths: dict[str, Path] = {}
        entity_formats: dict[str, str] = {}
        step_writes: list[StepWrite] = []
        violations: list[Violation] = []

        def _load(norm_rel: str, resolved: Path) -> bytes | None:
            if norm_rel not in overlay:
                raw = self._read_live_bytes(resolved)
                overlay[norm_rel] = raw
                initial_raw[norm_rel] = raw
            return overlay[norm_rel]

        for step in proposal.steps:
            if step.adapter != "fs":
                continue
            rp = manifest.resources.get(step.resource)
            if rp is None:
                return (
                    AdapterDryRunOutput(
                        deltas=(),
                        step_writes=(),
                        pre_state_hashes={},
                        execution_error=(step.step_id, f"Unknown resource '{step.resource}'"),
                    ),
                    {},
                )

            raw_path = step.params.get("path")
            try:
                norm_rel, resolved = self._resolve_confined(raw_path, rp.target)
            except SymlinkEscapeError as exc:
                violations.append(
                    Violation(
                        code=ViolationCode.SYMLINK_ESCAPE,
                        message=str(exc),
                        step_id=step.step_id,
                    )
                )
                continue
            except PathEscapeError as exc:
                violations.append(
                    Violation(
                        code=ViolationCode.PATH_ESCAPE,
                        message=str(exc),
                        step_id=step.step_id,
                    )
                )
                continue

            ekey = make_entity_key("fs", step.resource, norm_rel)
            entity_res[norm_rel] = step.resource
            entity_paths[norm_rel] = resolved

            try:
                cur_raw = _load(norm_rel, resolved)

                if step.op == "write_file":
                    content = step.params.get("content")
                    if isinstance(content, bytes):
                        new_raw = content
                    elif isinstance(content, str):
                        encoding = str(step.params.get("encoding", "utf-8"))
                        new_raw = content.encode(encoding)
                    else:
                        raise ValueError("write_file requires 'content' as str or bytes")

                    kind: Literal["insert", "update"] = "insert" if cur_raw is None else "update"
                    is_structured_policy = bool(rp.read_only_fields) or (
                        rp.writable_fields is not None and "content" not in rp.writable_fields
                    )
                    if kind == "update" and is_structured_policy and norm_rel.endswith((".json", ".yaml", ".yml")):
                        fmt_w = "json" if norm_rel.endswith(".json") else "yaml"
                        try:
                            assert cur_raw is not None
                            pre_txt = cur_raw.decode("utf-8")
                            new_txt = new_raw.decode("utf-8")
                            pre_doc = json.loads(pre_txt) if fmt_w == "json" else parse_yaml(pre_txt)
                            new_doc = json.loads(new_txt) if fmt_w == "json" else parse_yaml(new_txt)
                        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                            pre_doc = None
                            new_doc = None
                        if not isinstance(pre_doc, dict) or not isinstance(new_doc, dict):
                            violations.append(
                                Violation(
                                    code=ViolationCode.READ_ONLY_FIELD,
                                    message=f"Cannot bypass structured read_only_fields on '{norm_rel}' with unparseable content",
                                    step_id=step.step_id,
                                )
                            )
                            continue
                        overlay[norm_rel] = new_raw
                        entity_formats[norm_rel] = fmt_w
                        bflat = _flatten_json(pre_doc)
                        aflat = _flatten_json(new_doc)
                        for fk in sorted(set(bflat.keys()) | set(aflat.keys())):
                            bv = bflat.get(fk, _MISSING)
                            av = aflat.get(fk, _MISSING)
                            if bv is _MISSING or av is _MISSING or not typed_equal(bv, av):
                                step_writes.append(StepWrite(step.step_id, ekey, fk, "update"))
                    else:
                        overlay[norm_rel] = new_raw
                        entity_formats.setdefault(norm_rel, "text")
                        step_writes.append(StepWrite(step.step_id, ekey, "content", kind))

                elif step.op in ("patch_json", "patch_yaml"):
                    fmt_name = "json" if step.op == "patch_json" else "yaml"
                    if cur_raw is None:
                        raise ValueError(f"{step.op} target '{norm_rel}' does not exist")
                    try:
                        raw_text = cur_raw.decode("utf-8")
                        parsed = json.loads(raw_text) if fmt_name == "json" else parse_yaml(raw_text)
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                        raise ValueError(f"Invalid {fmt_name.upper()} in '{norm_rel}': {exc}") from exc
                    if not isinstance(parsed, dict):
                        raise ValueError(f"{step.op} target '{norm_rel}' must contain a mapping object")

                    updates = step.params.get("updates")
                    deletes = step.params.get("deletes")
                    if updates is not None and not isinstance(updates, dict):
                        raise ValueError(f"{step.op} 'updates' must be a dict")
                    if deletes is not None and not isinstance(deletes, list):
                        raise ValueError(f"{step.op} 'deletes' must be a list")
                    if not updates and not deletes:
                        raise ValueError(f"{step.op} requires non-empty 'updates' or 'deletes'")

                    before_flat = _flatten_json(parsed)
                    updated_doc = copy.deepcopy(parsed)
                    if updates:
                        for k, v in updates.items():
                            _set_dotted(updated_doc, str(k), v)
                    if deletes:
                        for k in deletes:
                            _delete_dotted(updated_doc, str(k))

                    after_flat = _flatten_json(updated_doc)
                    new_text = (
                        json.dumps(updated_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
                        if fmt_name == "json"
                        else dump_yaml(updated_doc)
                    )
                    overlay[norm_rel] = new_text.encode("utf-8")
                    entity_formats[norm_rel] = fmt_name

                    changed_keys = set(before_flat.keys()) | set(after_flat.keys())
                    for fk in sorted(changed_keys):
                        bv = before_flat.get(fk, _MISSING)
                        av = after_flat.get(fk, _MISSING)
                        if bv is _MISSING or av is _MISSING or not typed_equal(bv, av):
                            step_writes.append(StepWrite(step.step_id, ekey, fk, "update"))

                elif step.op == "delete_file":
                    if cur_raw is None:
                        raise ValueError(f"delete_file target '{norm_rel}' does not exist")
                    overlay[norm_rel] = None
                    entity_formats.setdefault(norm_rel, "text")
                    step_writes.append(StepWrite(step.step_id, ekey, None, "delete"))

                else:
                    raise ValueError(f"Unsupported FS op '{step.op}'")

            except (ValueError, OSError) as exc:
                return (
                    AdapterDryRunOutput(
                        deltas=(),
                        step_writes=(),
                        pre_state_hashes={},
                        execution_error=(step.step_id, str(exc)),
                        violations=tuple(violations),
                    ),
                    {},
                )

        if violations:
            return (
                AdapterDryRunOutput(
                    deltas=(),
                    step_writes=tuple(step_writes),
                    pre_state_hashes={},
                    violations=tuple(violations),
                ),
                {},
            )

        deltas: list[EntityDelta] = []
        pre_state_hashes: dict[str, str] = {}
        post_raw_map: dict[str, bytes | None] = {}

        for norm_rel in sorted(overlay.keys()):
            pre_raw = initial_raw[norm_rel]
            post_raw = overlay[norm_rel]
            if pre_raw is None and post_raw is None:
                continue
            if pre_raw is not None and post_raw is not None and pre_raw == post_raw:
                continue

            res_id = entity_res[norm_rel]
            ekey = make_entity_key("fs", res_id, norm_rel)
            pre_h = _sha256_bytes(pre_raw) if pre_raw is not None else ABSENT_HASH
            post_h = _sha256_bytes(post_raw) if post_raw is not None else ABSENT_HASH
            pre_state_hashes[ekey] = pre_h
            post_raw_map[norm_rel] = post_raw
            fmt = entity_formats.get(norm_rel, "text")

            if pre_raw is None and post_raw is not None:
                kind_d: Literal["insert", "update", "delete"] = "insert"
                post_content = _decode_content_for_image(post_raw)
                pre_img = None
                post_img: dict[str, Any] | None = {"format": fmt, "raw": post_content, "size": len(post_raw)}
                fds: tuple[FieldDelta, ...] = (FieldDelta("content", None, post_content),)
            elif pre_raw is not None and post_raw is None:
                kind_d = "delete"
                pre_content = _decode_content_for_image(pre_raw)
                pre_img = {"format": fmt, "raw": pre_content, "size": len(pre_raw)}
                post_img = None
                fds = ()
            else:
                assert pre_raw is not None and post_raw is not None
                kind_d = "update"
                pre_content = _decode_content_for_image(pre_raw)
                post_content = _decode_content_for_image(post_raw)
                if fmt in ("json", "yaml") and isinstance(pre_content, str) and isinstance(post_content, str):
                    pre_obj = json.loads(pre_content) if fmt == "json" else parse_yaml(pre_content)
                    post_obj = json.loads(post_content) if fmt == "json" else parse_yaml(post_content)
                    pre_img = {"format": fmt, "data": pre_obj, "raw": pre_content, "size": len(pre_raw)}
                    post_img = {"format": fmt, "data": post_obj, "raw": post_content, "size": len(post_raw)}
                    bflat = _flatten_json(pre_obj)
                    aflat = _flatten_json(post_obj)
                    fd_list: list[FieldDelta] = []
                    for fk in sorted(set(bflat.keys()) | set(aflat.keys())):
                        bv = bflat.get(fk, None)
                        av = aflat.get(fk, None)
                        if (fk in bflat) != (fk in aflat) or not typed_equal(bv, av):
                            fd_list.append(FieldDelta(fk, bv, av))
                    fds = tuple(fd_list)
                else:
                    pre_img = {"format": "text", "raw": pre_content, "size": len(pre_raw)}
                    post_img = {"format": "text", "raw": post_content, "size": len(post_raw)}
                    fds = (FieldDelta("content", pre_content, post_content),)

            deltas.append(
                EntityDelta(
                    entity_key=ekey,
                    adapter="fs",
                    resource=res_id,
                    entity_id=norm_rel,
                    kind=kind_d,
                    pre_image=pre_img,
                    post_image=post_img,
                    field_deltas=fds,
                    pre_hash=pre_h,
                    post_hash=post_h,
                )
            )

        return (
            AdapterDryRunOutput(
                deltas=tuple(deltas),
                step_writes=tuple(step_writes),
                pre_state_hashes=pre_state_hashes,
            ),
            post_raw_map,
        )

    def dry_run(self, manifest: Manifest, proposal: Proposal) -> AdapterDryRunOutput:
        """Execute FS proposal against virtual overlay with zero disk mutation."""
        output, _ = self._execute_virtual(manifest, proposal)
        return output

    def prepare_staged(
        self,
        manifest: Manifest,
        proposal: Proposal,
        expected_pre_hashes: dict[str, str],
        expected_diff_hash: str,
        receipt_id: str,
    ) -> PreparedFsBatch:
        """Verify live FS pre-state & diff_hash, then stage atomic temp files."""
        # Re-check all expected pre-hashes before executing virtual overlay
        for ekey, expected_pre in expected_pre_hashes.items():
            if not ekey.startswith("fs:"):
                continue
            _, rest = ekey.split(":", 1)
            res_id, rel_path = rest.split("#", 1)
            rp = manifest.resources.get(res_id)
            try:
                _norm, resolved = self._resolve_confined(rel_path, rp.target if rp else None)
                cur_raw = self._read_live_bytes(resolved)
                cur_h = _sha256_bytes(cur_raw) if cur_raw is not None else ABSENT_HASH
            except (PathEscapeError, SymlinkEscapeError, ValueError, OSError) as exc:
                return PreparedFsBatch(
                    ok=False,
                    status="REJECTED_TOCTOU",
                    deltas=(),
                    pre_state_hashes=dict(expected_pre_hashes),
                    post_state_hashes={},
                    staged_ops=(),
                    error=str(exc),
                )
            if cur_h != expected_pre:
                return PreparedFsBatch(
                    ok=False,
                    status="REJECTED_TOCTOU",
                    deltas=(),
                    pre_state_hashes=dict(expected_pre_hashes),
                    post_state_hashes={},
                    staged_ops=(),
                    error=f"FS TOCTOU mismatch on '{ekey}': expected {expected_pre}, got {cur_h}",
                )

        output, post_raw_map = self._execute_virtual(manifest, proposal)
        if output.execution_error is not None:
            return PreparedFsBatch(
                ok=False,
                status="ABORTED_ERROR",
                deltas=(),
                pre_state_hashes=dict(expected_pre_hashes),
                post_state_hashes={},
                staged_ops=(),
                error=output.execution_error[1],
            )
        if output.violations:
            return PreparedFsBatch(
                ok=False,
                status="REJECTED_TOCTOU",
                deltas=(),
                pre_state_hashes=dict(expected_pre_hashes),
                post_state_hashes={},
                staged_ops=(),
                error=output.violations[0].message,
            )

        sorted_deltas = tuple(sorted(output.deltas, key=lambda d: d.entity_key))
        actual_diff_hash = sha256_canonical(sorted_deltas)
        if actual_diff_hash != expected_diff_hash or output.pre_state_hashes != expected_pre_hashes:
            return PreparedFsBatch(
                ok=False,
                status="REJECTED_TOCTOU",
                deltas=(),
                pre_state_hashes=dict(expected_pre_hashes),
                post_state_hashes={},
                staged_ops=(),
                error="FS state-delta TOCTOU mismatch",
            )

        staged_ops: list[StagedFileOp] = []
        post_hashes: dict[str, str] = {}
        try:
            if any(d.kind in ("insert", "update") for d in sorted_deltas):
                self._staging_dir.mkdir(parents=True, exist_ok=True)
            for delta in sorted_deltas:
                _, resolved = self._resolve_confined(delta.entity_id)
                post_hashes[delta.entity_key] = delta.post_hash
                if delta.kind in ("insert", "update"):
                    raw_bytes = post_raw_map[delta.entity_id]
                    assert raw_bytes is not None
                    staged_path = self._staging_dir / f"{receipt_id}_{uuid.uuid4().hex[:12]}.tmp"
                    with staged_path.open("wb") as f:
                        f.write(raw_bytes)
                        f.flush()
                        os.fsync(f.fileno())
                    staged_ops.append(
                        StagedFileOp(
                            entity_key=delta.entity_key,
                            rel_path=delta.entity_id,
                            target_path=resolved,
                            staged_path=staged_path,
                            kind=delta.kind,
                            pre_hash=delta.pre_hash,
                            post_hash=delta.post_hash,
                        )
                    )
                else:
                    staged_ops.append(
                        StagedFileOp(
                            entity_key=delta.entity_key,
                            rel_path=delta.entity_id,
                            target_path=resolved,
                            staged_path=None,
                            kind="delete",
                            pre_hash=delta.pre_hash,
                            post_hash=delta.post_hash,
                        )
                    )
        except OSError as exc:
            self.cleanup_staged(staged_ops)
            return PreparedFsBatch(
                ok=False,
                status="ABORTED_ERROR",
                deltas=(),
                pre_state_hashes=dict(expected_pre_hashes),
                post_state_hashes={},
                staged_ops=(),
                error=str(exc),
            )

        return PreparedFsBatch(
            ok=True,
            status="PREPARED",
            deltas=sorted_deltas,
            pre_state_hashes=dict(output.pre_state_hashes),
            post_state_hashes=post_hashes,
            staged_ops=tuple(staged_ops),
        )

    def finalize_staged(self, staged_ops: tuple[StagedFileOp, ...] | list[StagedFileOp]) -> tuple[bool, str | None]:
        """Atomically move staged temp files into place (or unlink deleted files)."""
        for op in staged_ops:
            try:
                self._resolve_confined(op.rel_path)
                cur_raw = self._read_live_bytes(op.target_path)
                cur_h = _sha256_bytes(cur_raw) if cur_raw is not None else ABSENT_HASH
            except (PathEscapeError, SymlinkEscapeError, ValueError, OSError) as exc:
                return False, str(exc)

            # Allow idempotent re-application during crash recovery if already at post_hash
            if cur_h != op.pre_hash and cur_h != op.post_hash:
                return False, f"Concurrent drift on '{op.entity_key}' during finalize"

            if cur_h == op.post_hash:
                if op.staged_path is not None and op.staged_path.exists():
                    op.staged_path.unlink(missing_ok=True)
                continue

            try:
                if op.kind in ("insert", "update"):
                    assert op.staged_path is not None
                    op.target_path.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(op.staged_path, op.target_path)
                    _fsync_dir(op.target_path.parent)
                elif op.kind == "delete":
                    op.target_path.unlink(missing_ok=False)
                    _fsync_dir(op.target_path.parent)
            except OSError as exc:
                return False, str(exc)

        return True, None

    def cleanup_staged(self, staged_ops: tuple[StagedFileOp, ...] | list[StagedFileOp]) -> None:
        """Remove any leftover temporary staging files."""
        for op in staged_ops:
            if op.staged_path is not None:
                try:
                    op.staged_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def commit_checked(
        self,
        manifest: Manifest,
        proposal: Proposal,
        token: ApprovalToken,
        expected_diff_hash: str | None = None,
        expected_pre_hashes: dict[str, str] | None = None,
    ) -> AdapterCommitOutput:
        """Atomically verify pre-state & diff_hash, stage, and replace target files."""
        diff_h = (
            expected_diff_hash
            if expected_diff_hash is not None
            else token.adapter_diff_hashes.get("fs", token.diff_hash)
        )
        pre_h = (
            expected_pre_hashes
            if expected_pre_hashes is not None
            else {k: v for k, v in token.pre_state_hashes.items() if k.startswith("fs:")}
        )
        batch = self.prepare_staged(manifest, proposal, pre_h, diff_h, receipt_id=token.token_id[:16])
        if not batch.ok:
            return AdapterCommitOutput(
                status="REJECTED_TOCTOU" if batch.status == "REJECTED_TOCTOU" else "ABORTED_ERROR",
                deltas=(),
                pre_state_hashes=pre_h,
                post_state_hashes={},
                error=batch.error,
            )

        ok, err = self.finalize_staged(batch.staged_ops)
        if not ok:
            self.cleanup_staged(batch.staged_ops)
            return AdapterCommitOutput(
                status="ABORTED_ERROR",
                deltas=(),
                pre_state_hashes=pre_h,
                post_state_hashes={},
                error=err,
            )

        return AdapterCommitOutput(
            status="COMMITTED",
            deltas=batch.deltas,
            pre_state_hashes=batch.pre_state_hashes,
            post_state_hashes=batch.post_state_hashes,
        )

    def check_rollback_drift(
        self,
        manifest: Manifest,
        deltas: tuple[EntityDelta, ...],
    ) -> tuple[DriftRecord, ...]:
        """Check whether any FS entity drifted since commit without mutating disk."""
        drifted: list[DriftRecord] = []
        for delta in deltas:
            if delta.adapter != "fs":
                continue
            rp = manifest.resources.get(delta.resource)
            try:
                _norm, resolved = self._resolve_confined(delta.entity_id, rp.target if rp else None)
                cur_raw = self._read_live_bytes(resolved)
                cur_h = _sha256_bytes(cur_raw) if cur_raw is not None else ABSENT_HASH
            except (PathEscapeError, SymlinkEscapeError, ValueError, OSError):
                cur_raw = None
                cur_h = "ERROR"

            if cur_h != delta.post_hash:
                changed_fields: list[str] = []
                if delta.post_image is not None and cur_raw is not None:
                    fmt = delta.post_image.get("format")
                    if fmt in ("json", "yaml") and isinstance(delta.post_image.get("data"), dict):
                        try:
                            cur_text = cur_raw.decode("utf-8")
                            cur_obj = json.loads(cur_text) if fmt == "json" else parse_yaml(cur_text)
                            if isinstance(cur_obj, dict):
                                bflat = _flatten_json(delta.post_image["data"])
                                aflat = _flatten_json(cur_obj)
                                for fk in sorted(set(bflat.keys()) | set(aflat.keys())):
                                    if (fk in bflat) != (fk in aflat) or not typed_equal(bflat.get(fk), aflat.get(fk)):
                                        changed_fields.append(fk)
                        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                            changed_fields = ["content"]
                    else:
                        changed_fields = ["content"]
                elif delta.post_image is None and cur_raw is not None:
                    changed_fields = ["content"]
                drifted.append(
                    DriftRecord(
                        entity_key=delta.entity_key,
                        expected_post_hash=delta.post_hash,
                        current_hash=cur_h,
                        changed_fields=tuple(changed_fields),
                    )
                )
        return tuple(drifted)

    def surgical_rollback(self, manifest: Manifest, receipt: CommitReceipt) -> RollbackResult:
        """Verify no post-commit file drift, then surgically restore exact pre-images."""
        now = time.time()
        fs_deltas = tuple(d for d in receipt.deltas if d.adapter == "fs")
        drifted = self.check_rollback_drift(manifest, fs_deltas)
        if drifted:
            return RollbackResult(
                receipt_id=receipt.receipt_id,
                status="BLOCKED_DRIFT",
                reverted_entities=(),
                drifted_entities=drifted,
                rolled_back_at=now,
                error="Post-commit filesystem drift detected; rollback aborted to preserve edits",
            )

        reverted: list[str] = []
        self._staging_dir.mkdir(parents=True, exist_ok=True)
        try:
            for delta in reversed(fs_deltas):
                rp = manifest.resources.get(delta.resource)
                _norm, resolved = self._resolve_confined(delta.entity_id, rp.target if rp else None)
                if delta.kind == "insert":
                    resolved.unlink(missing_ok=True)
                    _fsync_dir(resolved.parent)
                else:
                    assert delta.pre_image is not None
                    raw_val = delta.pre_image["raw"]
                    raw_bytes = raw_val if isinstance(raw_val, bytes) else str(raw_val).encode("utf-8")
                    resolved.parent.mkdir(parents=True, exist_ok=True)
                    tmp_path = self._staging_dir / f"rb_{receipt.receipt_id[:12]}_{uuid.uuid4().hex[:8]}.tmp"
                    with tmp_path.open("wb") as f:
                        f.write(raw_bytes)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp_path, resolved)
                    _fsync_dir(resolved.parent)
                reverted.append(delta.entity_key)
        except (PathEscapeError, SymlinkEscapeError, ValueError, OSError) as exc:
            return RollbackResult(
                receipt_id=receipt.receipt_id,
                status="ERROR",
                reverted_entities=tuple(reverted),
                drifted_entities=(),
                rolled_back_at=now,
                error=str(exc),
            )

        return RollbackResult(
            receipt_id=receipt.receipt_id,
            status="ROLLED_BACK",
            reverted_entities=tuple(reverted),
            drifted_entities=(),
            rolled_back_at=now,
        )
