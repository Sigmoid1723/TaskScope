# TaskScope Architecture

## 1. Core Transactional Pipeline

`Untrusted Proposal -> Policy & Scope Check -> Zero-Mutation Dry-Run -> State-Delta Invariant Verifier -> HMAC ApprovalToken -> TOCTOU-Checked Atomic Commit -> Drift-Checked Surgical Rollback`

### Core Data Model (`src/taskscope/core/types.py`)
1. **`Manifest`**: Host-declared `ResourcePolicy` map, `BlastRadiusLimits`, and `blank_values`.
2. **`TaskScope`**: Optional per-request narrowing (`resolve_effective_policy` computes strict monotonic `Manifest ∩ TaskScope`).
3. **`Proposal`**: Untrusted sequence of typed `ActionStep`s + `untrusted_metadata` (logged only, never trusted).
4. **`DryRunResult`**: Verdict (`ALLOW | DENY | ERROR`), `Violation`s, sorted `EntityDelta`s, `DiffSummary`, `diff_hash`, `adapter_diff_hashes`, and `pre_state_hashes`.
5. **`ApprovalToken`**: Host-minted single-use HMAC-SHA256 token binding plan, diff, and pre-state hashes with TTL.
6. **`CommitReceipt`**: Tamper-evident receipt storing `pre_state_hashes`, `post_state_hashes`, and self-contained `EntityDelta`s for surgical undo.
7. **`RollbackResult`**: Surgical compensating undo outcome (`ROLLED_BACK | BLOCKED_DRIFT | ALREADY_ROLLED_BACK | UNSUPPORTED_IRREVERSIBLE | ERROR`).

## 2. Two-Stage Verification

1. **Static Pre-Check (`policy.py`):** Validates `TaskScope` expiry, `max_steps`, resource access (`writable` vs `read_only`/`blocked`), `allowed_ops`, irreversible gating (`block` / `outbox_only` / `explicit_human_approval`), and explicit field-level permissions (including dot-separated ancestor prefixes and nested dict flattening).
2. **State-Delta Verification (`verifier.py`):** Inspects the *actual computed diff* from the adapter dry-run to catch silent collateral writes (e.g., non-PK predicates, SQLite triggers, FK cascades, symlinks), `fill_blank_only` overwrites of populated values, blast-radius limits, self-conflicts, schema drift, and host-registered `DeltaInvariant`s.

## 3. Substrate Adapters

- **SQLite (`adapters/sqlite.py`):**
  - Default `memory_backup` dry-run isolation uses `PRAGMA query_only = ON` + `src.backup(mem)` (zero live DB/WAL writes; `max_backup_bytes` accounts for `main + -wal`), with opt-in `savepoint` fallback.
  - Captures exact row deltas across direct parameterized DML, `TEMP` triggers, and `PRAGMA foreign_key_list` cascades.
  - Commits inside `BEGIN IMMEDIATE`, re-verifying `pre_state_hashes` and `actual_diff_hash == token.diff_hash` before `COMMIT`.
- **Local Filesystem (`adapters/fs.py`, `adapters/yaml_subset.py`):**
  - Component-wise `realpath` symlink confinement (`PATH_ESCAPE` / `SYMLINK_ESCAPE`).
  - Virtual-overlay zero-touch dry-run with key-level diffs for `patch_json` and safe YAML 1.2 `patch_yaml` (preserving original comments on rollback).
  - Atomic `fsync` + `os.replace()` staging (`prepare_staged` / `finalize_staged`).
- **External Actions & Outbox (`adapters/external.py`):**
  - `ExternalActionAdapter` enforces `human:`-prefixed tokens and single-use idempotency keys.
  - `SqliteOutboxDispatcher` dispatches reversible `outbox` table rows outside agent authority.

## 4. Cross-Adapter WAL Coordinator & Audit Chain

- **`CrossAdapterCoordinator` (`core/coordinator.py`):** Stages FS temp files (`fsync`), writes a durable `PENDING_COMMIT` `PendingCommitIntent` to `JsonlReceiptStore`, commits SQLite, and finalizes FS `os.replace()`. Startup `recover()` deterministically resolves interrupted intents (`RECOVERED_COMMITTED`, `RECOVERED_ROLLED_BACK`, `ABORTED_RECOVERED`, or `INCONSISTENT_NEEDS_REVIEW` without clobbering concurrent human edits).
- **Hash-Chained Audit Log (`core/receipts.py`):** Every JSONL entry includes `seq`, `prev_entry_hash`, and `entry_hash` (`GENESIS_HASH` = `0`*64); `JsonlReceiptStore.verify_file()` detects modification, deletion, insertion, and reordering.
