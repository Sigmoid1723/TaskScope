# Changelog

## 0.2.0 — Milestones 1–4
- **Core Transactional Engine (`taskscope.core`)**:
  - Host-owned `Manifest`, monotonically restrictive `TaskScope`, `ScopeTemplate`, `DeltaVerifier`, single-use HMAC-SHA256 `ApprovalToken`, tamper-evident `JsonlReceiptStore`, `format_dry_run_preview`, validated JSON serialization, and `CrossAdapterCoordinator` with WAL `PENDING_COMMIT` crash recovery (`recover()`).
- **SQLite Adapter (`taskscope.adapters.sqlite`)**:
  - Zero-touch `memory_backup` dry-run isolation (WAL-mode safe), `savepoint` fallback, parameterized predicate compiler, `TEMP` trigger + `PRAGMA foreign_key_list` cascade delta capture, `BEGIN IMMEDIATE` TOCTOU verification, and drift-checked surgical rollback.
- **Filesystem Adapter & Safe YAML (`taskscope.adapters.fs`, `yaml_subset`)**:
  - Component-wise `realpath` symlink confinement, virtual-overlay dry-run, key-level `patch_json` and YAML 1.2 `patch_yaml` deltas, `write_file` structured `read_only_fields` protection, `fsync` + `os.replace()` atomic staging, and byte-exact surgical rollback.
- **External Actions & Outbox (`taskscope.adapters.external`)**:
  - `ExternalActionAdapter` (human-only approval + idempotency) and `SqliteOutboxDispatcher` (`outbox_only` reversible dispatch).
- **MCP Bridge & Unified CLI (`taskscope.mcp`, `taskscope.cli`)**:
  - Zero-dependency MCP JSON-RPC 2.0 server (`serve_stdio`), OpenAI/MCP tool-call translator, and `taskscope` CLI (`dry-run`, `commit`, `rollback`, `recover`, `replay`, `bench`, `mcp-serve`).
- **4-Baseline Reproducible Benchmark (`taskscope.bench`)**:
  - Compares `unprotected`, `argument_only`, `coarse_snapshot`, and `state_delta` across all 8 fault classes and `sqlite`, `fs`, and `cross` substrates, plus latency-scaling profiler.

## 0.3.0 — Milestones 5 & 6
- **Tamper-Evident Hash-Chained Audit Log (`taskscope.core.receipts`, `cli verify-log`)**:
  - Every JSONL log entry carries `seq`, `prev_entry_hash`, and `entry_hash` (`GENESIS_HASH` = `0`*64), with `JsonlReceiptStore.verify_file()` / `verify_chain()` detecting modification, deletion, insertion, and reordering.
- **Host-Registered Custom State-Delta Invariants (`taskscope.core.verifier`)**:
  - `DeltaInvariant` hook on `TransactionEngine` with built-in `allowed_transitions_invariant` and `field_range_invariant`.
- **Zero-Dependency Multi-Provider Agent Loop (`taskscope.integrations.agent_loop`)**:
  - `SafeToolRunner`, `ApprovalDecision`, and `TurnExecutionResult` normalizing OpenAI `tool_calls`, Anthropic `tool_use`, and MCP `tools/call` into atomic proposals with structured self-correction feedback.
- **Multi-Turn Stateful Session Benchmark & Paper Exporter (`taskscope.bench.multiturn`, `export`)**:
  - 5 Day-2 multi-turn stateful sessions (`--multiturn`) and `--export-paper-dir` generating `benchmark_results.json`, `summary_tables.md`, LaTeX `results.tex`, and `reproduce.sh` (checked in under `benchmarks/v0.3.0/`).
- **Release Polish & Docs**:
  - Added `.github/workflows/ci.yml`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, and `.gitignore`.

## 0.4.0 — Zero-Friction Adoption, Strict MCP Readiness & Distribution
- **Strict MCP Protocol Compatibility (`taskscope.mcp.bridge`, `taskscope.cli`)**:
  - Silent handling for JSON-RPC 2.0 notifications (requests omitting `"id"`, including `notifications/initialized` and `notifications/cancelled`): `handle_jsonrpc()` returns `None` and `serve_stdio()` writes no response line.
  - Added `ping` -> `{}` handler and bumped `serverInfo.version` to `0.4.0`.
  - Added `tool_specs_from_manifest(manifest)` to auto-generate standard MCP tool specs directly from `manifest.json`, making `--tools` optional on `taskscope mcp-serve`.
- **Zero-Boilerplate Onboarding (`taskscope.onboarding`, `taskscope.cli`)**:
  - Added `taskscope init --db DB --fs-root DIR --out manifest.json [--mcp-config-out mcp.json]` to introspect SQLite tables/columns/PKs and workspace layout read-only into a safe-by-default `manifest.json` (`fill_blank_only`, `max_deletes=0`, auto-detected PKs, DB/config files excluded from FS rules) and print/write a `uvx taskscope mcp-serve` MCP client snippet.
  - Added `guard_sqlite(db_path, ...)` and `guard_workspace(root_dir, ...)` high-level helpers exported from `taskscope`.
- **Agent-Native Discovery & Launch Assets**:
  - Added `SKILL.md`, `llms.txt`, `server.json` (Official MCP Registry schema `2025-12-11`, `pypi` / `uvx`), and `docs/LAUNCH_PLAYBOOK.md`.
- **Release & Tests**:
  - Bumped version to `0.4.0` and added tests covering the strict MCP handshake, manifest tool auto-generation, `taskscope init`, and 3-line Python guards.
