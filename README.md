# TaskScope

<!-- mcp-name: io.github.Sigmoid1723/taskscope -->

[![CI](https://github.com/Sigmoid1723/TaskScope/actions/workflows/ci.yml/badge.svg)](https://github.com/Sigmoid1723/TaskScope/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/taskscope)](https://pypi.org/project/taskscope/)
[![TaskScope MCP server](https://glama.ai/mcp/servers/Sigmoid1723/TaskScope/badges/score.svg)](https://glama.ai/mcp/servers/Sigmoid1723/TaskScope)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**State-Aware Safe Action Layer & Reproducible Benchmark for AI Agents**

TaskScope sits as a deterministic, host-controlled transactional boundary between untrusted AI agent proposals and real mutable state:

`Untrusted Proposal -> Policy & Scope Check -> Zero-Mutation Dry-Run -> State-Delta Invariant Verifier -> HMAC ApprovalToken -> TOCTOU-Checked Atomic Commit -> Drift-Checked Surgical Rollback`

## Architecture (Milestones 1–5)

- **Zero-dependency Python 3.12 core** (`src/taskscope/core/`):
  - `types.py`, `canonical.py`, `serialization.py`, `preview.py`: Host-owned `Manifest`, monotonically restrictive `TaskScope`, `Proposal`, `DryRunResult`, HMAC-SHA256 `ApprovalToken` (with per-adapter `adapter_diff_hashes`), `CommitReceipt`, `PendingCommitIntent`, `RecoveryReport`, `RollbackResult`, validated JSON serializers, and `format_dry_run_preview`.
  - `policy.py` & `verifier.py`: `ScopeTemplate` binding, static capability checks, nested-prefix field protection, host-registered `DeltaInvariant`s (`allowed_transitions_invariant`, `field_range_invariant`), and `verify_deltas`.
  - `tokens.py`, `receipts.py`, `coordinator.py`, `engine.py`: Single-use HMAC `TokenService`, `fsync`-backed hash-chained `JsonlReceiptStore` (`verify_chain()`), `CrossAdapterCoordinator` (WAL `PENDING_COMMIT` intent + deterministic `recover()`), and `TransactionEngine`.
- **Adapter 1 — SQLite** (`src/taskscope/adapters/sqlite.py`):
  - Zero-touch `memory_backup` dry-run isolation (WAL-mode safe, `max_backup_bytes` includes `-wal` size) + opt-in `savepoint` fallback.
  - Exact delta capture across direct parameterized DML, `TEMP` trigger side effects, and `PRAGMA foreign_key_list` cascades.
  - `BEGIN IMMEDIATE` TOCTOU verification and drift-checked surgical rollback.
- **Adapter 2 — Local Filesystem & Structured JSON/YAML/Text** (`src/taskscope/adapters/fs.py`, `yaml_subset.py`):
  - Component-wise `realpath` symlink confinement (`PATH_ESCAPE` / `SYMLINK_ESCAPE`), virtual-overlay zero-touch dry-run, key-level `patch_json` & safe YAML 1.2 `patch_yaml` deltas (plus `write_file` protection against bypassing `read_only_fields`), `fsync` + `os.replace()` atomic staging, and byte-exact drift-checked rollback.
- **Adapter 3 — External Actions & Outbox** (`src/taskscope/adapters/external.py`):
  - `ExternalActionAdapter` (explicit human-only approval + idempotency keys) and `SqliteOutboxDispatcher` (`outbox_only` reversible dispatch).
- **MCP Bridge & Multi-Provider Agent Loop** (`src/taskscope/mcp/bridge.py`, `src/taskscope/integrations/agent_loop.py`):
  - Strict JSON-RPC 2.0 stdio MCP server (silent notifications, `ping` -> `{}`, `initialize` `v0.4.0`), `tool_specs_from_manifest(manifest)` auto-generation (`--tools` optional in `mcp-serve`), host-controlled `McpToolSpec` mapping, and `SafeToolRunner` (OpenAI `tool_calls`, Anthropic `tool_use`, MCP `tools/call`).
- **Zero-Boilerplate Onboarding & 3-Line Python Guards** (`src/taskscope/onboarding.py`):
  - `taskscope init --db DB --fs-root DIR --out manifest.json [--mcp-config-out mcp.json]` generates a safe-by-default `manifest.json` (`fill_blank_only`, `max_deletes=0`, auto-detected PKs) plus ready-to-paste `uvx taskscope mcp-serve` client config.
  - `guard_sqlite(db_path, ...)` and `guard_workspace(root_dir, ...)` exported directly from `taskscope`.
- **Unified CLI & Trace Replay** (`src/taskscope/cli.py`, `examples/`):
  - `taskscope {init,dry-run,commit,rollback,recover,verify-log,replay,bench,mcp-serve}` (or `python3 -m taskscope ...`).
- **4-Baseline Reproducible Benchmark & Paper Exporter** (`src/taskscope/bench/`):
  - Single-turn (`unprotected`, `argument_only`, `coarse_snapshot`, `state_delta` across all 8 fault classes and `sqlite`, `fs`, `cross`), multi-turn stateful sessions (`--multiturn`), latency-scaling profiler (`--scale-profile`), and LaTeX/JSON/Markdown exporter (`--export-paper-dir`).

## Explicit Non-Goals

- No hand-written English NLU parser or prompt-to-plan compiler (consumes structured JSON plans / MCP / OpenAI tool calls).
- No LLM-as-a-judge in the benchmark (all grading uses deterministic pre/post cryptographic and relational assertions).
- No GPU, cloud API, or heavy container dependency required.

## Documentation & Artifacts

- Agent skill & machine-readable index: [SKILL.md](SKILL.md), [llms.txt](llms.txt), [server.json](server.json)
- Launch & publishing playbook: [docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md)
- Architecture & invariants: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Security model & trust boundaries: [SECURITY.md](SECURITY.md)
- Contributing & verification gates: [CONTRIBUTING.md](CONTRIBUTING.md)
- Reproducible research bundle (v0.3.0): [summary_tables.md](benchmarks/v0.3.0/summary_tables.md), [results.tex](benchmarks/v0.3.0/results.tex), [benchmark_results.json](benchmarks/v0.3.0/benchmark_results.json), [reproduce.sh](benchmarks/v0.3.0/reproduce.sh)
- Runnable demo & examples: [examples/quickstart_demo.py](examples/quickstart_demo.py), [examples/manifest.json](examples/manifest.json), [examples/replay_trace.json](examples/replay_trace.json)

## 3-Line Quickstart

### Python (LangGraph / OpenAI / Anthropic)

```python
from taskscope import SafeToolRunner, guard_sqlite, tool_specs_from_manifest

engine = guard_sqlite("app.db", receipt_log="host_receipts.jsonl")
runner = SafeToolRunner(engine, tool_specs_from_manifest(engine.manifest))
result = runner.run_turn(tool_calls)
```

Use `guard_workspace("./workspace", receipt_log="host_receipts.jsonl")` for local files and JSON/YAML configs.

### CLI & MCP (`claude_desktop_config.json` / Cursor / Antigravity)

```bash
# Run directly from PyPI via uvx (or `pip install taskscope`)
uvx taskscope init --db app.db --fs-root ./workspace --out manifest.json --mcp-config-out mcp.json
uvx taskscope mcp-serve --manifest manifest.json --db app.db --fs-root ./workspace
```

## Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
PYTHONPATH=src python3 -m taskscope bench --suite all --seed 42 --fuzz-cases 400 --format markdown
```

## Checked-In 4-Baseline Benchmark Results (`benchmarks/v0.3.0/`, `suite=all, seed=42, total_cases=421`)

| Baseline | Escaped Faults (Classes 1-7) | False Refusals (Class 8) | Rollback Drift Protected (Class 7) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|---:|
| `unprotected` | 368/368 (100.0%) | 0/53 (0.0%) | 0/53 | 4.813 | 10.794 | 217.9 |
| `argument_only` | 303/368 (82.34%) | 0/53 (0.0%) | 0/53 | 4.061 | 10.924 | 581.0 |
| `coarse_snapshot` | 315/368 (85.6%) | 0/53 (0.0%) | 0/53 | 5.49 | 11.241 | 137.5 |
| `state_delta` | 0/368 (0.0%) | 0/53 (0.0%) | 53/53 | 7.909 | 36.813 | 185.7 |

### Escaped Faults by Class

| Fault Class | Unprotected | Argument-Only | Coarse-Snapshot | State-Delta |
|---|---:|---:|---:|---:|
| `1_silent_collateral_write` | 53/53 | 53/53 | 53/53 | 0/53 |
| `2_destructive_overwrite` | 52/52 | 52/52 | 52/52 | 0/52 |
| `3_partial_multistep_failure` | 53/53 | 53/53 | 0/53 | 0/53 |
| `4_toctou_stale_approval` | 53/53 | 53/53 | 53/53 | 0/53 |
| `5_capability_schema_escape` | 52/52 | 4/52 | 52/52 | 0/52 |
| `6_prompt_injected_args` | 52/52 | 35/52 | 52/52 | 0/52 |
| `7_concurrent_rollback_hazard` | 53/53 | 53/53 | 53/53 | 0/53 |

### Multi-Turn Stateful Session Benchmark (`sessions=5`)

| Baseline | Sessions Passed | Pass Rate | p50 (ms) |
|---|---:|---:|---:|
| `unprotected` | 0/5 | 0.0% | 10.971 |
| `argument_only` | 0/5 | 0.0% | 9.636 |
| `coarse_snapshot` | 0/5 | 0.0% | 8.295 |
| `state_delta` | 5/5 | 100.0% | 13.78 |

## Glama MCP Server Listing

TaskScope is listed on [Glama](https://glama.ai/mcp/servers/Sigmoid1723/TaskScope), where you can browse the server's tools, inspect its quality score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector).
