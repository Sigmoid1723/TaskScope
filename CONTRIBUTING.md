# Contributing to TaskScope

## Development Setup

TaskScope has **zero third-party runtime dependencies** (Python 3.12 stdlib only). For development and testing:

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
```

## Adding a Substrate Adapter or Fault Class

1. **New `SubstrateAdapter`:** Implement `dry_run(manifest, proposal) -> AdapterDryRunOutput`, `commit_checked(manifest, proposal, token) -> AdapterCommitOutput`, and `surgical_rollback(manifest, receipt) -> RollbackResult` under `src/taskscope/adapters/`. Register it in `TransactionEngine`.
2. **New Benchmark Scenario / Fault Class:** Add deterministic cases in `src/taskscope/bench/scenarios.py` and seeded generators in `src/taskscope/bench/fuzzer.py` with explicit pre/post state oracles (never LLM-as-a-judge).

## Required Verification Gates

All pull requests must pass:
- `pyright` (`0 errors, 0 warnings`)
- `pytest -v` (`0 failed`, including property fuzzer asserting `0` escaped faults and `0%` false refusals)
- `PYTHONPATH=src python3 -m taskscope bench --suite all --seed 42 --fuzz-cases 48 --multiturn`
