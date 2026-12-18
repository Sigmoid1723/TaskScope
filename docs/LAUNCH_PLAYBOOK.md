# TaskScope v0.4.0 Launch Playbook

Concrete, step-by-step publishing checklist for shipping **TaskScope v0.4.0** across GitHub, PyPI, MCP registries, developer communities, and arXiv/workshop venues using the checked-in `benchmarks/v0.3.0/` reproducibility bundle.

---

## 1. Pre-Flight Verification (Local)

Run all quality gates before creating a public tag:

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
python3 -m pip wheel --no-build-isolation --no-deps -w dist .
python3 -m build --no-isolation --sdist --wheel
```

Verify the wheel metadata and entry point (`taskscope --help`) in a clean temporary venv.

---

## 2. GitHub Repository & Release

1. Create a public GitHub repository named `TaskScope` under your account.
2. Confirm [server.json](../server.json) is configured for `Sigmoid1723/TaskScope` (`io.github.Sigmoid1723/taskscope` and `https://github.com/Sigmoid1723/TaskScope`).
3. Add repository topics: `ai-agents`, `mcp`, `mcp-server`, `sqlite`, `safety`, `transactional`, `zero-dependency`, `benchmark`, `python`.
4. Push `main` and verify `.github/workflows/ci.yml` passes cleanly on GitHub Actions.
5. Tag and publish release `v0.4.0`:
   ```bash
   git tag -a v0.4.0 -m "TaskScope v0.4.0: Zero-Friction Onboarding, Strict MCP & Discovery"
   git push -u origin main --tags
   ```
6. Attach the built `.whl` and `.tar.gz` artifacts to the GitHub Release and copy highlights from [CHANGELOG.md](../CHANGELOG.md).

---

## 3. PyPI Distribution (`pip install taskscope` & `uvx taskscope`)

1. Configure **PyPI Trusted Publishing** (OIDC) on `pypi.org` (and optionally `test.pypi.org`) matching [publish.yml](../.github/workflows/publish.yml):
   - **Owner**: `Sigmoid1723`
   - **Repository**: `TaskScope`
   - **Workflow name**: `publish.yml`
   - **Environment**: `pypi` for production (runs automatically on GitHub Release `published` or manual `workflow_dispatch`), or `testpypi` for TestPyPI (runs via manual `workflow_dispatch` with `testpypi: true`).
   - Alternatively, upload locally with `twine`:
     ```bash
     python3 -m pip install --upgrade build twine
     python3 -m build
     twine check dist/*
     twine upload --repository testpypi dist/*
     # Verify in a clean environment:
     pip install --index-url https://test.pypi.org/simple/ taskscope==0.4.0
     taskscope init --help
     # Then publish to production PyPI:
     twine upload dist/*
     ```
2. Smoke-test zero-install execution with `uv`:
   ```bash
   uvx taskscope --help
   uvx taskscope init --db app.db --fs-root ./workspace --out manifest.json --mcp-config-out mcp.json
   uvx taskscope mcp-serve --manifest manifest.json --db app.db --fs-root ./workspace
   ```

---

## 4. MCP Registries (Official Registry, Smithery, Glama)

1. **Official MCP Registry (`registry.modelcontextprotocol.io`)**:
   - Confirm `server.json` matches `io.github.Sigmoid1723/taskscope` and PyPI version `0.4.0`.
   - `README.md` already includes the required PyPI ownership verification marker (`<!-- mcp-name: io.github.Sigmoid1723/taskscope -->`); publish `taskscope` `0.4.0` to PyPI **before** running `mcp-publisher publish`.
   - Validate and publish via `mcp-publisher`:
     ```bash
     mcp-publisher login github
     mcp-publisher validate server.json
     mcp-publisher publish
     ```
2. **Smithery & Glama**:
   - Submit the GitHub repository URL and `server.json` entry.
   - Include the `uvx taskscope mcp-serve --manifest ...` command and link to [SKILL.md](../SKILL.md) and [llms.txt](../llms.txt).
   - Verify the listed tool description notes **zero third-party runtime dependencies** and **default `preview_then_token` safety**.

---

## 5. Developer Community Launch

Use concrete, reproducible facts from [benchmarks/v0.3.0/summary_tables.md](../benchmarks/v0.3.0/summary_tables.md):

- **Core hook**: *"TaskScope (MIT, zero runtime deps): dry-run state-delta verification, HMAC approval tokens, TOCTOU commits, and drift-checked rollbacks for AI agents touching SQLite & local files — 0/368 escaped faults vs 303/368 for argument-only guards (`p50 = 7.909 ms`)."*
- **30-second demo**: show `taskscope init` -> `uvx taskscope mcp-serve` (no `--tools` file required) and the 3-line Python snippet (`guard_sqlite("app.db")`, `SafeToolRunner`, `tool_specs_from_manifest`).
- **Target channels**:
  - **Show HN**: Link directly to GitHub README + `benchmarks/v0.3.0/reproduce.sh`; explicitly state non-goals (structured tool calls/plans, deterministic oracle, no LLM-as-a-judge).
  - **r/mcp**: Highlight strict MCP JSON-RPC 2.0 compatibility (`initialize` -> `notifications/initialized` -> `ping` -> `tools/list` -> `tools/call` -> `commit` -> `rollback`), auto-generated manifest tools, and `server.json`.
  - **r/Python**: Highlight Python 3.12 stdlib-only architecture, `pyright` clean, `pytest`, SQLite `TEMP` trigger + FK cascade capture, and YAML 1.2 subset parser.
  - **r/LocalLLaMA & LangGraph / OpenAI / Anthropic forums**: Highlight local zero-cloud safety, `SafeToolRunner` message normalization, and multi-turn `5/5` vs `0/5` session pass rate.

---

## 6. arXiv / Workshop Paper Submission

Use the checked-in reproducibility bundle under [benchmarks/v0.3.0/](../benchmarks/v0.3.0/):

- **Quantitative artifacts**:
  - `benchmarks/v0.3.0/benchmark_results.json` (raw deterministic results, `suite=all, seed=42, total_cases=421`)
  - `benchmarks/v0.3.0/summary_tables.md` (single-turn, per-class, per-substrate, multi-turn, and latency-scaling tables)
  - `benchmarks/v0.3.0/results.tex` (drop-in LaTeX tables)
  - `benchmarks/v0.3.0/reproduce.sh` (one-command regeneration script)
- **Key headline metrics to cite consistently**:
  - Single-turn (`total_cases=421`): `state_delta` achieves **0/368 (0.0%)** escaped faults, **0/53 (0.0%)** false refusals, **53/53** rollback drift protection, **`p50 = 7.909 ms`**, **`p95 = 36.813 ms`**, and **`185.7 KiB`** peak RAM — compared to `unprotected` (`368/368`), `argument_only` (`303/368`, `82.34%`), and `coarse_snapshot` (`315/368`, `85.6%`).
  - Multi-turn (`sessions=5`): `state_delta` passes **5/5 (100.0%, `p50 = 13.78 ms`)** vs **0/5 (0.0%)** for all three baselines.
  - Scaling: SQLite `savepoint` dry-run stays at `p50 = 1.595 ms` at 10,000 rows; `memory_backup` is `p50 = 3.048 ms` at 10,000 rows.
- **Submission checklist**:
  1. Pin exact git commit hash and release tag `v0.4.0` in the paper's reproducibility section.
  2. Re-run `bash benchmarks/v0.3.0/reproduce.sh` in a clean environment to verify bit-identical fault counts.
  3. Document explicit limitations / threats to validity: synthetic + fuzzed deterministic harness (no LLM-as-a-judge), SQLite + local FS + outbox substrates (no distributed Postgres/S3 yet), and single-host `os.replace` durability assumptions.
  4. Include `LICENSE` (MIT) and link the GitHub release archive / Zenodo DOI if archived for camera-ready.
