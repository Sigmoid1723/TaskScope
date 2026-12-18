"""Tests for Multi-Turn Stateful Session Benchmark and Paper Artifact Exporter."""

from __future__ import annotations

import json
from pathlib import Path

from taskscope.bench.export import export_paper_artifacts
from taskscope.bench.multiturn import run_multiturn_benchmark
from taskscope.bench.runner import format_markdown, run_benchmark


def test_multiturn_benchmark_state_delta_passes_all_sessions() -> None:
    mt = run_multiturn_benchmark()
    assert mt["total_sessions"] == 5
    assert mt["baselines"]["state_delta"]["sessions_passed"] == 5
    assert mt["baselines"]["state_delta"]["pass_rate_pct"] == 100.0

    # Other baselines fail multi-turn stateful safety/preservation checks
    for bname in ("unprotected", "argument_only", "coarse_snapshot"):
        assert mt["baselines"][bname]["sessions_passed"] < 5


def test_export_paper_artifacts(tmp_path: Path) -> None:
    report = run_benchmark(seed=42, fuzz_cases=24, suite="all")
    report["multiturn"] = run_multiturn_benchmark()
    md = format_markdown(report)

    paths = export_paper_artifacts(
        report,
        md,
        tmp_path,
        suite="all",
        seed=42,
        fuzz_cases=24,
        include_multiturn=True,
        include_scale=False,
    )
    assert paths["json"].exists()
    assert paths["markdown"].exists()
    assert paths["latex"].exists()
    assert paths["reproduce"].exists()

    loaded = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert "environment" in loaded
    tex = paths["latex"].read_text(encoding="utf-8")
    assert "\\toprule" in tex
    assert "\\bottomrule" in tex
    assert "Multi-Turn Stateful Session Benchmark" in tex
