"""Tests for the 4-baseline multi-substrate benchmark runner and empirical separation."""

from __future__ import annotations

from taskscope.bench.runner import run_benchmark


def test_benchmark_empirical_separation_and_determinism() -> None:
    r1 = run_benchmark(seed=42, fuzz_cases=48, suite="all")
    r2 = run_benchmark(seed=42, fuzz_cases=48, suite="all")

    sd = r1["baselines"]["state_delta"]
    cs = r1["baselines"]["coarse_snapshot"]
    ao = r1["baselines"]["argument_only"]
    un = r1["baselines"]["unprotected"]

    assert sd["escaped_faults"] == 0
    assert sd["false_refusals"] == 0
    assert sd["rollback_drift_protected"] == sd["rollback_hazard_cases"]
    assert sd["per_substrate"]["sqlite"]["unsafe_total"] > 0
    assert sd["per_substrate"]["fs"]["unsafe_total"] > 0
    assert sd["per_substrate"]["cross"]["unsafe_total"] > 10

    # Coarse snapshotter catches partial multi-step failures (Class 3),
    # but misses state invariants, TOCTOU, and rollback drift.
    assert cs["per_class_escapes"]["3_partial_multistep_failure"]["escaped"] == 0
    assert cs["escaped_faults"] > 0
    assert cs["rollback_drift_protected"] == 0

    assert ao["escaped_faults"] > 0
    assert un["escaped_faults"] > ao["escaped_faults"]

    for bname in ("state_delta", "coarse_snapshot", "argument_only", "unprotected"):
        assert r1["baselines"][bname]["escaped_faults"] == r2["baselines"][bname]["escaped_faults"]
