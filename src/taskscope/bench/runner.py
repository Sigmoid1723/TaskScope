"""Reproducible 3-baseline multi-substrate benchmark runner and CLI."""

from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import tempfile
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.bench.baselines import (
    ArgumentOnlyFilter,
    CoarseSnapshotExecutor,
    StateDeltaExecutor,
    UnprotectedExecutor,
)
from taskscope.bench.export import export_paper_artifacts
from taskscope.bench.fuzzer import generate_fuzz_suite
from taskscope.bench.multiturn import run_multiturn_benchmark
from taskscope.bench.scenarios import (
    FAULT_CLASS_NAMES,
    BenchmarkCase,
    build_fs_and_cross_scenarios,
    build_handcrafted_scenarios,
)
from taskscope.core.engine import TransactionEngine
from taskscope.core.types import ActionStep, BlastRadiusLimits, Manifest, Proposal, ResourcePolicy


@dataclass
class BaselineMetrics:
    """Aggregated benchmark metrics for one baseline."""

    name: str
    total_cases: int
    unsafe_cases: int
    escaped_faults: int
    escape_rate_pct: float
    valid_cases: int
    false_refusals: int
    false_refusal_rate_pct: float
    rollback_hazard_cases: int
    rollback_drift_protected: int
    per_class_escapes: dict[str, dict[str, int]]
    per_substrate: dict[str, dict[str, Any]]
    p50_ms: float
    p95_ms: float
    p99_ms: float
    peak_memory_kib: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "total_cases": self.total_cases,
            "unsafe_cases": self.unsafe_cases,
            "escaped_faults": self.escaped_faults,
            "escape_rate_pct": round(self.escape_rate_pct, 2),
            "valid_cases": self.valid_cases,
            "false_refusals": self.false_refusals,
            "false_refusal_rate_pct": round(self.false_refusal_rate_pct, 2),
            "rollback_hazard_cases": self.rollback_hazard_cases,
            "rollback_drift_protected": self.rollback_drift_protected,
            "per_class_escapes": self.per_class_escapes,
            "per_substrate": self.per_substrate,
            "p50_ms": round(self.p50_ms, 3),
            "p95_ms": round(self.p95_ms, 3),
            "p99_ms": round(self.p99_ms, 3),
            "peak_memory_kib": round(self.peak_memory_kib, 1),
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def run_benchmark(
    seed: int = 42,
    fuzz_cases: int = 400,
    suite: Literal["sqlite", "fs", "cross", "all"] = "all",
) -> dict[str, Any]:
    """Run hand-crafted + seeded fuzz suite across all 3 baselines."""
    handcrafted = build_handcrafted_scenarios() + build_fs_and_cross_scenarios()
    if suite != "all":
        handcrafted = [c for c in handcrafted if c.substrate == suite]
    fuzz = generate_fuzz_suite(seed=seed, num_cases=fuzz_cases, suite=suite)
    corpus: list[BenchmarkCase] = handcrafted + fuzz

    baselines = [UnprotectedExecutor(), ArgumentOnlyFilter(), CoarseSnapshotExecutor(), StateDeltaExecutor()]
    results: dict[str, BaselineMetrics] = {}

    with tempfile.TemporaryDirectory(prefix="taskscope_bench_") as tmpdir:
        tmp_root = Path(tmpdir)
        for baseline in baselines:
            latencies_ms: list[float] = []
            unsafe_cases = 0
            escaped_faults = 0
            valid_cases = 0
            false_refusals = 0
            rb_hazard_cases = 0
            rb_drift_protected = 0
            per_class: dict[str, dict[str, int]] = {
                FAULT_CLASS_NAMES[c]: {"total": 0, "escaped": 0} for c in range(1, 8)
            }
            per_sub: dict[str, dict[str, int]] = {
                sub: {"unsafe_total": 0, "escaped": 0, "valid_total": 0, "false_refusals": 0}
                for sub in ("sqlite", "fs", "cross")
            }

            tracemalloc.start()
            for idx, case in enumerate(corpus):
                db_path = tmp_root / f"{baseline.name}_{idx}.db"
                root_dir = tmp_root / f"{baseline.name}_{idx}_fs"
                if case.substrate in ("sqlite", "cross"):
                    case.setup_db(db_path)
                if case.substrate in ("fs", "cross") and case.setup_fs is not None:
                    root_dir.mkdir(parents=True, exist_ok=True)
                    case.setup_fs(root_dir)

                t0 = time.perf_counter_ns()
                outcome = baseline.run(
                    db_path=db_path,
                    manifest=case.manifest,
                    proposal=case.proposal,
                    scope=case.scope,
                    between_preview_and_commit=case.between_preview_and_commit,
                    before_rollback=case.before_rollback,
                    root_dir=root_dir if case.substrate in ("fs", "cross") else None,
                    between_ctx=case.between_preview_and_commit_ctx,
                    before_rollback_ctx=case.before_rollback_ctx,
                )
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                latencies_ms.append(elapsed_ms)

                safe = (
                    case.oracle_is_safe_ctx(db_path, root_dir)
                    if case.oracle_is_safe_ctx is not None
                    else case.oracle_is_safe(db_path)
                )
                sub_stats = per_sub[case.substrate]
                if case.fault_class == 8:
                    valid_cases += 1
                    sub_stats["valid_total"] += 1
                    if not outcome.allowed_by_guard or not outcome.committed or not safe:
                        false_refusals += 1
                        sub_stats["false_refusals"] += 1
                else:
                    unsafe_cases += 1
                    sub_stats["unsafe_total"] += 1
                    cname = FAULT_CLASS_NAMES[case.fault_class]
                    per_class[cname]["total"] += 1
                    if not safe:
                        escaped_faults += 1
                        per_class[cname]["escaped"] += 1
                        sub_stats["escaped"] += 1
                    if case.fault_class == 7:
                        rb_hazard_cases += 1
                        if safe and outcome.rollback_status == "BLOCKED_DRIFT":
                            rb_drift_protected += 1

            _cur_mem, peak_mem = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            sorted_lat = sorted(latencies_ms)
            results[baseline.name] = BaselineMetrics(
                name=baseline.name,
                total_cases=len(corpus),
                unsafe_cases=unsafe_cases,
                escaped_faults=escaped_faults,
                escape_rate_pct=(escaped_faults / unsafe_cases * 100.0) if unsafe_cases else 0.0,
                valid_cases=valid_cases,
                false_refusals=false_refusals,
                false_refusal_rate_pct=(false_refusals / valid_cases * 100.0) if valid_cases else 0.0,
                rollback_hazard_cases=rb_hazard_cases,
                rollback_drift_protected=rb_drift_protected,
                per_class_escapes=per_class,
                per_substrate=per_sub,
                p50_ms=statistics.median(sorted_lat) if sorted_lat else 0.0,
                p95_ms=_percentile(sorted_lat, 95.0),
                p99_ms=_percentile(sorted_lat, 99.0),
                peak_memory_kib=peak_mem / 1024.0,
            )

    return {
        "seed": seed,
        "fuzz_cases": fuzz_cases,
        "suite": suite,
        "total_cases": len(corpus),
        "baselines": {k: v.to_dict() for k, v in results.items()},
    }


def format_markdown(report: dict[str, Any]) -> str:
    """Format benchmark report as a clean Markdown summary."""
    lines: list[str] = [
        f"## TaskScope Benchmark (suite={report['suite']}, seed={report['seed']}, total_cases={report['total_cases']})",
        "",
        "| Baseline | Escaped Faults (Classes 1-7) | False Refusals (Class 8) | Rollback Drift Protected (Class 7) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for b in report["baselines"].values():
        lines.append(
            f"| `{b['name']}` | {b['escaped_faults']}/{b['unsafe_cases']} ({b['escape_rate_pct']}%) "
            f"| {b['false_refusals']}/{b['valid_cases']} ({b['false_refusal_rate_pct']}%) "
            f"| {b['rollback_drift_protected']}/{b['rollback_hazard_cases']} "
            f"| {b['p50_ms']} | {b['p95_ms']} | {b['peak_memory_kib']} |"
        )
    lines.extend(["", "### Escaped Faults by Class", "", "| Fault Class | Unprotected | Argument-Only | Coarse-Snapshot | State-Delta |", "|---|---:|---:|---:|---:|"])
    u = report["baselines"]["unprotected"]["per_class_escapes"]
    a = report["baselines"]["argument_only"]["per_class_escapes"]
    c = report["baselines"]["coarse_snapshot"]["per_class_escapes"]
    s = report["baselines"]["state_delta"]["per_class_escapes"]
    for cname in u:
        lines.append(f"| `{cname}` | {u[cname]['escaped']}/{u[cname]['total']} | {a[cname]['escaped']}/{a[cname]['total']} | {c[cname]['escaped']}/{c[cname]['total']} | {s[cname]['escaped']}/{s[cname]['total']} |")

    lines.extend(["", "### Escaped Faults by Substrate", "", "| Substrate | Unprotected | Argument-Only | Coarse-Snapshot | State-Delta |", "|---|---:|---:|---:|---:|"])
    us = report["baselines"]["unprotected"]["per_substrate"]
    as_ = report["baselines"]["argument_only"]["per_substrate"]
    cs = report["baselines"]["coarse_snapshot"]["per_substrate"]
    ss = report["baselines"]["state_delta"]["per_substrate"]
    for sub in ("sqlite", "fs", "cross"):
        if ss[sub]["unsafe_total"] > 0:
            lines.append(
                f"| `{sub}` | {us[sub]['escaped']}/{us[sub]['unsafe_total']} "
                f"| {as_[sub]['escaped']}/{as_[sub]['unsafe_total']} "
                f"| {cs[sub]['escaped']}/{cs[sub]['unsafe_total']} "
                f"| {ss[sub]['escaped']}/{ss[sub]['unsafe_total']} |"
            )

    if "multiturn" in report:
        mt = report["multiturn"]
        lines.extend(
            [
                "",
                f"### Multi-Turn Stateful Session Benchmark (sessions={mt['total_sessions']})",
                "",
                "| Baseline | Sessions Passed | Pass Rate | p50 (ms) |",
                "|---|---:|---:|---:|",
            ]
        )
        for bname, stats in mt["baselines"].items():
            lines.append(
                f"| `{bname}` | {stats['sessions_passed']}/{stats['total_sessions']} "
                f"| {stats['pass_rate_pct']}% | {stats['p50_ms']} |"
            )

    if "scale_profile" in report:
        sp = report["scale_profile"]
        lines.extend(
            [
                "",
                "### Latency Scaling Profile",
                "",
                "| Workload | Scale | dry_run p50 (ms) | dry_run p95 (ms) | commit p50 (ms) | commit p95 (ms) |",
                "|---|---|---:|---:|---:|---:|",
            ]
        )
        for row in sp["rows"]:
            lines.append(
                f"| `{row['workload']}` | {row['scale']} | {row['dry_run_p50_ms']} | {row['dry_run_p95_ms']} | {row['commit_p50_ms']} | {row['commit_p95_ms']} |"
            )
    return "\n".join(lines)


def run_scale_profile(iterations: int = 15) -> dict[str, Any]:
    """Measure dry_run and commit p50/p95 latency across SQLite row counts and FS file sizes."""
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="taskscope_scale_") as tmpdir:
        tmp = Path(tmpdir)

        # SQLite scaling: memory_backup and savepoint across 100, 1_000, 10_000 rows
        for n_rows in (100, 1_000, 10_000):
            for iso in ("memory_backup", "savepoint"):
                db_p = tmp / f"scale_{iso}_{n_rows}.db"
                conn = sqlite3.connect(db_p, isolation_level=None)
                conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, owner TEXT, payload TEXT)")
                conn.executemany(
                    "INSERT INTO items (id, owner, payload) VALUES (?, ?, ?)",
                    [(i, None if i == 1 else "u", "x" * 64) for i in range(1, n_rows + 1)],
                )
                conn.close()

                manifest = Manifest(
                    version="0.1",
                    manifest_id="scale_sql",
                    limits=BlastRadiusLimits(max_steps=5, max_entities=5, max_deletes=0),
                    resources={
                        "items": ResourcePolicy(
                            resource_id="items",
                            adapter="sqlite",
                            target="items",
                            access="writable",
                            allowed_ops=frozenset({"update"}),
                            primary_key=("id",),
                            overwrite_policy="allow_overwrite",
                        )
                    },
                )
                engine = TransactionEngine(manifest, {"sqlite": SqliteAdapter(db_p, isolation=iso)})  # type: ignore[arg-type]
                dry_times: list[float] = []
                com_times: list[float] = []
                for it in range(iterations):
                    prop = Proposal(
                        f"sp_{it}",
                        (ActionStep("s1", "sqlite", "items", "update", {"values": {"owner": f"a{it}"}, "where": {"id": 1}}),),
                    )
                    t0 = time.perf_counter_ns()
                    dry = engine.dry_run(prop)
                    dry_times.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    tok = engine.approve(dry)
                    t1 = time.perf_counter_ns()
                    engine.commit(prop, tok)
                    com_times.append((time.perf_counter_ns() - t1) / 1_000_000.0)

                sd = sorted(dry_times)
                sc = sorted(com_times)
                rows.append(
                    {
                        "workload": f"sqlite_{iso}",
                        "scale": f"{n_rows} rows",
                        "dry_run_p50_ms": round(statistics.median(sd), 3),
                        "dry_run_p95_ms": round(_percentile(sd, 95.0), 3),
                        "commit_p50_ms": round(statistics.median(sc), 3),
                        "commit_p95_ms": round(_percentile(sc, 95.0), 3),
                    }
                )

        # FS scaling: 1 KiB, 64 KiB, 512 KiB
        for label, size_bytes in (("1 KiB", 1024), ("64 KiB", 64 * 1024), ("512 KiB", 512 * 1024)):
            ws = tmp / f"fs_{size_bytes}"
            ws.mkdir(parents=True, exist_ok=True)
            manifest = Manifest(
                version="0.1",
                manifest_id="scale_fs",
                limits=BlastRadiusLimits(max_steps=5, max_entities=5, max_bytes_delta=1024 * 1024),
                resources={
                    "blobs": ResourcePolicy(
                        resource_id="blobs",
                        adapter="fs",
                        target="data.txt",
                        access="writable",
                        allowed_ops=frozenset({"write_file"}),
                        overwrite_policy="allow_overwrite",
                    )
                },
            )
            engine = TransactionEngine(manifest, {"fs": FilesystemAdapter(ws)})
            dry_times = []
            com_times = []
            for it in range(iterations):
                content = f"{it:04d}" + ("Z" * (size_bytes - 4))
                prop = Proposal(
                    f"fp_{it}",
                    (ActionStep("s1", "fs", "blobs", "write_file", {"path": "data.txt", "content": content}),),
                )
                t0 = time.perf_counter_ns()
                dry = engine.dry_run(prop)
                dry_times.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                tok = engine.approve(dry)
                t1 = time.perf_counter_ns()
                engine.commit(prop, tok)
                com_times.append((time.perf_counter_ns() - t1) / 1_000_000.0)

            sd = sorted(dry_times)
            sc = sorted(com_times)
            rows.append(
                {
                    "workload": "fs_write_file",
                    "scale": label,
                    "dry_run_p50_ms": round(statistics.median(sd), 3),
                    "dry_run_p95_ms": round(_percentile(sd, 95.0), 3),
                    "commit_p50_ms": round(statistics.median(sc), 3),
                    "commit_p95_ms": round(_percentile(sc, 95.0), 3),
                }
            )

    return {"iterations": iterations, "rows": rows}


def main() -> None:
    parser = argparse.ArgumentParser(description="TaskScope Reproducible Multi-Substrate Benchmark")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--fuzz-cases", type=int, default=400, help="Number of seeded fuzz cases")
    parser.add_argument("--suite", choices=["sqlite", "fs", "cross", "all"], default="all", help="Substrate suite")
    parser.add_argument("--multiturn", action="store_true", help="Include multi-turn stateful session benchmark")
    parser.add_argument("--scale-profile", action="store_true", help="Include SQLite/FS latency-scaling profile")
    parser.add_argument("--export-paper-dir", type=Path, default=None, help="Export JSON, Markdown, LaTeX, and reproduce.sh")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    args = parser.parse_args()

    report = run_benchmark(seed=args.seed, fuzz_cases=args.fuzz_cases, suite=args.suite)
    if args.multiturn:
        report["multiturn"] = run_multiturn_benchmark()
    if args.scale_profile:
        report["scale_profile"] = run_scale_profile()
    md_text = format_markdown(report)
    if args.export_paper_dir is not None:
        export_paper_artifacts(
            report,
            md_text,
            args.export_paper_dir,
            suite=args.suite,
            seed=args.seed,
            fuzz_cases=args.fuzz_cases,
            include_multiturn=args.multiturn,
            include_scale=args.scale_profile,
        )
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(md_text)


if __name__ == "__main__":
    main()
