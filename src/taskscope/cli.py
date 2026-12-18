"""Unified CLI for TaskScope (dry-run, commit, rollback, recover, replay, bench, mcp-serve)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from taskscope.adapters.fs import FilesystemAdapter
from taskscope.adapters.sqlite import SqliteAdapter
from taskscope.bench.export import export_paper_artifacts
from taskscope.bench.multiturn import run_multiturn_benchmark
from taskscope.bench.runner import format_markdown, run_benchmark, run_scale_profile
from taskscope.core.adapter import SubstrateAdapter
from taskscope.core.canonical import canonical_dumps
from taskscope.core.engine import TransactionEngine
from taskscope.core.preview import format_dry_run_preview
from taskscope.core.receipts import JsonlReceiptStore
from taskscope.core.serialization import (
    load_manifest_file,
    load_proposal_file,
    load_scope_file,
    load_token_file,
    load_trace_file,
    manifest_to_dict,
)
from taskscope.core.tokens import TokenService
from taskscope.mcp.bridge import McpSafeBridge, McpToolSpec, serve_stdio, tool_specs_from_manifest
from taskscope.onboarding import build_mcp_config, generate_manifest


def _build_engine(
    manifest_path: Path,
    db_path: Path | None,
    fs_root: Path | None,
    receipt_log: Path | None,
    secret_hex: str | None = None,
) -> TransactionEngine:
    manifest = load_manifest_file(manifest_path)
    adapters: dict[str, SubstrateAdapter] = {}
    if db_path is not None:
        adapters["sqlite"] = SqliteAdapter(db_path)
    if fs_root is not None:
        adapters["fs"] = FilesystemAdapter(fs_root)

    env_secret = secret_hex or os.environ.get("TASKSCOPE_SECRET_HEX")
    secret_bytes = bytes.fromhex(env_secret) if env_secret else None
    tokens = TokenService(secret_key=secret_bytes)
    store = JsonlReceiptStore(receipt_log)
    return TransactionEngine(manifest, adapters, token_service=tokens, receipt_store=store)


def _load_tool_specs(tools_path: Path) -> list[McpToolSpec]:
    raw = json.loads(tools_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Tools file must be a JSON array of tool spec objects")
    specs: list[McpToolSpec] = []
    for item in raw:
        specs.append(
            McpToolSpec(
                name=str(item["name"]),
                description=str(item.get("description", "")),
                input_schema=dict(item.get("input_schema", {"type": "object"})),
                adapter=str(item["adapter"]),
                resource=str(item["resource"]),
                op=item["op"],
            )
        )
    return specs


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="taskscope", description="TaskScope State-Aware Safe Action Layer CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    # dry-run
    p_dry = sub.add_parser("dry-run", help="Run zero-mutation dry-run and state-delta verification")
    p_dry.add_argument("--manifest", type=Path, required=True)
    p_dry.add_argument("--proposal", type=Path, required=True)
    p_dry.add_argument("--scope", type=Path, default=None)
    p_dry.add_argument("--db", type=Path, default=None)
    p_dry.add_argument("--fs-root", type=Path, default=None)
    p_dry.add_argument("--mint-token", action="store_true", help="Mint approval token if ALLOW (reversible)")
    p_dry.add_argument("--secret-hex", type=str, default=None)
    p_dry.add_argument("--format", choices=["preview", "json"], default="preview")

    # commit
    p_com = sub.add_parser("commit", help="Verify ApprovalToken and commit atomically with TOCTOU protection")
    p_com.add_argument("--manifest", type=Path, required=True)
    p_com.add_argument("--proposal", type=Path, required=True)
    p_com.add_argument("--token", type=Path, required=True)
    p_com.add_argument("--scope", type=Path, default=None)
    p_com.add_argument("--db", type=Path, default=None)
    p_com.add_argument("--fs-root", type=Path, default=None)
    p_com.add_argument("--receipt-log", type=Path, required=True)
    p_com.add_argument("--secret-hex", type=str, default=None)

    # rollback
    p_rb = sub.add_parser("rollback", help="Surgically rollback a committed receipt with drift detection")
    p_rb.add_argument("--manifest", type=Path, required=True)
    p_rb.add_argument("--receipt-log", type=Path, required=True)
    p_rb.add_argument("--receipt-id", type=str, required=True)
    p_rb.add_argument("--db", type=Path, default=None)
    p_rb.add_argument("--fs-root", type=Path, default=None)

    # recover
    p_rec = sub.add_parser("recover", help="Recover unresolved cross-adapter WAL intents after a crash")
    p_rec.add_argument("--manifest", type=Path, required=True)
    p_rec.add_argument("--receipt-log", type=Path, required=True)
    p_rec.add_argument("--db", type=Path, default=None)
    p_rec.add_argument("--fs-root", type=Path, default=None)

    # verify-log
    p_vlog = sub.add_parser("verify-log", help="Verify tamper-evident hash chain of a JSONL receipt log")
    p_vlog.add_argument("--receipt-log", type=Path, required=True)

    # replay
    p_rep = sub.add_parser("replay", help="Deterministically replay a proposal trace file")
    p_rep.add_argument("--manifest", type=Path, required=True)
    p_rep.add_argument("--trace", type=Path, required=True)
    p_rep.add_argument("--scope", type=Path, default=None)
    p_rep.add_argument("--db", type=Path, default=None)
    p_rep.add_argument("--fs-root", type=Path, default=None)
    p_rep.add_argument("--receipt-log", type=Path, default=None)
    p_rep.add_argument("--commit", action="store_true", help="Commit ALLOWed reversible proposals in trace")
    p_rep.add_argument("--format", choices=["summary", "json"], default="summary")

    # bench
    p_bench = sub.add_parser("bench", help="Run reproducible 3-baseline adversarial benchmark")
    p_bench.add_argument("--suite", choices=["sqlite", "fs", "cross", "all"], default="all")
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--fuzz-cases", type=int, default=400)
    p_bench.add_argument("--multiturn", action="store_true")
    p_bench.add_argument("--scale-profile", action="store_true")
    p_bench.add_argument("--export-paper-dir", type=Path, default=None)
    p_bench.add_argument("--output", type=Path, default=None)
    p_bench.add_argument("--format", choices=["markdown", "json"], default="markdown")

    # init
    p_init = sub.add_parser("init", help="Introspect SQLite DB and/or workspace to generate manifest.json and MCP config")
    p_init.add_argument("--db", type=Path, default=None)
    p_init.add_argument("--fs-root", type=Path, default=None)
    p_init.add_argument("--out", type=Path, required=True)
    p_init.add_argument("--mcp-config-out", type=Path, default=None)
    p_init.add_argument("--manifest-id", type=str, default=None)

    # mcp-serve
    p_mcp = sub.add_parser("mcp-serve", help="Run zero-dependency MCP JSON-RPC 2.0 server over stdio")
    p_mcp.add_argument("--manifest", type=Path, required=True)
    p_mcp.add_argument("--tools", type=Path, default=None, help="Optional JSON tool spec file; defaults to manifest auto-generation")
    p_mcp.add_argument("--db", type=Path, default=None)
    p_mcp.add_argument("--fs-root", type=Path, default=None)
    p_mcp.add_argument("--receipt-log", type=Path, default=None)
    p_mcp.add_argument("--mode", choices=["preview_then_token", "auto_reversible"], default="preview_then_token")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "dry-run":
        engine = _build_engine(args.manifest, args.db, args.fs_root, None, args.secret_hex)
        prop = load_proposal_file(args.proposal)
        scope = load_scope_file(args.scope) if args.scope else None
        res = engine.dry_run(prop, scope=scope)
        if args.format == "json":
            payload: dict[str, Any] = res.to_canonical_dict()
            if args.mint_token and res.verdict == "ALLOW" and res.reversibility == "reversible":
                payload["approval_token"] = engine.approve(res).to_canonical_dict()
            print(canonical_dumps(payload))
        else:
            print(format_dry_run_preview(res))
        return 0 if res.verdict == "ALLOW" else 2

    if args.command == "commit":
        engine = _build_engine(args.manifest, args.db, args.fs_root, args.receipt_log, args.secret_hex)
        prop = load_proposal_file(args.proposal)
        tok = load_token_file(args.token)
        scope = load_scope_file(args.scope) if args.scope else None
        rcpt = engine.commit(prop, tok, scope=scope)
        print(json.dumps(rcpt.to_canonical_dict(), indent=2))
        return 0 if rcpt.status == "COMMITTED" else 2

    if args.command == "rollback":
        engine = _build_engine(args.manifest, args.db, args.fs_root, args.receipt_log)
        rb = engine.rollback(args.receipt_id)
        print(json.dumps(rb.to_canonical_dict(), indent=2))
        return 0 if rb.status == "ROLLED_BACK" else 2

    if args.command == "recover":
        engine = _build_engine(args.manifest, args.db, args.fs_root, args.receipt_log)
        rep = engine.recover()
        print(json.dumps(rep.to_canonical_dict(), indent=2))
        return 0 if not rep.inconsistent_needs_review else 2

    if args.command == "verify-log":
        res = JsonlReceiptStore.verify_file(args.receipt_log)
        print(json.dumps(res.to_canonical_dict(), indent=2))
        return 0 if res.valid else 2

    if args.command == "replay":
        engine = _build_engine(args.manifest, args.db, args.fs_root, args.receipt_log)
        proposals = load_trace_file(args.trace)
        scope = load_scope_file(args.scope) if args.scope else None
        entries: list[dict[str, Any]] = []
        for prop in proposals:
            dry = engine.dry_run(prop, scope=scope)
            entry: dict[str, Any] = {
                "proposal_id": prop.proposal_id,
                "verdict": dry.verdict,
                "reversibility": dry.reversibility,
                "entities_affected": dry.summary.entities_affected,
                "violations": [v.code for v in dry.violations],
            }
            if args.commit and dry.verdict == "ALLOW" and dry.reversibility == "reversible":
                tok = engine.approve(dry)
                rcpt = engine.commit(prop, tok, scope=scope)
                entry["commit_status"] = rcpt.status
                entry["receipt_id"] = rcpt.receipt_id
            entries.append(entry)
        if args.format == "json":
            print(json.dumps({"trace_count": len(entries), "results": entries}, indent=2))
        else:
            for e in entries:
                viol = f" violations={e['violations']}" if e["violations"] else ""
                com = f" commit={e['commit_status']}" if "commit_status" in e else ""
                print(f"{e['proposal_id']}: {e['verdict']} (entities={e['entities_affected']}){viol}{com}")
        return 0

    if args.command == "bench":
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
        return 0

    if args.command == "init":
        excludes = [args.out]
        if args.mcp_config_out is not None:
            excludes.append(args.mcp_config_out)
        try:
            manifest = generate_manifest(
                db_path=args.db,
                fs_root=args.fs_root,
                manifest_id=args.manifest_id,
                exclude_paths=excludes,
            )
        except (ValueError, FileNotFoundError, NotADirectoryError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(manifest_to_dict(manifest), indent=2) + "\n", encoding="utf-8")

        mcp_cfg = build_mcp_config(
            args.out,
            db_path=args.db,
            fs_root=args.fs_root,
        )
        mcp_text = json.dumps(mcp_cfg, indent=2) + "\n"
        if args.mcp_config_out is not None:
            args.mcp_config_out.parent.mkdir(parents=True, exist_ok=True)
            args.mcp_config_out.write_text(mcp_text, encoding="utf-8")

        print(f"Wrote manifest ({len(manifest.resources)} resources, fill_blank_only, max_deletes=0): {args.out}")
        if args.mcp_config_out is not None:
            print(f"Wrote MCP config: {args.mcp_config_out}")
        print(mcp_text.rstrip())
        return 0

    if args.command == "mcp-serve":
        engine = _build_engine(args.manifest, args.db, args.fs_root, args.receipt_log)
        specs = _load_tool_specs(args.tools) if args.tools is not None else tool_specs_from_manifest(engine.manifest)
        bridge = McpSafeBridge(engine, specs, default_mode=args.mode)
        serve_stdio(bridge)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
