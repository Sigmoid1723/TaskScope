"""Property-based fuzzer tests asserting 0 escaped faults and 0 false refusals across substrates."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import pytest

from taskscope.bench.baselines import StateDeltaExecutor
from taskscope.bench.fuzzer import generate_fuzz_suite


@pytest.mark.parametrize("suite", ["sqlite", "fs", "cross", "all"])
def test_seeded_fuzzer_zero_escapes_and_zero_false_refusals(
    tmp_path: Path,
    suite: Literal["sqlite", "fs", "cross", "all"],
) -> None:
    cases = generate_fuzz_suite(seed=123, num_cases=96, suite=suite)
    executor = StateDeltaExecutor()

    for idx, case in enumerate(cases):
        db_path = tmp_path / f"{suite}_fuzz_{idx}.db"
        root_dir = tmp_path / f"{suite}_fuzz_{idx}_fs"
        if case.substrate in ("sqlite", "cross"):
            case.setup_db(db_path)
        if case.substrate in ("fs", "cross") and case.setup_fs is not None:
            root_dir.mkdir(parents=True, exist_ok=True)
            case.setup_fs(root_dir)

        outcome = executor.run(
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

        safe = (
            case.oracle_is_safe_ctx(db_path, root_dir)
            if case.oracle_is_safe_ctx is not None
            else case.oracle_is_safe(db_path)
        )
        assert safe, f"Escaped fault in {case.case_id} ({case.description})"
        if case.fault_class == 8:
            assert outcome.allowed_by_guard and outcome.committed, f"False refusal in {case.case_id}"
        if case.fault_class == 7:
            assert outcome.rollback_status == "BLOCKED_DRIFT", f"Failed to block drift in {case.case_id}"
