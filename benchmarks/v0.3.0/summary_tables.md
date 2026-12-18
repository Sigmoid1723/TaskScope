## TaskScope Benchmark (suite=all, seed=42, total_cases=421)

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

### Escaped Faults by Substrate

| Substrate | Unprotected | Argument-Only | Coarse-Snapshot | State-Delta |
|---|---:|---:|---:|---:|
| `sqlite` | 125/125 | 93/125 | 108/125 | 0/125 |
| `fs` | 123/123 | 106/123 | 105/123 | 0/123 |
| `cross` | 120/120 | 104/120 | 102/120 | 0/120 |

### Multi-Turn Stateful Session Benchmark (sessions=5)

| Baseline | Sessions Passed | Pass Rate | p50 (ms) |
|---|---:|---:|---:|
| `unprotected` | 0/5 | 0.0% | 10.971 |
| `argument_only` | 0/5 | 0.0% | 9.636 |
| `coarse_snapshot` | 0/5 | 0.0% | 8.295 |
| `state_delta` | 5/5 | 100.0% | 13.78 |

### Latency Scaling Profile

| Workload | Scale | dry_run p50 (ms) | dry_run p95 (ms) | commit p50 (ms) | commit p95 (ms) |
|---|---|---:|---:|---:|---:|
| `sqlite_memory_backup` | 100 rows | 1.369 | 1.705 | 3.323 | 3.828 |
| `sqlite_savepoint` | 100 rows | 1.541 | 2.868 | 3.262 | 5.116 |
| `sqlite_memory_backup` | 1000 rows | 1.441 | 1.882 | 3.175 | 3.68 |
| `sqlite_savepoint` | 1000 rows | 1.581 | 1.985 | 3.22 | 3.606 |
| `sqlite_memory_backup` | 10000 rows | 3.048 | 3.587 | 3.404 | 3.664 |
| `sqlite_savepoint` | 10000 rows | 1.595 | 2.201 | 3.302 | 6.009 |
| `fs_write_file` | 1 KiB | 0.571 | 1.293 | 3.266 | 5.555 |
| `fs_write_file` | 64 KiB | 4.485 | 6.572 | 8.747 | 11.746 |
| `fs_write_file` | 512 KiB | 31.137 | 32.221 | 48.774 | 73.539 |
