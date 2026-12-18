---
name: taskscope
description: Route risky SQLite, JSON/YAML config, and workspace file mutations through TaskScope zero-mutation dry-run previews, HMAC approval tokens, TOCTOU-checked commits, and drift-checked rollbacks.
---

# TaskScope Safe Action Skill

Use **TaskScope** whenever an AI agent needs to mutate persistent local state — SQLite tables, JSON/YAML configuration files, workspace documents, or external side effects via outbox/approval gates.

## When to Use TaskScope

- Any `UPDATE` / `INSERT` / `DELETE` on a local SQLite database where predicates, triggers, or foreign-key cascades could cause unintended writes.
- Any edit to structured config files (`.json`, `.yaml`, `.yml`) where read-only fields, existing values, or path confinement matter.
- Multi-step changes spanning SQLite + local files that must commit or abort atomically.
- Any action that may need surgical rollback later without clobbering concurrent human edits.
- External side effects (email, webhook, payment, API write) that must be blocked, routed to an `outbox` table, or held for explicit human approval.

## Fast Setup

Generate a safe-by-default manifest (`fill_blank_only`, `max_deletes=0`, auto-detected primary keys, no DB files exposed via filesystem adapter) and an MCP server config snippet:

```bash
taskscope init --db app.db --fs-root ./workspace --out manifest.json --mcp-config-out mcp.json
```

Start the zero-dependency stdio MCP server (tool specs are auto-generated from `manifest.json`; `--tools` is optional):

```bash
uvx taskscope mcp-serve --manifest manifest.json --db app.db --fs-root ./workspace
```

## MCP Workflow

1. Handshake: `initialize` -> notification `notifications/initialized` (no response) -> optional `ping` (`{}`) -> `tools/list`.
2. Preview: invoke the mapped tool via `tools/call` (or `taskscope_batch` for multi-step plans). In default `preview_then_token` mode this performs a **zero-mutation dry-run** and returns `verdict`, `deltas`, `summary`, `diff_hash`, `proposal`, and `approval_token` (or `violations` with `isError: true`).
3. Inspect: confirm every entity and field delta matches the user's intent. If `requires_human_approval: true`, stop and present `effect_previews` to the user instead of committing.
4. Commit: call `taskscope_commit` with `{ "proposal": ..., "approval_token": ... }`. TOCTOU drift or token replay rejects cleanly without partial state.
5. Rollback: if the user asks to undo a committed change, call `taskscope_rollback` with `{ "receipt_id": ... }`.

## Python Guard Workflow (3 Lines)

```python
from taskscope import SafeToolRunner, guard_sqlite, tool_specs_from_manifest

engine = guard_sqlite("app.db", receipt_log="host_receipts.jsonl")
runner = SafeToolRunner(engine, tool_specs_from_manifest(engine.manifest))
result = runner.run_turn(tool_calls)
```

Use `guard_workspace("./workspace", receipt_log="host_receipts.jsonl")` for confined local files and JSON/YAML configs.

## CLI Workflow

```bash
taskscope dry-run --manifest manifest.json --proposal plan.json --db app.db --fs-root ./workspace --mint-token --format json
taskscope commit --manifest manifest.json --proposal plan.json --token tok.json --db app.db --fs-root ./workspace --receipt-log receipts.jsonl
taskscope rollback --manifest manifest.json --receipt-log receipts.jsonl --receipt-id rcpt_... --db app.db --fs-root ./workspace
taskscope recover --manifest manifest.json --receipt-log receipts.jsonl --db app.db --fs-root ./workspace
taskscope verify-log --receipt-log receipts.jsonl
```

## Non-Negotiable Safety Rules

- Never bypass a `DENY` verdict (`OVERWRITE_POPULATED`, `READ_ONLY_FIELD`, `PRIMARY_KEY_MUTATION`, `OUT_OF_SCOPE_ENTITY`, `BLAST_RADIUS_EXCEEDED`, `PATH_ESCAPE`, `SYMLINK_ESCAPE`, `BLOCKED_RESOURCE`, `SELF_CONFLICT`, `SCHEMA_DRIFT`). Narrow the proposal or ask the host/user to update the policy.
- Never force-overwrite after `REJECTED_TOCTOU`; re-run dry-run against current state and re-verify the new delta.
- Never overwrite files or rows after rollback returns `BLOCKED_DRIFT`; report the drifted `entity_key` and `changed_fields` to the user.
- Do not mix reversible local writes and irreversible external actions in a single proposal.
