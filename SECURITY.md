# Security Model & Policy

## Threat Model & Trust Boundaries

TaskScope enforces a strict host-controlled boundary between untrusted AI agent proposals and mutable local state:

- **Trusted (Host-Owned):**
  - `Manifest` (resource declarations, read-only vs. writable targets, overwrite rules, blast-radius limits, irreversible gates)
  - `TaskScope` / `ScopeTemplate` (monotonically restrictive per-request narrowing; can never widen `Manifest`)
  - HMAC-SHA256 `TokenService` secret key (used to mint and verify single-use `ApprovalToken`s)
  - `JsonlReceiptStore` (host-isolated append-only hash-chained audit log)
  - `McpToolSpec` mappings and `ExternalActionAdapter` / `SqliteOutboxDispatcher` host handlers
- **Untrusted:**
  - Incoming `Proposal`, `ActionStep`, `params`, `untrusted_metadata`, and MCP / OpenAI / Anthropic tool calls.

## Key Security Guarantees

1. **Zero-Mutation Dry-Run:** Proposals are evaluated on an isolated SQLite `:memory:` backup (or explicit `savepoint`) and an in-memory filesystem overlay before any live state is touched.
2. **State-Delta Invariants:** `DeltaVerifier` checks the *actual computed diff* (including SQLite trigger and FK cascade side effects, and structured JSON/YAML key-level diffs), blocking silent collateral writes, `fill_blank_only` overwrites of populated values, blast-radius explosions, self-conflicts, and schema drift.
3. **TOCTOU & Replay Defense:** `ApprovalToken` binds `(proposal_hash, manifest_hash, scope_hash, diff_hash, pre_state_hashes, adapter_diff_hashes)` via constant-time HMAC-SHA256 and is single-use. Commits re-verify live state hashes and computed `diff_hash` inside atomic boundaries.
4. **Confinement:** `FilesystemAdapter` enforces component-wise `realpath` symlink confinement (`PATH_ESCAPE` / `SYMLINK_ESCAPE`), prevents `write_file` from bypassing structured `read_only_fields`, and breaks POSIX hardlinks safely via `os.replace()`.
5. **Irreversible Action Gating:** External side effects default to `block` and otherwise require either `outbox_only` or explicit `human:`-prefixed approval tokens.

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers with a minimal deterministic reproduction (`Proposal` + `Manifest` + substrate state) rather than opening a public issue.
