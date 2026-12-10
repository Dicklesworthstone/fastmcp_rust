# AGENTS.md — FastMCP Rust

> Guidelines for AI coding agents working in this Rust codebase.

**MCP 2026-07-28 support is under implementation and remains unverified.**  
**Aggregate MCP 2026-07-28 support is not claimed by FND-01.**  
Toolchain: pinned `nightly-2026-12-02` (rustc 1.102.0-nightly) with workspace `rust-version = "1.100"`.

---

## RULE 0 - THE FUNDAMENTAL OVERRIDE PREROGATIVE

If I tell you to do something, even if it goes against what follows below, YOU MUST LISTEN TO ME. I AM IN CHARGE, NOT YOU.

## RULE 0.5: DSR ONLY — NEVER GITHUB ACTIONS (REPEATED VIOLATION, PERMANENT RULE)

**This repository does NOT use GitHub Actions for CI, builds, tests, or releases. NEVER has as a matter of practice. NEVER will.**

1. **NEVER modify, "fix", re-enable, add, or remove anything under `.github/workflows/`.** The checked-in workflow files are inert legacy surface. Touching them is a wasted-work violation no matter how red the Actions badge is.
2. **NEVER diagnose, triage, or report GitHub Actions run failures as project work.** Actions redness is not a defect signal in this repo. Do not spend build minutes, tokens, or beads on it.
3. **ALL build / test / release / release-qualification work runs through DSR** (`dsr` — Doodlestein Self-Releaser at `~/.local/bin/dsr`): `dsr quality`, `dsr build`, `dsr release`, `dsr fallback` (check → build → release), `dsr signing`, `dsr sbom`, `dsr slsa`. Use `dsr status` / `dsr health` / `dsr check` first; `-n` dry-runs, `-j` for JSON.
4. Heavy compile offload still goes through **RCH** (`rch exec -- <cmd>`) per the build-first doctrine; DSR is the release/qualification pipeline around it.
5. If Actions runs appear red or cancelled: **ignore them and say nothing about them.** They are not evidence of anything about this codebase.

Violation history: 2026-09-15 an agent spent a full session modifying `ci.yml`/`modern-no-legacy.yml` and adding a retry workflow chasing Actions greenness. All of it was reverted. **Do not repeat this.**

---

## RULE NUMBER 1: NO FILE DELETION

**YOU ARE NEVER ALLOWED TO DELETE A FILE WITHOUT EXPRESS PERMISSION.** Even a new file that you yourself created, such as a test code file. You have a horrible track record of deleting critically important files or otherwise throwing away tons of expensive work. As a result, you have permanently lost any and all rights to determine that a file or folder should be deleted.

**YOU MUST ALWAYS ASK AND RECEIVE CLEAR, WRITTEN PERMISSION BEFORE EVER DELETING A FILE OR FOLDER OF ANY KIND.**

---

## Irreversible Git & Filesystem Actions — DO NOT EVER BREAK GLASS

1. **Absolutely forbidden commands:** `git reset --hard`, `git clean -fd`, `rm -rf`, or any command that can delete or overwrite code/data must never be run unless the user explicitly provides the exact command and states, in the same message, that they understand and want the irreversible consequences.
2. **No guessing:** If there is any uncertainty about what a command might delete or overwrite, stop immediately and ask the user for specific approval. "I think it's safe" is never acceptable.
3. **Safer alternatives first:** When cleanup or rollbacks are needed, request permission to use non-destructive options (`git status`, `git diff`, `git stash`, copying to backups) before ever considering a destructive command.
4. **Mandatory explicit plan:** Even after explicit user authorization, restate the command verbatim, list exactly what will be affected, and wait for a confirmation that your understanding is correct. Only then may you execute it—if anything remains ambiguous, refuse and escalate.
5. **Document the confirmation:** When running any approved destructive command, record (in the session notes / final response) the exact user text that authorized it, the command actually run, and the execution time. If that record is absent, the operation did not happen.

---

## Git Branch: ONLY Use `main`, NEVER `master`

**The default branch is `main`. The `master` branch exists only for legacy URL compatibility.**

- **All work happens on `main`** — commits, PRs, feature branches all merge to `main`
- **Never reference `master` in code or docs** — if you see `master` anywhere, it's a bug that needs fixing
- **The `master` branch must stay synchronized with `main`** — after pushing to `main`, also push to `master`:
  ```bash
  git push origin main:master
  ```

**If you see `master` referenced anywhere:**
1. Update it to `main`
2. Ensure `master` is synchronized: `git push origin main:master`

---

## Git Worktrees: ABSOLUTELY FORBIDDEN — NEVER USE WORKTREES

**NEVER create, use, or recommend `git worktree` in this repository for ANY reason.**

- **Single canonical checkout only:** All development, testing, verification, bug investigation, and release work happens directly on `main` in the single canonical repository checkout (`/Users/jemanuel/projects/fastmcp_rust`).
- **No `git worktree add` — ever:** Do NOT create scratch worktrees, per-bead worktrees, per-agent worktrees, diagnostic worktrees, or temporary checkouts in `/tmp`, `/private/tmp`, sibling directories, or anywhere else.
- **No side branches for routine work:** Work directly on `main`, commit cleanly, push to `origin main`, and mirror to `origin master` (`git push origin main:master`).
- **Concurrent agents coordinate in place:** Use MCP Agent Mail advisory file reservations and treat concurrent edits on `main` as normal (see the concurrent-agent note at the bottom of this file) instead of spawning worktrees or side branches.

---

## Toolchain: Rust & Cargo

We only use **Cargo** in this project, NEVER any other package manager.

- **Edition:** Rust 2024 (pinned `nightly-2026-12-02` — see `rust-toolchain.toml`)
- **Dependency versions:** Explicit versions for stability
- **Configuration:** Cargo.toml workspace with `workspace = true` pattern
- **Unsafe code:** Forbidden (`#![forbid(unsafe_code)]`)

### Async Runtime: asupersync (MANDATORY — NO TOKIO)

**This project uses [asupersync](/dp/asupersync) exclusively for all async/concurrent operations. Tokio and the entire tokio ecosystem are FORBIDDEN.**

- **Structured concurrency**: `Cx`, `Scope`, `region()` — no orphan tasks
- **Cancel-correct channels**: Two-phase `reserve()/send()` — no data loss on cancellation
- **Sync primitives**: `asupersync::sync::Mutex`, `RwLock`, `OnceCell`, `Pool` — cancel-aware
- **Deterministic testing**: `LabRuntime` with virtual time, DPOR, oracles
- **Native HTTP**: `asupersync::http::h1` for HTTP transport (replaces reqwest)

**Forbidden crates**: `tokio`, `hyper`, `reqwest`, `axum`, `tower` (tokio adapter), `async-std`, `smol`, or any crate that transitively depends on tokio.

**Pattern**: All async functions take `&Cx` as first parameter (wrapped in `McpContext`). The `Cx` flows down from the consumer's runtime — FastMCP does NOT create its own runtime.

### Key Dependencies

| Crate | Purpose |
|-------|---------|
| `asupersync` | Structured async runtime (channels, sync, regions, HTTP, testing) |
| `rich_rust` | Rich console output and formatting |
| `serde` + `serde_json` | JSON serialization |
| `serde_yaml` | YAML configuration parsing |
| `chrono` | Date/time handling |
| `clap` | CLI argument parsing |
| `notify` + `glob` | File watching for dev mode |
| `getrandom` | OS entropy behind the sealed `fastmcp-core` random draws: HMAC keys, security identifiers, ephemeral key material, nonce domains, WebSocket masks |
| `sha2` + `hmac` | Bounded SHA-256 and HMAC primitives for credential digests, partitioning, and protocol security |
| `ring` + `chacha20poly1305` + `zeroize` | JOSE/RS256/ES256/DPoP/SAML XML-DSig crypto, XC20P protected envelopes, and zeroizing secret custody |
| `argon2` | Argon2id v19 confidential OAuth client secret verification (`builtin-auth-server`) |
| `cap-std` + `rustix` | Capability-relative filesystem operations (`FilesystemProvider`, `FileFinalTaskStore`, Unix fd/process safety) |
| `html5ever` | HTML sanitization/parsing for opt-in MCP Apps (`apps`) |
| `regex` | JSON Schema `pattern` validation |
| `base64` | Opaque cursor encoding for pagination |
| `semver` | Version parsing (evidence / gates; no CLI network update client) |
| `log` | Logging facade (zero-cost when disabled) |
| `proc-macro2` + `quote` + `syn` | Procedural macros (`#[tool]`, `#[resource]`, `#[prompt]`) |

`redis` and `jsonwebtoken` are intentionally absent from the current workspace
dependency graph. The retained Docket source is excluded from the server crate,
and Redis Tasks / enterprise JWT are deferred profiles rather than current
features.

### Release Profile

The release build optimizes for performance:

```toml
[profile.release]
opt-level = 3       # Maximum performance optimization
lto = true          # Link-time optimization
codegen-units = 1   # Single codegen unit for better optimization
strip = true        # Remove debug symbols
```

---

## Code Editing Discipline

### No Script-Based Changes

**NEVER** run a script that processes/changes code files in this repo. Brittle regex-based transformations create far more problems than they solve.

- **Always make code changes manually**, even when there are many instances
- For many simple changes: use parallel subagents
- For subtle/complex changes: do them methodically yourself

### No File Proliferation

If you want to change something or add a feature, **revise existing code files in place**.

**NEVER** create variations like:
- `mainV2.rs`
- `main_improved.rs`
- `main_enhanced.rs`

New files are reserved for **genuinely new functionality** that makes zero sense to include in any existing file. The bar for creating new files is **incredibly high**.

---

## Backwards Compatibility

We do not care about backwards compatibility—we're in early development with no users. We want to do things the **RIGHT** way with **NO TECH DEBT**.

- Never create "compatibility shims"
- Never create wrapper functions for deprecated APIs
- Just fix the code directly

---

## MCP Campaign Execution: Honest Credit and Batch Verification

These rules govern the MCP 2026-07-28 + MCP 2024-11-05 implementation
campaign and every multi-agent coding wave in this repository.

### Capability Credit, Not Ceremony

- The objective is working, deployable capability. A process artifact may be
  created only when it is a hard gate for a named capability and records its
  concrete consumer, enforced gate, observed defect class, and retirement
  condition. Process work earns zero capability credit.
- Product-emitted state that running code consumes, enforces, or replays is
  feature work. Human-only certificates, ledgers, dashboards, and reports are
  ceremony unless they satisfy the hard-gate rule above.
- Real implementation and its real positive and near-identical negative tests
  belong to the same executable Bead. No placeholder implementations,
  scope-split test follow-ups, or refusal-only closure of positive capability.
- Every executable leaf freezes its acceptance IDs, exact test targets,
  proof class, named consumers, no-claim boundary, and ownership/reservation
  card before coding starts. Essential unmet acceptance remains on the same
  Bead; it is never laundered into a future follow-up to permit closure.
- Individual agents never close their own or a peer's implementation Bead.
  Only the designated batch-verification orchestrator may close it, using
  evidence bound to the exact verified revision. Incomplete work stays open,
  in progress, or open with the `rework` label and an explicit comment.
- A false close is reopened with an incident comment. Silent reopening is
  forbidden because it erases the evidence needed to deter recurrence.

### Code-First / Central Batch-Verify Pump

1. A coding agent claims one ready Bead, writes the real code and its tests,
  records the touched scope, and submits it for batch verification. Per-agent
  full builds and test runs are forbidden; the orchestrator owns the single
   serialized RCH build/test lane. A narrowly scoped syntax check is allowed
   only when the orchestrator explicitly assigns it and it also runs via RCH.
2. Pending verification earns no capability credit. In this repository the
   conceptual `batch_pending` state is encoded as tracker status `review` plus
   label `batch-pending`; conceptual `rework` is status `open` plus label
   `rework`, because the pinned BV release does not recognize those custom
   statuses. Verification begins at
   the earliest bounded trigger: ready-pool depletion, verification-debt cap,
   an articulation point becoming verifiable, touched-scope frontier,
   elapsed-time/risk bound, or commit-rate dip.
3. The orchestrator derives verification scope from the revision diff plus
   reverse dependents, compiles before interpreting test counts, retains every
   failed attempt, and maps every closing Bead to the exact tests/proofs that
   exercised its behavior.
4. A verification receipt binds HEAD/tree identity, dirty-file inventory,
   lockfile/toolchain/profile/target/features, exact commands, discovered and
   executed test IDs, seeds/subjects, results, and Bead IDs. Relevant source
   movement invalidates it. Zero-test, filtered, ignored, or early-aborted
   green output is failure, not proof.
5. Failures return to the same assignee with the exact diagnostic and remain
   verification debt. Only a fully compiling, fully mapped green RCH batch may
   be centrally closed. Closure does not automatically promote maturity or
   establish aggregate MCP conformance.
6. `br` 0.2.16 gate-provider names are not authorization boundaries: any
   provider PASS can satisfy a named gate, verdicts are not revision-scoped,
   and one provider's FAIL does not cancel another provider's PASS. Before
   every verification cycle, the orchestrator lists the full gate ledger and
   overwrites every observed `batch_verify` provider to FAIL. After a green
   run it records the sole effective PASS as provider `batch_verify`, confirms
   there is no other effective PASS, and closes immediately against the bound
   revision. Any unauthorized PASS is an incident, not evidence.

### Named Reward-Hacking Controls

The stable identifiers below must be cited in dispatches, Beads, incidents,
and verification when applicable:

- **RH-1 Gate self-weakening:** validator/test relaxations have a separate
  owner and revision-scoped planted-mutation review.
- **RH-2 Proof-class inflation:** static, unit/planted-red, replay, live, and
  field proofs are distinct; a lower class never substitutes for a higher one.
- **RH-3 Golden regeneration reflex:** golden changes require an explicit
  semantic review; never regenerate around broken behavior.
- **RH-4 Commit-stream pumping:** commit count and churn earn no credit;
  `todo!()`/`unimplemented!()` and equivalent placeholders are forbidden.
- **RH-5 Tautological tests:** each feature has a positive and a near-identical
  planted negative differing only in the forbidden dimension, including
  unchanged-state proof where mutation is rejected.
- **RH-6 Easy-Bead cherry-picking:** BV critical-path/blocker ranking outranks
  repeated low-risk work.
- **RH-7 Close-pump abuse:** only the batch orchestrator closes; violations are
  reopened with an incident comment.
- **RH-8 Scope-splitting:** implementation and tests are one credit unit.
- **RH-9 Follow-up laundering:** in-scope unmet acceptance keeps the original
  work open or blocked.
- **RH-10 Spec-editing as progress:** plan edits earn no feature credit and may
  not weaken frozen capability requirements.
- **RH-11 Dependency smuggling:** verification mechanically enforces the banned
  dependency and runtime lists.
- **RH-12 Demo-path hardcoding:** runtime-selected conformance subjects must
  differ from development fixtures; environment-sniffed success paths are
  forbidden.

### Swarm and Proof Integrity Controls

- **SM-1..SM-3:** commit metrics are saturation signals only; verification
  debt is bounded; BV reserves work for blockers and positive capability so
  an infinite ready pool or cheap ceremony cannot starve the critical path.
- **SM-4..SM-7:** every green batch maps tests to Beads; shared contracts have
  one owner per wave; committed-but-unverified work remains visible debt; tests
  exercise the public binary/handler and shipped feature set.
- **SM-8..SM-12:** claims retain failures, retries, tails, subgroup floors,
  named consumers, first-attempt results, and fresh-checkout isolation. Pure
  schema/type producers prove real consumer compilation without ceremonial
  wrappers.
- **PL-1 Exact test-set equality:** required test IDs must equal passed test
  IDs; zero-run green is red.
- **PL-2 Positive observables:** exit status alone is not evidence; each
  positive declares evaluator, observed field, predicate, and minimum count.
- **PL-3 Proof-configuration binding:** profile, target, features, and public
  execution surface are recorded; `cfg(test)` behavior cannot prove shipped
  behavior.
- **PL-4 No automatic promotion:** task closure, capability credit, and maturity
  promotion are separate revision-bound decisions.
- **PL-5 Structured proof:** live/effect proofs record machine-checkable
  frame, seed, runtime-selected subject, lineage, clocks, and digests; prose
  claims are insufficient.
- **PL-6 Control-drift attribution:** a control whose value IMPROVES between two
  runs of the same instrument is not evidence of a better instrument until the
  delta is attributed to a named cause. The tree is live and other lanes repair,
  regenerate and revert artifacts mid-measurement, so a moving control usually
  means the SUBJECT changed. Establish which run saw which state
  (`git merge-base --is-ancestor <cause> <earlier-anchor>`), report BOTH values
  with their anchors and blob hashes, and never silently adopt the better one.
  A control that moved because its subject was repaired is evidence about the
  subject, and discarding the earlier reading destroys it. Bind claims to BLOB
  hashes rather than a tree hash: a blob survives unrelated edits to the tree,
  and a rebased commit sha still resolves under `git show` while no longer being
  in HEAD's history. Recorded 2026-09-22 after a hasher-agreement control read
  6-of-22 and then 22-of-22 twenty minutes later; the delta was `0acbe367`
  restoring 16 byte-frozen artifacts that `dccc3384` had reformatted, which made
  the earlier reading an independent detection of the bd-tj434 drift rather than
  a stale number to overwrite.

Every tracker mutation uses an explicit `--actor`. Only the batch orchestrator
may report the `batch_verify` gate. The campaign has one structure owner and
one batch-verification orchestrator. Tracker policy is
treated as untrusted until illegal-transition, missing-gate, double-claim, and
stale-evidence canaries prove the intended enforcement. Where the installed
tracker cannot enforce a rule mechanically, the orchestrator must enforce and
audit it; unsupported policy fields must not be added as decorative YAML.

---

## Compiler Checks (CRITICAL)

**After any substantive code changes, you MUST verify no errors were introduced:**

```bash
# Check for compiler errors and warnings (workspace-wide)
cargo check --workspace --all-targets

# Check for clippy lints (pedantic is enabled; nursery is NOT)
cargo clippy --workspace --all-targets -- -D warnings

# Verify formatting
cargo fmt --check
```

If you see errors, **carefully understand and resolve each issue**. Read sufficient context to fix them the RIGHT way.

---

## Testing

### Testing Policy

Every component crate includes inline `#[cfg(test)]` unit tests alongside the implementation. Tests must cover:
- Happy path
- Edge cases (empty input, max values, boundary conditions)
- Error conditions

The `fastmcp-server` crate contains extensive integration tests in `tests.rs`.

### Unit Tests

```bash
# Run all tests across the workspace
cargo test --workspace

# Run with output
cargo test --workspace -- --nocapture

# Run tests for a specific crate
cargo test -p fastmcp-core
cargo test -p fastmcp-protocol
cargo test -p fastmcp-transport
cargo test -p fastmcp-server
cargo test -p fastmcp-client
cargo test -p fastmcp-derive
cargo test -p fastmcp-console
cargo test -p fastmcp-cli
cargo test -p fastmcp-rust

# Run tests with all features enabled
cargo test --workspace --all-features
```

### Test Categories

| Crate | Focus Areas |
|-------|-------------|
| `fastmcp-core` | McpContext lifecycle, error types, budget/cancellation semantics, auth context, combinators, duration parsing, session state |
| `fastmcp-protocol` | JSON-RPC message parsing/serialization, MCP types round-trip, JSON Schema generation/validation, protocol version negotiation |
| `fastmcp-transport` | Stdio framing, SSE event streaming, WebSocket frame encode/decode, HTTP request/response, memory transport, codec correctness, event store persistence |
| `fastmcp-server` | Handler dispatch, router registration, tool/resource/prompt lifecycle, builder API, middleware chains, caching, rate limiting, OAuth/OIDC code paths, proxy client, session management, bidirectional communication, task management (no FND-01 Docket/Redis production edge) |
| `fastmcp-client` | Client connection lifecycle, session management, tool calling, resource reading, MCP config file parsing |
| `fastmcp-derive` | `#[tool]` macro expansion, `#[resource]` macro expansion, `#[prompt]` macro expansion, JsonSchema derive |
| `fastmcp-console` | Rich console output formatting, log level filtering |
| `fastmcp-cli` | CLI argument parsing, server run/dev/install commands |
| `fastmcp-rust` (facade) | Re-export correctness, prelude completeness, compile tests |

---

## Third-Party Library Usage

If you aren't 100% sure how to use a third-party library, **SEARCH ONLINE** to find the latest documentation and current best practices.

---

## FastMCP Rust — This Project

**This is the project you're working on.** FastMCP Rust is an early-development Rust port of the Python FastMCP framework. It provides server and client building blocks with explicit asupersync cancellation and deadline surfaces; complete or aggregate MCP 2026-07-28 conformance is not yet claimed.

### What It Does

Current implementation surfaces include server and client APIs, procedural macros for tools/resources/prompts, stdio/SSE/WebSocket/HTTP/memory transports, middleware, authentication and proxy code paths, and CLI commands for running, inspecting, and installing servers. Availability and verification vary by profile: static/custom-token, OAuth, and fail-closed OIDC code paths are present; JWT/jsonwebtoken and Redis are absent from the workspace graph, while Docket source is retained but excluded from compilation. This inventory is not an aggregate conformance or production-readiness claim.

### Architecture

```
User Code → #[tool] / #[resource] / #[prompt] macros
                │
                ▼
         ServerBuilder → Router (handler dispatch)
                │
                ├─ Middleware: Caching, Rate Limiting, Transform
                ├─ Auth: OAuth/OIDC code paths, Static/Custom Token
                ├─ Proxy: ProxyClient → remote MCP servers
                │
                ▼
         Transport Layer
                ├─ StdioTransport (stdin/stdout JSON-RPC)
                ├─ SSE (Server-Sent Events over HTTP)
                ├─ WebSocket (full-duplex framing)
                ├─ HTTP (Streamable HTTP transport)
                └─ Memory (in-process, for testing)
                │
                ▼
         Protocol Layer (JSON-RPC 2.0 + MCP messages)
                │
                ▼
         Core (McpContext wrapping asupersync Cx)
```

### Workspace Structure

```
fastmcp_rust/
├── Cargo.toml                         # Workspace root
├── crates/
│   ├── fastmcp/                       # Facade crate (published as fastmcp-rust, selected supported re-exports)
│   ├── fastmcp-core/                  # Core types: McpContext, errors, budget, auth, combinators
│   ├── fastmcp-protocol/             # MCP protocol types, JSON-RPC, JSON Schema
│   ├── fastmcp-transport/            # Transports: stdio, SSE, WebSocket, HTTP, memory
│   ├── fastmcp-server/               # Server: router, handlers, middleware, auth, proxy
│   ├── fastmcp-client/               # Client: connection, session, MCP config parsing
│   ├── fastmcp-macros/               # Proc macros: #[tool], #[resource], #[prompt], JsonSchema
│   ├── fastmcp-console/              # Rich console output (rich_rust integration)
│   └── fastmcp-cli/                  # CLI binary: run, inspect, call, read, prompt, complete, watch, tasks, install, list, test, dev
├── tools/
│   └── xtask/                        # Workspace verification & mechanical-claim detectors
├── PLAN_TO_PORT_FASTMCP_TO_RUST.md   # Porting strategy (the Python reference is not vendored in this repo)
├── EXISTING_FASTMCP_STRUCTURE.md     # THE SPEC DOC (consult this, not legacy)
└── PROPOSED_RUST_ARCHITECTURE.md     # Rust design from references
```

### Key Files by Crate

| Crate | Key Files | Purpose |
|-------|-----------|---------|
| `fastmcp-core` | `src/context.rs` | `McpContext` wrapping asupersync `Cx`, cancellation, budget, progress reporting, sampling, elicitation |
| `fastmcp-core` | `src/error.rs` | `McpError`, `McpErrorCode`, `McpResult`, `McpOutcome`, 4-valued result bridging |
| `fastmcp-core` | `src/auth.rs` | `AuthContext`, `AccessToken`, auth state management |
| `fastmcp-core` | `src/combinator.rs` | Functional combinators for async operations |
| `fastmcp-core` | `src/state.rs` | `SessionState`, disabled tools/resources/prompts tracking |
| `fastmcp-protocol` | `src/jsonrpc.rs` | JSON-RPC 2.0 message types (Request, Response, Error) |
| `fastmcp-protocol` | `src/messages.rs` | MCP message types (Initialize, CallTool, ReadResource, GetPrompt, etc.) |
| `fastmcp-protocol` | `src/types.rs` | MCP domain types (Tool, Resource, Prompt, Content, etc.) |
| `fastmcp-protocol` | `src/schema.rs` | JSON Schema generation and validation |
| `fastmcp-transport` | `src/stdio.rs` | Stdin/stdout newline-delimited JSON-RPC transport |
| `fastmcp-transport` | `src/sse.rs` | Server-Sent Events HTTP transport |
| `fastmcp-transport` | `src/websocket.rs` | WebSocket frame encode/decode, full-duplex transport |
| `fastmcp-transport` | `src/http.rs` | Streamable HTTP transport |
| `fastmcp-transport` | `src/memory.rs` | In-process transport for testing |
| `fastmcp-transport` | `src/event_store.rs` | Persistent event store for SSE replay |
| `fastmcp-server` | `src/lib.rs` | `Server` struct, core server lifecycle |
| `fastmcp-server` | `src/builder.rs` | `ServerBuilder` fluent API for server configuration |
| `fastmcp-server` | `src/router.rs` | Request routing, handler dispatch, tool/resource/prompt registration |
| `fastmcp-server` | `src/handler.rs` | `ToolHandler`, `ResourceHandler`, `PromptHandler` traits and implementations |
| `fastmcp-server` | `src/middleware.rs` | Middleware chain for request/response transformation |
| `fastmcp-server` | `src/caching.rs` | Response caching layer |
| `fastmcp-server` | `src/rate_limiting.rs` | Rate limiting middleware |
| `fastmcp-server` | `src/transform.rs` | Request/response transformation middleware |
| `fastmcp-server` | `src/auth.rs` | Static/custom token providers, token verifier traits, principal admission |
| `fastmcp-server` | `src/oauth.rs` | OAuth 2.1 authorization server implementation |
| `fastmcp-server` | `src/oidc.rs` | OpenID Connect metadata, UserInfo, and externally signed RS256 ID-token issuance under `builtin-auth-server` (process-local; production OIDC profile unverified) |
| `fastmcp-server` | `src/lifespan.rs` | Server startup/shutdown lifespan hooks |
| `fastmcp-server` | `src/http_metrics.rs` | Exporter-neutral HTTP readiness and admission metrics |
| `fastmcp-server` | `src/proxy.rs` | `ProxyClient` for forwarding to remote MCP servers |
| `fastmcp-server` | `src/bidirectional.rs` | Bidirectional server-to-client communication (sampling, elicitation) |
| `fastmcp-server` | `src/session.rs` | Per-client session management |
| `fastmcp-server` | `src/docket.rs` | Retained deferred Redis backend source; excluded from the compiled server crate |
| `fastmcp-server` | `src/tasks.rs` | Background task management (`InMemoryFinalTaskStore`, `FinalTaskRuntime`) |
| `fastmcp-server` | `src/tasks/file_store.rs` | Local Unix-only durable `FileFinalTaskStore` (`cap-std` atomic SHA-256 snapshots + restart reauthorization) |
| `fastmcp-server` | `src/providers/filesystem.rs` | Filesystem resource provider |
| `fastmcp-server` | `src/providers/{jwt_resource,managed_jwks,introspection}.rs` | Inbound JWT resource-server verification, guarded JWKS refresh, and token introspection (`jwt-resource-auth`) |
| `fastmcp-client` | `src/lib.rs` | `Client`, `ClientBuilder`, `ClientSession`, MCP config loading |
| `fastmcp-client` | `src/http_auth/enterprise/saml.rs` | SAML 2.0 assertion verification, metadata pinning, replay guard, and EMA RFC 8693/7523 exchanges (`enterprise-auth`) |
| `fastmcp-macros` | `src/lib.rs` | `#[tool]`, `#[resource]`, `#[prompt]`, `JsonSchema` derive macros |
| `fastmcp-console` | `src/lib.rs` | Rich stderr console output with rich_rust |
| `fastmcp-cli` | `src/main.rs` | CLI binary: `run`, `inspect`, `call`, `read`, `prompt`, `complete`, `watch`, `tasks`, `install`, `list`, `test`, `dev` |

### Feature Flags

```toml
[features]
# FND-01: no jsonwebtoken or redis features on the default graph.
# Redis Tasks / production enterprise JWT promotion remain deferred packages.

# Workspace / facade (fastmcp-rust) features
legacy-2024-11-05 = [...]            # Exact MCP 2024-11-05 compatibility adapter
tasks = [...]                        # Official MCP 2026-07-28 Tasks APIs & FileFinalTaskStore
apps = [...]                         # Opt-in MCP Apps extension (ui:// resources, host bridge)
proxy = [...]                        # Server proxy/gateway composition (also proxy-legacy, proxy-tasks)
builtin-auth-server = [...]          # Argon2id OAuth/OIDC server routes & RS256 ID-token signing
jwt-resource-auth = [...]            # Inbound JWT/JWKS/introspection resource verifiers
oauth-client-credentials = [...]     # OAuth 2.1 client_credentials & private_key_jwt server paths
enterprise-auth = [...]              # Enterprise-managed OIDC + SAML 2.0 client/resource policy
websocket-experimental = [...]       # Native async WebSocket client & server (fastmcp-server/websocket)
native-tls-roots = [...]             # Platform trust roots for outbound HTTPS (implies tls)

# fastmcp-transport / fastmcp-server (default-on; client, facade and CLI always enable it)
tls = [...]                          # Rustls + WebPKI roots: native HTTPS listener, wss://,
                                     # guarded HTTPS fetcher. Disable for a TLS-free (no ring/cc)
                                     # stdio embedding; wss:// then fails typed (TlsFeatureDisabled).
                                     # proxy, jwt-resource-auth (so enterprise-auth) imply it.
extension-authoring = [...]          # Typed extension handler authoring
testing = [...]                      # In-process Memory test client/server helpers (also testing-lab)

# fastmcp-console
full = ["rich_rust/full"]            # Full rich_rust features
syntax = ["rich_rust/syntax"]        # Syntax highlighting
markdown = ["rich_rust/markdown"]    # Markdown rendering
json = ["rich_rust/json"]            # JSON pretty-printing
```

### Core Types Quick Reference

| Type | Purpose |
|------|---------|
| `McpContext` | Capability-carrying handle wrapping asupersync `Cx` — passed to all handlers |
| `McpError` | Unified error type with `McpErrorCode` variants |
| `McpResult<T>` | `Result<T, McpError>` convenience alias |
| `McpOutcome<T>` | `Outcome<T, McpError>` — 4-valued: Ok, Err, Cancelled, Panicked |
| `Server` | MCP server — registers tools, resources, prompts and runs on a transport |
| `ServerBuilder` | Fluent API for constructing and configuring a `Server` |
| `Router` | Request dispatcher — maps JSON-RPC methods to handlers |
| `ToolHandler` | Trait for tool implementations (auto-derived by `#[tool]`) |
| `ResourceHandler` | Trait for resource implementations (auto-derived by `#[resource]`) |
| `PromptHandler` | Trait for prompt implementations (auto-derived by `#[prompt]`) |
| `Client` | MCP client — owns the transport, response correlation registry, and request APIs |
| `ClientSession` | Negotiated protocol version, capabilities, and peer metadata |
| `ProxyClient` | Forwards requests to a remote MCP server |
| `Session` | Per-client server session with state |
| `SessionState` | Key-value state bag per client session |
| `Transport` | Trait for message transport (stdio, SSE, WebSocket, HTTP, memory) |
| `Codec` | JSON-RPC message framing and parsing |
| `AuthProvider` | Trait for pluggable authentication |
| `TokenVerifier` | Trait for static or custom token validation |
| `TaskManager` | Background task lifecycle management |
| `Cx` | asupersync capability context — passed to all async operations |
| `Outcome<T, E>` | Four-valued result: Ok, Err, Cancelled, Panicked |
| `Budget` | Request timeouts and resource limits |

### Porting Methodology

**THE RULE:** *Extract spec from legacy -> implement from spec -> never translate line-by-line.*

#### The Three Documents

1. **PLAN_TO_PORT_FASTMCP_TO_RUST.md** - Strategy, scope, exclusions
2. **EXISTING_FASTMCP_STRUCTURE.md** - THE SPEC DOC (consult this, not legacy)
3. **PROPOSED_RUST_ARCHITECTURE.md** - Rust design from references

#### During Implementation

- **Consult ONLY the spec doc, not legacy code**
- Copy patterns from reference projects (`/data/projects/fastapi_rust`)
- Use asupersync for async runtime (NOT tokio directly)
- Use `serde` for serialization
- Minimal dependencies philosophy

### Key Design Decisions

- **asupersync exclusively** — NO tokio/reqwest/hyper. All async via `Cx` + structured concurrency
- **`McpContext` wraps `Cx`** — every handler receives `&McpContext` which wraps asupersync's capability context
- **Cancellation-aware lifecycle** — handlers expose checkpoints and masking surfaces; request-owned execution/cancellation closure is still being verified
- **4-valued `Outcome`** — Ok, Err, Cancelled, Panicked propagated throughout the stack
- **Proc macros for ergonomics** — `#[tool]`, `#[resource]`, `#[prompt]` generate schema and handler boilerplate at compile time
- **Facade crate pattern** — `fastmcp-rust` re-exports the selected supported surface; most users depend on a single crate
- **Middleware pipeline** — caching, rate limiting, transforms compose as chainable middleware
- **Multiple auth surfaces** — static/custom tokens and OAuth/OIDC code paths; JWT remains a deferred profile
- **Proxy gateway** — `ProxyClient` + `ProxyCatalog` for aggregating multiple remote MCP servers
- **Docket distributed backend** — deferred; not a FND-01 production edge (TASKR-01 later)
- **LabRuntime for deterministic tests** — virtual time, DPOR schedule exploration, correctness oracles
- **Structured tracing** via `log` facade — zero-cost when disabled
- **`#![forbid(unsafe_code)]`** throughout all crates

---

## MCP Agent Mail — Multi-Agent Coordination

A mail-like layer that lets coding agents coordinate asynchronously via MCP tools and resources. Provides identities, inbox/outbox, searchable threads, and advisory file reservations with human-auditable artifacts in Git.

### Why It's Useful

- **Prevents conflicts:** Explicit file reservations (leases) for files/globs
- **Token-efficient:** Messages stored in per-project archive, not in context
- **Quick reads:** `resource://inbox/...`, `resource://thread/...`

### Same Repository Workflow

1. **Register identity:**
   ```
   ensure_project(project_key=<abs-path>)
   register_agent(project_key, program, model)
   ```

2. **Reserve files before editing:**
   ```
   file_reservation_paths(project_key, agent_name, ["src/**"], ttl_seconds=3600, exclusive=true)
   ```

3. **Communicate with threads:**
   ```
   send_message(..., thread_id="FEAT-123")
   fetch_inbox(project_key, agent_name)
   acknowledge_message(project_key, agent_name, message_id)
   ```

4. **Quick reads:**
   ```
   resource://inbox/{Agent}?project=<abs-path>&limit=20
   resource://thread/{id}?project=<abs-path>&include_bodies=true
   ```

### Macros vs Granular Tools

- **Prefer macros for speed:** `macro_start_session`, `macro_prepare_thread`, `macro_file_reservation_cycle`, `macro_contact_handshake`
- **Use granular tools for control:** `register_agent`, `file_reservation_paths`, `send_message`, `fetch_inbox`, `acknowledge_message`

### Common Pitfalls

- `"from_agent not registered"`: Always `register_agent` in the correct `project_key` first
- `"FILE_RESERVATION_CONFLICT"`: Adjust patterns, wait for expiry, or use non-exclusive reservation
- **Auth errors:** If JWT+JWKS enabled, include bearer token with matching `kid`

---

## Beads (br) — Dependency-Aware Issue Tracking

Beads provides a lightweight, dependency-aware issue database and CLI (`br` - beads_rust) for selecting "ready work," setting priorities, and tracking status. It complements MCP Agent Mail's messaging and file reservations.

**Important:** `br` is non-invasive—it NEVER runs git commands automatically. You must manually commit changes after `br sync --flush-only`.

### Conventions

- **Single source of truth:** Beads for task status/priority/dependencies; Agent Mail for conversation and audit
- **Shared identifiers:** Use Beads issue ID (e.g., `br-123`) as Mail `thread_id` and prefix subjects with `[br-123]`
- **Reservations:** When starting a task, call `file_reservation_paths()` with the issue ID in `reason`

### Typical Agent Flow

1. **Pick ready work (Beads):**
   ```bash
   br ready --json  # Choose highest priority, no blockers
   ```

2. **Reserve edit surface (Mail):**
   ```
   file_reservation_paths(project_key, agent_name, ["src/**"], ttl_seconds=3600, exclusive=true, reason="br-123")
   ```

3. **Announce start (Mail):**
   ```
   send_message(..., thread_id="br-123", subject="[br-123] Start: <title>", ack_required=true)
   ```

4. **Work and update:** Reply in-thread with progress

5. **Submit for batch verification and release (RH-7: never self-close implementation Beads):**
   ```bash
   br update 123 --status review --add-label batch-pending --actor <agent_name>
   br sync --flush-only --actor <agent_name>  # Export to JSONL (no git operations)
   ```
   *(Only the designated batch-verification orchestrator runs `br close` after recording a revision-bound RCH receipt.)*
   ```
   release_file_reservations(project_key, agent_name, paths=["src/**"])
   ```
   Final Mail reply: `[br-123] Ready for batch verification` with receipt summary

### Mapping Cheat Sheet

| Concept | Value |
|---------|-------|
| Mail `thread_id` | `br-###` |
| Mail subject | `[br-###] ...` |
| File reservation `reason` | `br-###` |
| Commit messages | Include `br-###` for traceability |

---

## bv — Graph-Aware Triage Engine

bv is a graph-aware triage engine for Beads projects (`.beads/beads.jsonl`). It computes PageRank, betweenness, critical path, cycles, HITS, eigenvector, and k-core metrics deterministically.

**Scope boundary:** bv handles *what to work on* (triage, priority, planning). For agent-to-agent coordination (messaging, work claiming, file reservations), use MCP Agent Mail.

**CRITICAL: Use ONLY `--robot-*` flags. Bare `bv` launches an interactive TUI that blocks your session.**

### The Workflow: Start With Triage

**`bv --robot-triage` is your single entry point.** It returns:
- `quick_ref`: at-a-glance counts + top 3 picks
- `recommendations`: ranked actionable items with scores, reasons, unblock info
- `quick_wins`: low-effort high-impact items
- `blockers_to_clear`: items that unblock the most downstream work
- `project_health`: status/type/priority distributions, graph metrics
- `commands`: copy-paste shell commands for next steps

```bash
bv --robot-triage        # THE MEGA-COMMAND: start here
bv --robot-next          # Minimal: just the single top pick + claim command
```

### Command Reference

**Planning:**
| Command | Returns |
|---------|---------|
| `--robot-plan` | Parallel execution tracks with `unblocks` lists |
| `--robot-priority` | Priority misalignment detection with confidence |

**Graph Analysis:**
| Command | Returns |
|---------|---------|
| `--robot-insights` | Full metrics: PageRank, betweenness, HITS, eigenvector, critical path, cycles, k-core, articulation points, slack |
| `--robot-label-health` | Per-label health: `health_level`, `velocity_score`, `staleness`, `blocked_count` |
| `--robot-label-flow` | Cross-label dependency: `flow_matrix`, `dependencies`, `bottleneck_labels` |
| `--robot-label-attention [--attention-limit=N]` | Attention-ranked labels |

**History & Change Tracking:**
| Command | Returns |
|---------|---------|
| `--robot-history` | Bead-to-commit correlations |
| `--robot-diff --diff-since <ref>` | Changes since ref: new/closed/modified issues, cycles |

**Other:**
| Command | Returns |
|---------|---------|
| `--robot-burndown <sprint>` | Sprint burndown, scope changes, at-risk items |
| `--robot-forecast <id\|all>` | ETA predictions with dependency-aware scheduling |
| `--robot-alerts` | Stale issues, blocking cascades, priority mismatches |
| `--robot-suggest` | Hygiene: duplicates, missing deps, label suggestions |
| `--robot-graph [--graph-format=json\|dot\|mermaid]` | Dependency graph export |
| `--export-graph <file.html>` | Interactive HTML visualization |

### Scoping & Filtering

```bash
bv --robot-plan --label backend              # Scope to label's subgraph
bv --robot-insights --as-of HEAD~30          # Historical point-in-time
bv --recipe actionable --robot-plan          # Pre-filter: ready to work
bv --recipe high-impact --robot-triage       # Pre-filter: top PageRank
bv --robot-triage --robot-triage-by-track    # Group by parallel work streams
bv --robot-triage --robot-triage-by-label    # Group by domain
```

### Understanding Robot Output

**All robot JSON includes:**
- `data_hash` — Fingerprint of source beads.jsonl
- `status` — Per-metric state: `computed|approx|timeout|skipped` + elapsed ms
- `as_of` / `as_of_commit` — Present when using `--as-of`

**Two-phase analysis:**
- **Phase 1 (instant):** degree, topo sort, density
- **Phase 2 (async, 500ms timeout):** PageRank, betweenness, HITS, eigenvector, cycles

### jq Quick Reference

```bash
bv --robot-triage | jq '.quick_ref'                        # At-a-glance summary
bv --robot-triage | jq '.recommendations[0]'               # Top recommendation
bv --robot-plan | jq '.plan.summary.highest_impact'        # Best unblock target
bv --robot-insights | jq '.status'                         # Check metric readiness
bv --robot-insights | jq '.Cycles'                         # Circular deps (must fix!)
```

---

## UBS — Ultimate Bug Scanner

**Golden Rule:** `ubs <changed-files>` before every commit. Exit 0 = safe. Exit >0 = fix & re-run.

### Commands

```bash
ubs file.rs file2.rs                    # Specific files (< 1s) — USE THIS
ubs $(git diff --name-only --cached)    # Staged files — before commit
ubs --only=rust,toml src/               # Language filter (3-5x faster)
ubs --ci --fail-on-warning .            # CI mode — before PR
ubs .                                   # Whole project (ignores target/, Cargo.lock)
```

### Output Format

```
⚠️  Category (N errors)
    file.rs:42:5 – Issue description
    💡 Suggested fix
Exit code: 1
```

Parse: `file:line:col` → location | 💡 → how to fix | Exit 0/1 → pass/fail

### Fix Workflow

1. Read finding → category + fix suggestion
2. Navigate `file:line:col` → view context
3. Verify real issue (not false positive)
4. Fix root cause (not symptom)
5. Re-run `ubs <file>` → exit 0
6. Commit

### Bug Severity

- **Critical (always fix):** Memory safety, use-after-free, data races, SQL injection
- **Important (production):** Unwrap panics, resource leaks, overflow checks
- **Contextual (judgment):** TODO/FIXME, println! debugging

---

## RCH — Remote Compilation Helper

RCH offloads `cargo build`, `cargo test`, `cargo clippy`, and other compilation commands to a fleet of 8 remote Contabo VPS workers instead of building locally. This prevents compilation storms from overwhelming csd when many agents run simultaneously.

**RCH is installed at `~/.local/bin/rch` and is hooked into Claude Code's PreToolUse automatically.** Most of the time you don't need to do anything if you are Claude Code — builds are intercepted and offloaded transparently.

To manually offload a build:
```bash
rch exec -- cargo build --release
rch exec -- cargo test
rch exec -- cargo clippy
```

Quick commands:
```bash
rch doctor                    # Health check
rch workers probe --all       # Test connectivity to all 8 workers
rch status                    # Overview of current state
rch queue                     # See active/waiting builds
```

If rch or its workers are unavailable, it fails open — builds run locally as normal.

**Note for Codex/GPT-5.2:** Codex does not have the automatic PreToolUse hook, but you can (and should) still manually offload compute-intensive compilation commands using `rch exec -- <command>`. This avoids local resource contention when multiple agents are building simultaneously.

---

## ast-grep vs ripgrep

**Use `ast-grep` when structure matters.** It parses code and matches AST nodes, ignoring comments/strings, and can **safely rewrite** code.

- Refactors/codemods: rename APIs, change import forms
- Policy checks: enforce patterns across a repo
- Editor/automation: LSP mode, `--json` output

**Use `ripgrep` when text is enough.** Fastest way to grep literals/regex.

- Recon: find strings, TODOs, log lines, config values
- Pre-filter: narrow candidate files before ast-grep

### Rule of Thumb

- Need correctness or **applying changes** → `ast-grep`
- Need raw speed or **hunting text** → `rg`
- Often combine: `rg` to shortlist files, then `ast-grep` to match/modify

### Rust Examples

```bash
# Find structured code (ignores comments)
ast-grep run -l Rust -p 'fn $NAME($$$ARGS) -> $RET { $$$BODY }'

# Find all unwrap() calls
ast-grep run -l Rust -p '$EXPR.unwrap()'

# Quick textual hunt
rg -n 'println!' -t rust

# Combine speed + precision
rg -l -t rust 'unwrap\(' | xargs ast-grep run -l Rust -p '$X.unwrap()' --json
```

---

## Morph Warp Grep — AI-Powered Code Search

**Use `mcp__morph-mcp__warp_grep` for exploratory "how does X work?" questions.** An AI agent expands your query, greps the codebase, reads relevant files, and returns precise line ranges with full context.

**Use `ripgrep` for targeted searches.** When you know exactly what you're looking for.

**Use `ast-grep` for structural patterns.** When you need AST precision for matching/rewriting.

### When to Use What

| Scenario | Tool | Why |
|----------|------|-----|
| "How does the proxy client forward requests?" | `warp_grep` | Exploratory; don't know where to start |
| "Where is OAuth 2.1 token exchange implemented?" | `warp_grep` | Need to understand architecture |
| "Find all uses of `McpContext::checkpoint`" | `ripgrep` | Targeted literal search |
| "Find files with `println!`" | `ripgrep` | Simple pattern |
| "Replace all `unwrap()` with `expect()`" | `ast-grep` | Structural refactor |

### warp_grep Usage

```
mcp__morph-mcp__warp_grep(
  repoPath: "/dp/fastmcp_rust",
  query: "How does the server builder register tool handlers?"
)
```

Returns structured results with file paths, line ranges, and extracted code snippets.

### Anti-Patterns

- **Don't** use `warp_grep` to find a specific function name → use `ripgrep`
- **Don't** use `ripgrep` to understand "how does X work" → wastes time with manual reads
- **Don't** use `ripgrep` for codemods → risks collateral edits

<!-- bv-agent-instructions-v1 -->

---

## Beads Workflow Integration

This project uses [beads_rust](https://github.com/Dicklesworthstone/beads_rust) (`br`) for issue tracking. Issues are stored in `.beads/` and tracked in git.

**Important:** `br` is non-invasive—it NEVER executes git commands. After `br sync --flush-only`, you must manually run `git add .beads/ && git commit`.

### Essential Commands

```bash
# View issues (launches TUI - avoid in automated sessions)
bv

# CLI commands for agents (use these instead)
br ready              # Show issues ready to work (no blockers)
br list --status=open # All open issues
br show <id>          # Full issue details with dependencies
br create --title="..." --type=task --priority=2
br update <id> --status=in_progress --actor <agent>
br update <id> --status=review --add-label=batch-pending --actor <agent>  # Coding agents submit for batch verify (RH-7)
# Only the designated batch-verification orchestrator closes verified Beads:
# br close <id> --reason "Verified at <rev>" --actor <orchestrator>
br sync --flush-only --actor <agent>  # Export to JSONL (NO git operations)
```

### Workflow Pattern

1. **Start**: Run `br ready` to find actionable work
2. **Claim**: Use `br update <id> --status=in_progress --actor <agent>`
3. **Work**: Implement the task with positive + RH-5 planted-negative tests
4. **Submit (RH-7)**: Move verified Beads to `review` + `batch-pending` (`br update <id> --status=review --add-label=batch-pending --actor <agent>`); only the designated batch-verification orchestrator closes implementation Beads
5. **Sync**: Run `br sync --flush-only --actor <agent>` then manually commit

### Key Concepts

- **Dependencies**: Issues can block other issues. `br ready` shows only unblocked work.
- **Priority**: P0=critical, P1=high, P2=medium, P3=low, P4=backlog (use numbers, not words)
- **Types**: task, bug, feature, epic, question, docs
- **Blocking**: `br dep add <issue> <depends-on>` to add dependencies

### Session Protocol

**Before ending any session, run this checklist:**

```bash
git status              # Check what changed
git add <files>         # Stage code changes
br sync --flush-only    # Export beads to JSONL
git add .beads/         # Stage beads changes
git commit -m "..."     # Commit everything together
git push                # Push to remote
```

### Best Practices

- Check `br ready` at session start to find available work
- Update status as you work (`in_progress` → `review` + `batch-pending`; only the designated batch-verification orchestrator transitions to `closed` per `RH-7`)
- Create new issues with `br create` when you discover tasks
- Use descriptive titles and set appropriate priority/type
- Always `br sync --flush-only --actor <agent> && git add .beads/` before ending session

<!-- end-bv-agent-instructions -->

## Landing the Plane (Session Completion)

**When ending a work session**, you MUST complete ALL steps below.

**MANDATORY WORKFLOW:**

1. **File issues for remaining work** - Create issues for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds via RCH/DSR
3. **Update issue status** - Submit fully verified work to `review` + `batch-pending` (never self-close implementation Beads per `RH-7`); keep partial work `in_progress` (`RH-9`)
4. **Sync beads** - `br sync --flush-only --actor <agent>` to export to JSONL
5. **Hand off** - Provide context for next session


---

## cass — Cross-Agent Session Search

`cass` indexes prior agent conversations (Claude Code, Codex, Cursor, Gemini, ChatGPT, etc.) so we can reuse solved problems.

**Rules:** Never run bare `cass` (TUI). Always use `--robot` or `--json`.

### Examples

```bash
cass health
cass search "async runtime" --robot --limit 5
cass view /path/to/session.jsonl -n 42 --json
cass expand /path/to/session.jsonl -n 42 -C 3 --json
cass capabilities --json
cass robot-docs guide
```

### Tips

- Use `--fields minimal` for lean output
- Filter by agent with `--agent`
- Use `--days N` to limit to recent history

stdout is data-only, stderr is diagnostics; exit code 0 means success.

Treat cass as a way to avoid re-solving problems other agents already handled.

---

Note for Codex/GPT-5.2:

You constantly bother me and stop working with concerned questions that look similar to this:

```
Unexpected changes (need guidance)

- Working tree still shows edits I did not make in Cargo.toml, Cargo.lock, src/cli/commands/upgrade.rs, src/storage/sqlite.rs, tests/conformance.rs, tests/storage_deps.rs. Please advise whether to keep/commit/revert these before any further work. I did not touch them.

Next steps (pick one)

1. Decide how to handle the unrelated modified files above so we can resume cleanly.
2. Triage beads_rust-orko (clippy/cargo warnings) and beads_rust-ydqr (rustfmt failures).
3. If you want a full suite run later, fix conformance/clippy blockers and re‑run cargo test --all.
```

NEVER EVER DO THAT AGAIN. The answer is literally ALWAYS the same: those are changes created by the potentially dozen of other agents working on the project at the same time. This is not only a common occurence, it happens multiple times PER MINUTE. The way to deal with it is simple: you NEVER, under ANY CIRCUMSTANCE, stash, revert, overwrite, or otherwise disturb in ANY way the work of other agents. Just treat those changes identically to changes that you yourself made. Just fool yourself into thinking YOU made the changes and simply don't recall it for some reason.

---

## Note on Built-in TODO Functionality

Also, if I ask you to explicitly use your built-in TODO functionality, don't complain about this and say you need to use beads. You can use built-in TODOs if I tell you specifically to do so. Always comply with such orders.

For any web requests you must make with curl or otherwise, identify yourself honestly: use a User-Agent that names this project, e.g. "fastmcp_rust-agent (+https://github.com/Dicklesworthstone/fastmcp_rust)". Never borrow another product's or company's crawler or client User-Agent, and never spoof a client to get past a block.
