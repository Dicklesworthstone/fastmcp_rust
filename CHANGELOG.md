# Changelog

Selected notable changes to [FastMCP Rust](https://github.com/Dicklesworthstone/fastmcp_rust) are documented here. Exact per-release contents remain authoritative in the linked release tags and repository diffs.

Format: version timeline, organized by landed capabilities. Commit links point to representative commits, not exhaustive diffs. Versions with a GitHub Release are marked accordingly.

---

## [v0.15.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.15.0) -- 2026-12-09 (GitHub Release)

407 commits since v0.14.0. Pre-1.0 minor release adopting `asupersync =0.7.0`
and pinned `nightly-2026-12-02`, adding local zero-XXE SAML 2.0 assertion
verification with ID-JAG exchange and refresh-token rotation, durable
file-backed Task persistence (`FileFinalTaskStore`) with reauthorization
inventory, full managed OAuth CLI interactive workflows (calls, reads, prompts,
watches, Apps browsing, and Task controls), private-CA authenticated HTTP proxy
upstreams, native async stdio/memory proxy relays, live-read bearer revocation
guarding, and dependency security hardening (`serde 1.0.230`,
`serde_json 1.0.157`, `url 2.5.9`, `notify 9.0.0`, `sha2 0.11.3`).

### Breaking changes

- **`asupersync` dependency bumped to `=0.7.0`** (`asupersync = "=0.7.0"` with
  explicit host capabilities `proc-macros`, `runtime-core`, `native-runtime`,
  `process`, `service-protocols`) and supported compiler toolchain updated to
  `nightly-2026-12-02` (`rustc 1.102.0-nightly`, workspace `rust-version = "1.100"`).
  Callers passing `asupersync::Cx` across crate boundaries must align on
  `asupersync 0.7.0`
  ([146b47cc](https://github.com/Dicklesworthstone/fastmcp_rust/commit/146b47cc),
  [a1b146fe](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a1b146fe)).
- **`serde_json` bumped to `=1.0.157`** (resolving `RUSTSEC-2026-0649`,
  `RUSTSEC-2026-0650`, and `RUSTSEC-2026-0659`). All `Value::Number` call sites
  migrated from removed `Number::from_string_unchecked` to public
  `str::parse::<serde_json::Number>()`; `JsonInteger` now backs validated
  integers with `Box<serde_json::value::RawValue>` so exact protocol lexemes
  remain preserved verbatim
  ([2e73a35d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2e73a35d),
  [0abfda15](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0abfda15)).
- **`notify` bumped to `=9.0.0`** (`fastmcp-cli` file watcher passes `Config`
  by value into `RecommendedWatcher::new`)
  ([ef5de31d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ef5de31d)).

### Enterprise SAML 2.0, OIDC, and Managed OAuth

- **Zero-XXE SAML 2.0 enterprise federation**: local zero-XXE XML verification
  of SAML 2.0 assertions in `fastmcp-protocol`, SAML-to-ID-JAG exchange and
  resource-token redemption, durable replay and identity-snapshot binding,
  protected-credential HTTP policy binding, refresh-token rotation with family
  revocation on `invalid_grant` or boundary reuse, and single-admission SAML
  refresh-to-HTTP composition
  ([2a9371e4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2a9371e4),
  [f75869c8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f75869c8),
  [85ebdd0d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/85ebdd0d),
  [48338587](https://github.com/Dicklesworthstone/fastmcp_rust/commit/48338587),
  [3746387d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3746387d),
  [4ec83129](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4ec83129),
  [604e8e4a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/604e8e4a),
  [efa03a6b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/efa03a6b)).
- **Native OIDC authorization-code flows**: persisted one-use OIDC
  authorization flow resumption, native authorization-code exchanges, and
  retained protected OIDC origin across enterprise exchanges
  ([473e0aeb](https://github.com/Dicklesworthstone/fastmcp_rust/commit/473e0aeb),
  [71563cd9](https://github.com/Dicklesworthstone/fastmcp_rust/commit/71563cd9),
  [5cac72e6](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5cac72e6)).
- **Managed OAuth client & live revocation**: asynchronous MRTR input, Apps
  catalog browsing, reconciled Task observation streaming, core subscription
  watch recovery, log-level floor stamping across renewal, and live-read
  interruption when a bearer credential becomes unavailable (`Send + Sync`
  response deadlines and streams)
  ([76d29345](https://github.com/Dicklesworthstone/fastmcp_rust/commit/76d29345),
  [8b6f8297](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8b6f8297),
  [d501f13f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d501f13f),
  [a6b0c4b8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a6b0c4b8),
  [3e209f28](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3e209f28),
  [2447fb34](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2447fb34),
  [0f7ab1d1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0f7ab1d1),
  [6318d860](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6318d860)).

### Durable Tasks, Native Transports, Proxy, and Facade

- **File-backed durable Tasks (`FileFinalTaskStore`)**: restart-persistent
  final-task storage with authoritative atomic commit timestamps, live
  cancellation across restart, fail-closed non-Unix guards, stale temp-snapshot
  cleanup, bounded durable reauthorization inventory, one-call runtime open,
  and async caller-owned lease renewal, supervision, and dispatch preflight
  ([5174f577](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5174f577),
  [34d26a4c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/34d26a4c),
  [3a6b076d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3a6b076d),
  [4642333e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4642333e),
  [56853f29](https://github.com/Dicklesworthstone/fastmcp_rust/commit/56853f29),
  [5502cce8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5502cce8),
  [e1d58526](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e1d58526),
  [85e98a1a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/85e98a1a)).
- **Native async transports & proxies**: native async process stdio server and
  caller-owned async stdio client with bounded supervision, authenticated
  private-CA HTTP proxy upstreams, native memory and async stdio proxy relays
  for Tasks, catalog subscriptions, and typed extensions, exact-2024 WebSocket
  proxy routing, and bounded encoded SSE event sizing
  ([096dbc9a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/096dbc9a),
  [e74045de](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e74045de),
  [e396eeab](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e396eeab),
  [6a9056a6](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6a9056a6),
  [22f8a14e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/22f8a14e),
  [a1917baa](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a1917baa),
  [ba59d2af](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ba59d2af),
  [d5293e19](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d5293e19),
  [885b9d86](https://github.com/Dicklesworthstone/fastmcp_rust/commit/885b9d86)).
- **Server, macros, and facade closure**: `chrono`-free headless MCP server
  support, async middleware within request ownership, mounted component
  lifecycle composition, shared-prefix resource routing with mandatory URI
  suffixes and reverse-matched templates, typed prompt argument parsing from
  MCP wire strings, and facade re-exports for private-CA TLS, listen timeouts,
  retry config, HTTP endpoints, stats, outbound trace context, reviewed
  parameter headers, and negotiated extensions
  ([a5fbf58f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a5fbf58f),
  [8dfdc9e7](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8dfdc9e7),
  [146a866b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/146a866b),
  [9c009296](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9c009296),
  [13d3c60d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/13d3c60d),
  [0e47db83](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0e47db83),
  [29adcdd2](https://github.com/Dicklesworthstone/fastmcp_rust/commit/29adcdd2),
  [dc5742eb](https://github.com/Dicklesworthstone/fastmcp_rust/commit/dc5742eb),
  [0d8c32f8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0d8c32f8)).

### CLI (`fastmcp-cli`)

- **Interactive managed OAuth & Task operations**: interactive HTTPS OAuth for
  `call`, `read`, `prompt`, `watch`, `tasks`, and Apps browsing; interactive
  Task input review across HTTP, stdio, WebSocket, and OAuth; Task receipts,
  wait/poll controls, and `TaskConnection::timeout_secs` resolved after
  subcommands; URL userinfo retained as remote credentials; catalog/resource
  watching with bounded restart and observation-gap recovery across HTTP,
  stdio, and WebSocket (modern and exact-2024)
  ([43e2dbd4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/43e2dbd4),
  [eefe389e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/eefe389e),
  [c21a6edd](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c21a6edd),
  [1430f754](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1430f754),
  [d8a5e9c6](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d8a5e9c6),
  [ecfc4eac](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ecfc4eac),
  [2c7cc590](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2c7cc590),
  [87475a14](https://github.com/Dicklesworthstone/fastmcp_rust/commit/87475a14),
  [8db60771](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8db60771),
  [efa9028f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/efa9028f),
  [10845435](https://github.com/Dicklesworthstone/fastmcp_rust/commit/10845435),
  [3f5cd63e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3f5cd63e),
  [6a79509f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6a79509f)).

### Dependencies & security

- Direct pins updated: `asupersync =0.7.0`, `serde =1.0.230` (clears yanked
  `1.0.229`), `serde_json =1.0.157` (clears `RUSTSEC-2026-0649`,
  `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`), `url =2.5.9`, `notify =9.0.0`,
  `sha2 =0.11.3`, `console =0.16.8`, `trybuild =1.0.126` (`getrandom =0.4.3`
  retained under FND-01 `ROOT-GETRANDOM`).
- Transitive lockfile refreshes across workspace and `consumer-closure-probe`,
  including `pin-project-lite 0.2.19` (clears yanked `0.2.18`), `rustls 0.23.48`,
  `futures-lite 2.7.0`, `polling 3.12.0`, `memchr 2.8.4`, `cc 1.13.0`,
  `windows-sys 0.101.0`, and `bincode-next 3.2.1`.
- `cargo audit`: 0 yanked warnings and 1 remaining upstream advisory
  (`RUSTSEC-2026-0620` in `curve25519-dalek 4.1.3` via `asupersync =0.7.0`).
  Full dependency audit details live in [UPGRADE_LOG.md](UPGRADE_LOG.md)
  ([7f6c8302](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7f6c8302),
  [9f05f6d5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9f05f6d5),
  [2e73a35d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2e73a35d),
  [0e8624c9](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0e8624c9)).

---

## [v0.14.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.14.0) -- 2026-11-22 (GitHub Release)

1,100 commits since v0.13.0. Pre-1.0 minor release delivering native enterprise
authorization and resource-server policy enforcement, end-to-end MCP Apps and
WebSocket transport/proxy support, caller-owned async Task control storage and
fenced worker status updates, operator readiness and Prometheus diagnostics,
headless server embeddings, supervised stdio/Task recovery, dependency security
hardening (0 `cargo audit` vulnerabilities), and fixes for GitHub issues #81,
#101, and #107 (plus partial #88).

### Breaking changes

- **`asupersync` dependency bumped to `=0.6.2`** (`asupersync = "=0.6.2"`).
  Callers passing `asupersync::Cx` across crate boundaries must align on
  `asupersync 0.6.2`
  ([f0264c96](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f0264c96)).
- **`TestClient::new_modern` and `TestClient::new_auto`** now take an explicit
  caller `cx: Cx` as their first parameter to satisfy the `Cx`-first public
  signature contract
  ([04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).
- **RFC 9112 section 9.6 HTTP request half-close semantics**: clean TCP
  write-half-close (`FIN`) after a complete request body no longer cancels a
  pending secured HTTP response; abortive closes (`RST`), pipelined extra bytes,
  deadlines, and write errors cancel the request-local domain immediately while
  isolating siblings. Incomplete client SSE streams reset with zero linger on
  cancellation/timeout/drop so servers distinguish abandonment from legal
  half-close
  ([01344f57](https://github.com/Dicklesworthstone/fastmcp_rust/commit/01344f57),
  [fd28990b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fd28990b),
  [bf803253](https://github.com/Dicklesworthstone/fastmcp_rust/commit/bf803253),
  [cc48d0c0](https://github.com/Dicklesworthstone/fastmcp_rust/commit/cc48d0c0)).

### Enterprise authorization & OAuth/DPoP (`enterprise-auth`, `jwt-resource-auth`, `builtin-auth-server`)

- **Resource-server enterprise policy & managed JWKS refresh**:
  `EnterpriseResourceConfiguration`, `EnterpriseResourcePolicy`,
  `EnterpriseAuthProvider`, and `EnterpriseResourceError` enforce bounded
  AS/IdP metadata admission, RS256 RFC 9068 access-token verification via
  `JwtResourceVerifier`, managed JWKS refresh integration, request-local
  enterprise declaration overlays, and lease invalidation across policy/key
  rotation and revocation
  ([c21b59aa](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c21b59aa),
  [440e6ef3](https://github.com/Dicklesworthstone/fastmcp_rust/commit/440e6ef3),
  [c807755b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c807755b),
  [04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).
- **Client enterprise exchange, subject continuity & HTTP binding**: guarded
  two-stage RFC 8693 + RFC 7523 OIDC-to-ID-JAG-to-access-token exchange with
  replay reservation, reviewed subject-mapping continuity across exchange and
  HTTP policy binding, purpose-bound key fetching, strict deadline enforcement,
  and live grant authority retention
  ([5adbf02f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5adbf02f),
  [d1478264](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d1478264),
  [acfaf284](https://github.com/Dicklesworthstone/fastmcp_rust/commit/acfaf284),
  [1e871677](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1e871677),
  [690b1520](https://github.com/Dicklesworthstone/fastmcp_rust/commit/690b1520)).
- **Downstream OAuth input continuations & DPoP Task resume**: downstream
  input resumption through authenticated `ManagedOAuthProvider` gateways,
  in-place DPoP grant renewal, owner-bound Task checkpoint persistence, and
  pre-runtime validation of wrong owner/endpoint/expiry records
  ([2455300a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2455300a),
  [4e79eabf](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4e79eabf),
  [2f55878b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2f55878b),
  [f7d53ac4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f7d53ac4)).
- **Argon2id verification**: bounded password/secret verification outside
  issuer locks under `builtin-auth-server`
  ([15ec899e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/15ec899e),
  [8e32529a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8e32529a)).

### MCP Apps, WebSocket, Tasks, and Extensions

- **MCP Apps & `html5ever` UI validation** (`apps` feature): one-shot
  authorized cancellation of owned server Tasks, host-delegated `ui/initialize`,
  bounded HTML validation, and hardened View cancellation cleanup
  ([570c96c8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/570c96c8),
  [19706ba2](https://github.com/Dicklesworthstone/fastmcp_rust/commit/19706ba2),
  [e849e0b7](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e849e0b7),
  [06f08a28](https://github.com/Dicklesworthstone/fastmcp_rust/commit/06f08a28)).
- **Native WebSocket transport & proxy** (`websocket` / `websocket-experimental`):
  full protocol-policy dispatch on native async WebSocket servers, upstream
  WebSocket proxy forwarding with catalog subscription relay and preserved
  cancellation cleanup, request-owned typed WebSocket extension notifications,
  and cancellable WebSocket tool calls preserving Task receipts
  ([b3f8f4f4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b3f8f4f4),
  [c6169c52](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c6169c52),
  [f293d738](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f293d738),
  [ebd8b2f2](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ebd8b2f2),
  [56057af3](https://github.com/Dicklesworthstone/fastmcp_rust/commit/56057af3),
  [04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).
- **Tasks & Subscriptions**: caller-owned async storage futures for `tasks/get`,
  `tasks/update`, and `tasks/cancel` with private mutation receipts; fenced
  working status updates from running workers; bounded subscription fanout for
  large Task events across HTTP, Memory, stdio, and WebSocket; explicit
  caller-owned stdio and `MemoryClient` continuation responders; and supervised
  stdio restart recovery with catalog subscription restoration
  ([42f6b007](https://github.com/Dicklesworthstone/fastmcp_rust/commit/42f6b007),
  [bd89e766](https://github.com/Dicklesworthstone/fastmcp_rust/commit/bd89e766),
  [ca462363](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ca462363),
  [3441ced0](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3441ced0),
  [1a1a0219](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1a1a0219),
  [04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).
- **Extensions, W3C trace & capability fencing**: composable sealed typed
  extension registrations on one server, bounded inbound/outbound W3C trace
  recovery and propagation, capability fencing after authorization revocation,
  and revocable forwarding wakers under caller capability ceilings
  ([5acec625](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5acec625),
  [0a3517a4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0a3517a4),
  [cb302512](https://github.com/Dicklesworthstone/fastmcp_rust/commit/cb302512),
  [4139128f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4139128f),
  [04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).

### Server, Facade, Operator Diagnostics, and CLI

- **Operational readiness, draining & Prometheus metrics**: live HTTP/secured
  HTTP readiness endpoints, graceful admission draining, Task store pressure
  reporting, and independently authorized bounded Prometheus metric export
  ([4c078523](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4c078523),
  [bffce1fb](https://github.com/Dicklesworthstone/fastmcp_rust/commit/bffce1fb),
  [9673af48](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9673af48),
  [eac5a7c3](https://github.com/Dicklesworthstone/fastmcp_rust/commit/eac5a7c3),
  [b30bc26d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b30bc26d)).
- **Headless `fastmcp-server` embeddings** (#88 item 1): `fastmcp-console` is
  now optional behind the default-on `console` feature, enabling headless
  embeddings without rich terminal dependencies
  ([01556357](https://github.com/Dicklesworthstone/fastmcp_rust/commit/01556357)).
- **Secured HTTP Origin policy** (#81): opt-out control for automatic loopback
  `Origin` admission and origin-guarded secured HTTP/HTTPS builders on the
  modern facade
  ([3e9eeb1a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3e9eeb1a),
  [3c634289](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3c634289)).
- **Facade ergonomics, filesystem URI identity & JSON Schema safety** (#101):
  middleware, transforms, and logging exposed on modern/auto server builders;
  canonical filesystem resource URI validation on final reads; bundled custom
  meta-schema enforcement; and integer schema bounds kept safe across
  JavaScript JSON round trips
  ([e2cb4215](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e2cb4215),
  [3e781ade](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3e781ade),
  [3b4383ab](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3b4383ab),
  [c65517e7](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c65517e7)).
- **CLI improvements**: explicit modern and legacy HTTP endpoint testing
  (`fastmcp test`), bounded HTTP inspect setup and multi-page catalog
  acquisition (`fastmcp inspect`), atomic no-symlink `--output` publication,
  and `--wait` for tool-created Tasks
  ([c81fa765](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c81fa765),
  [a4a5f34e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a4a5f34e),
  [48cd7e2e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/48cd7e2e),
  [7323b243](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7323b243),
  [885d5312](https://github.com/Dicklesworthstone/fastmcp_rust/commit/885d5312)).

### Dependencies & Security

- Updated `rich_rust` (`=0.2.4`), `clap` (`=4.6.9`), `regex` (`=1.13.2`),
  `toml` (`=1.2.2`), and `zeroize` (`=1.9.2`) and refreshed 84 transitive
  packages in `Cargo.lock` (`ctutils 0.4.8`, `pulldown-cmark 0.13.6`,
  `rustls 0.23.46`, `rustls-webpki 0.103.17`, `webpki-roots 1.0.12`,
  `tokio 1.54.1`), clearing all 9 `cargo audit` vulnerabilities and 1 unsound
  warning
  ([04040fc5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/04040fc5)).

---

## [v0.13.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.13.0) -- 2026-10-12 (GitHub Release)

151 commits since v0.12.0. Pre-1.0 minor release: official Tasks through
managed OAuth, request-owned bounded batches in core, bounded legacy SSE
stream lifetimes, and fixes for the v0.12.0 known issues #79, #84 and #85.

### Breaking changes

Source-incompatible (fastmcp-client, re-exported by fastmcp-rust). None of
these enums is `#[non_exhaustive]`, so an exhaustive `match` needs new arms:

- `ModernHttpExecutorError::CredentialUnavailable` and
  `ExecutionTerminalReason::CredentialUnavailable`
  ([60d982c1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/60d982c1)).
- `LegacySseHttpClientError::SseStreamLifetimeExpired` and
  `LegacySseHttpClientError::SseIdleLifetimeExceeded`
  ([c81278e0](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c81278e0)).

Behavior changes a caller may have to react to:

- **Proxy identity.** A transparent gateway leg now sends the inbound caller's
  `clientInfo` upstream in place of the proxy's own, and replaces the proxy's
  configured `sampling`, `elicitation` and `roots` capabilities with the
  caller's, including when the caller has none. In v0.12.0 downstream metadata
  could not replace either. An upstream that keys policy on the gateway's
  identity now sees an identity the caller asserts. Custom `ProxyAsyncRequest`
  backends keep their own identity
  ([a70b0eb9](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a70b0eb9),
  [318e29fb](https://github.com/Dicklesworthstone/fastmcp_rust/commit/318e29fb)).
- **Lapsed credentials.** A modern HTTP request whose bearer credential has
  expired or been revoked is refused with `CredentialUnavailable` before a
  socket is opened. Authenticated dispatch never falls back to an anonymous
  POST
  ([60d982c1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/60d982c1)).
- **Deadlines.** A managed tool call reports `ManagedCoreError::TimedOut`, not
  `Cancelled`, when the caller's deadline expires
  ([39902ab7](https://github.com/Dicklesworthstone/fastmcp_rust/commit/39902ab7)).
- **Request executor.** A finite caller poll quota now bounds a whole
  `execute`/`drive`/`wait` call. A pending execution whose originating `Cx`
  stopped ends as caller-cancelled even when the connection failed. A stale
  handle is refused, and subscription accessors reject another executor's
  handle
  ([3665b545](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3665b545),
  [ef35b723](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ef35b723),
  [ffd18d3a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ffd18d3a)).
- **Legacy SSE.** A legacy stream now ends after its absolute lifetime, or
  after its idle lifetime while a request is outstanding (see below).
- **Async stdio.** The transport fails with `ConnectionAborted` once a source
  reports more than 64 `Interrupted` results in one wait. Stdio I/O is polled
  under the ambient capability ceiling, so a native-pipe write in an
  I/O-denied scope is refused
  ([2962bc06](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2962bc06)).
- **HTTP shutdown.** `BoundHttpServer::serve` no longer finalizes while
  connection children are live. `on_shutdown` runs once, when the caller
  settles the returned `HttpNonquiescentShutdown`
  ([6fbb78df](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6fbb78df)).
- **Capability ceilings.** `race`, `quorum`, `first_ok` and their timed
  variants intersect the ambient capability ceiling, and async-stdio request
  regions are refused when the ambient scope denies spawn
  ([ce01b570](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ce01b570),
  [6678cd75](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6678cd75)).
- **Filesystem listings.** Entries gain a `size` member, which a strict
  parser or a tight byte budget will notice
  ([af6c112c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/af6c112c)).
- **JSON Schema.** `multipleOf` results change where the old arithmetic was
  wrong
  ([5e468911](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5e468911)).

### Official Tasks through managed OAuth (fastmcp-client, `tasks` feature)

- `ManagedHttpClient::with_tasks()` opts a managed client in to official
  Tasks: tool outcomes that keep the Task, complete and input-required
  branches distinct, plus get, update and cancel verbs, each with an
  independent-cancellation variant. Every call runs inside the existing
  credential, expiry, renewal and deadline guards, and nothing is replayed
  ([cdd5c823](https://github.com/Dicklesworthstone/fastmcp_rust/commit/cdd5c823)).
- `wait_task_final` polls one task inside a single managed deadline and
  credential lifetime, honouring the local minimum interval and the server's
  hint. It returns at once on a terminal or input-required state, and at the
  poll limit returns the latest `Working` snapshot
  ([6124fe2f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6124fe2f)).
- `listen_task_events` delivers the acknowledgement and each task
  notification from one authenticated `subscriptions/listen` POST as they
  arrive, bounded by task IDs, notification count and aggregate payload bytes.
  An observer's local stop is distinct from the peer's terminal result
  ([41d007ce](https://github.com/Dicklesworthstone/fastmcp_rust/commit/41d007ce)).
  As first committed, this did not compile with the `tasks` feature, which
  the `fastmcp-rust` facade enables by default; the terminal result is now
  charged through the result encoder
  ([2be3e908](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2be3e908)).

### Bounded batches (fastmcp-core)

- `McpContext::try_join_all_bounded` runs request-owned work with ordered
  results, at most 64 active operations and a 4096-input ceiling, and retires
  active and unstarted work after the first error. It polls inline: no spawned
  tasks and no private runtime
  ([10e9b2ea](https://github.com/Dicklesworthstone/fastmcp_rust/commit/10e9b2ea)).
- `McpContext::call_tools_bounded` and `read_resources_bounded` compose
  parallel tool calls and resource reads on that scheduler. Protocol errors
  fail fast; a tool-level `is_error` payload stays an ordinary result
  ([85e4845c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/85e4845c)).

### Legacy 2024-11-05 SSE stream lifetimes (fastmcp-client)

- Each legacy SSE stream generation now has an absolute lifetime (15 minutes
  by default, 2 hours at most) and a guarded idle lifetime (60 seconds by
  default, 10 minutes at most). The idle clock runs only while a request sent
  on that generation awaits its response, so a client that is only listening
  is never cut. Expiry returns `SseStreamLifetimeExpired` or
  `SseIdleLifetimeExceeded`, and the caller reconnects. Both are configurable
  per client (`set_stream_lifetime`, `set_idle_lifetime`)
  ([c81278e0](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c81278e0),
  [eab932d1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/eab932d1)).

### Proxy

- Transparent gateway legs project the inbound caller's identity and its
  reverse-direction capabilities (sampling, elicitation, roots) onto upstream
  modern requests, including the detached HTTP legs, so an upstream server
  that calls back through the proxy sees the caller that will answer
  ([a70b0eb9](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a70b0eb9),
  [c725702c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c725702c),
  [7f2bc0b8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7f2bc0b8)).
  See the proxy identity note under Breaking changes.

### Fixed

- Async stdio: a source that keeps reporting a cooperative stop
  (`Interrupted`) without completing I/O is now an error after 64 retries
  instead of spinning forever. This is the native-pipe spin from the v0.12.0
  known issues
  ([#84](https://github.com/Dicklesworthstone/fastmcp_rust/issues/84),
  [a791f1a3](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a791f1a3),
  [2962bc06](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2962bc06)).
  On Unix the facade also re-exports the native pipe handles.
- Client: a managed session closed from a reverse handler can no longer issue
  one more request
  ([#85](https://github.com/Dicklesworthstone/fastmcp_rust/issues/85),
  [60d982c1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/60d982c1)),
  and `await_validity` observes the caller's deadline
  ([39902ab7](https://github.com/Dicklesworthstone/fastmcp_rust/commit/39902ab7)).
- Client: the deferred-control maintenance test from
  [#79](https://github.com/Dicklesworthstone/fastmcp_rust/issues/79) runs and
  passes now that the executor enforces a finite poll budget
  ([3665b545](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3665b545)).
  Rejected credential jobs stay off the async poller
  ([df7a8328](https://github.com/Dicklesworthstone/fastmcp_rust/commit/df7a8328)).
- Server: the WebSocket upgrade Origin check uses the listener's own
  `handler_config`, so an origin listed in `cors_origins` is admitted on the
  upgrade as it already was on the HTTP routes. Loopback origins are still
  admitted and anything else is still refused with 400
  ([#81](https://github.com/Dicklesworthstone/fastmcp_rust/issues/81),
  [82164f7e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/82164f7e)).
- Server: blocking async waits are readiness-driven and charge the request's
  poll budget
  ([10034b71](https://github.com/Dicklesworthstone/fastmcp_rust/commit/10034b71),
  [b880d87a](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b880d87a)),
  and request regions keep the caller's capability ceiling
  ([162a241d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/162a241d)).
- JSON Schema validation: `multipleOf` divisibility is exact for
  arbitrary-precision numbers, and large `uniqueItems` arrays are indexed by
  semantic fingerprints with every collision confirmed by exact equality
  ([5e468911](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5e468911)).
- Tests: the two native-pipe tests that failed in the v0.12.0 gate
  (`native_pipe_registers_only_with_its_bound_runtime_under_foreign_ambient_context`,
  `native_pipe_readiness_updates_waker_and_preserves_data_through_eof`) pass
  after the readiness-wait repair in the test harness
  ([4a3521af](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4a3521af),
  [2fff4ced](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2fff4ced)).
  The scripted peer behind `leg_http_01_b_planted_negative` tolerates the
  client closing first
  ([62c1f088](https://github.com/Dicklesworthstone/fastmcp_rust/commit/62c1f088)).
  Three expectations that had never run or had gone stale were corrected: two
  in the managed Tasks tests and the WebSocket discovery-failure test
  ([c00b2b4c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c00b2b4c),
  [a1939ec5](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a1939ec5),
  [c6fda86f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c6fda86f)).
- `cargo fmt --all --check` and `clippy --workspace --all-targets -D warnings`
  are clean again; both were red on `main` before this release
  ([a8014c7f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a8014c7f),
  [c00b2b4c](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c00b2b4c),
  [82450479](https://github.com/Dicklesworthstone/fastmcp_rust/commit/82450479)).

### Documentation and tooling

- `HttpServerConfig::request_read_timeout` is documented as one budget for the
  request head and body together, not an idle timeout (#81).
- The conformance example serves the list-mutation triggers through the public
  catalog API
  ([1c2dc896](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1c2dc896)),
  and the README records the measured official-conformance standing and a
  census of inert feature flags
  ([99e82d6f](https://github.com/Dicklesworthstone/fastmcp_rust/commit/99e82d6f),
  [d6025fd4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d6025fd4)).
- `scripts/verify_batch.sh` exits nonzero when its receipt is `INVALID`
  ([#86](https://github.com/Dicklesworthstone/fastmcp_rust/issues/86),
  [376f0618](https://github.com/Dicklesworthstone/fastmcp_rust/commit/376f0618)).

### Dependencies

- `sha2` 0.11.1, `toml` 1.1.8, `trybuild` 1.0.122, `syn` 3.0.9, and 11
  transitive lockfile updates
  ([2af189b8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2af189b8)).
  `serde_json` and `zeroize` stay at `=1.0.151` and `=1.9.0`: the FND-01
  dependency policy binds both by exact version. `asupersync =0.5.0` and
  `rich_rust =0.2.3` are unchanged; asupersync 0.6.0 was not on crates.io when
  this release was cut. See `UPGRADE_LOG.md`.

### Known issues

- Repository meta-gates in the `fastmcp-rust` facade crate remain red, the
  same 20 tests as in v0.12.0: FND-01 evidence binding
  (`fnd_01_a_evidence_binding`), FND-04-B plan qualification
  (`fnd_04_runtime_conformance`) and REL-QUAR-00-A
  (`rel_quar_00_a_contract`). They check repository evidence, not runtime
  behavior; the other 426 facade tests pass.
- With `--all-features`, six `fastmcp-server` library tests fail: five in
  `builder::tests::proxy_registration_tests` and
  `live_websocket_auto_accepts_fresh_eras_and_fences_cross_era_traffic`
  (bd-sdf4b). They cover the opt-in `proxy` and `websocket` features (the
  WebSocket one also fails with `--features websocket` alone). The
  default-feature suite is green.
- With `--all-features`, three `fastmcp-client` `oauth_interaction`
  host-execution tests overflow their child thread's stack in a debug build
  (bd-tls7a).
- Combinators and bounded batches each add two ambient-context frames while
  they poll, where v0.12.0 added one. asupersync 0.5.0 panics at a context
  stack depth of 32, so about 15 synchronously nested combinator levels is
  now the limit.
- The xtask test `reconcile_committed_exclusions_against_operator_config`
  reads the rch operator config of whatever host it runs on, so it fails on a
  host that has its own config and passes where there is none.
- [#81](https://github.com/Dicklesworthstone/fastmcp_rust/issues/81): the
  loopback Origin admission still has no opt-out.
  [#87](https://github.com/Dicklesworthstone/fastmcp_rust/issues/87)
  (qualification helpers bypass RCH) and
  [#88](https://github.com/Dicklesworthstone/fastmcp_rust/issues/88)
  (optional `fastmcp-console`) are open.

## [v0.12.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.12.0) -- 2026-10-07 (GitHub Release)

154 commits since v0.11.0. Pre-1.0 minor release: new native pipe/stdio and
OAuth surfaces, plus source-incompatible fastmcp-client changes (below).

### Breaking changes (fastmcp-client, re-exported by fastmcp-rust)

- **Optional server identity on modern connections**
  ([25519c88](https://github.com/Dicklesworthstone/fastmcp_rust/commit/25519c88)).
  A modern (2026-07-28) `server/discover` result that carries no server
  identity is accepted instead of refusing the connection:
  - `ClientSession` holds `Option<ServerInfo>`, and `ClientSession::try_new`
    takes one.
  - `Client::server_info()` and `HttpClient::server_info()` return
    `Option<&ServerInfo>`.
  - `HttpClientError::ModernDiscoveryMissingServerInfo` is removed.
- **Modern HTTP responses may carry `Mcp-Session-Id`**
  ([d8aa4d41](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d8aa4d41)).
  The modern stateless HTTP client now ignores a response `Mcp-Session-Id`
  header (official conformance servers send one) instead of refusing the
  response, and `ModernHttpExecutorError::ForbiddenResponseSessionHeader` is
  removed. The client still never sends the header. Legacy 2024-11-05 SSE
  responses keep refusing it.

Neither error enum is `#[non_exhaustive]`, so an exhaustive `match` on it needs
updating.

### Native pipe and process-stdio transport

- Caller-owned, reactor-driven Unix pipe I/O for `AsyncStdioTransport` and
  `serve_stdio_io`: no helper threads, cancellation and caller deadlines
  observed, blocking descriptors refused without changing shared flags
  ([199b1369](https://github.com/Dicklesworthstone/fastmcp_rust/commit/199b1369)).
- `NativePipeReader::from_stdin` / `NativePipeWriter::from_stdout` claim the
  real process stdio, excluding competing native owners and restoring the
  original descriptor flags on release
  ([fcbd7c21](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fcbd7c21)),
  with a native stdio example executable and a subprocess smoke driver
  ([cc453797](https://github.com/Dicklesworthstone/fastmcp_rust/commit/cc453797)).
- Bounded memory transports are served on the native request runtime
  ([0a116a20](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0a116a20)).
- An ambient capability restriction is no longer laundered through the native
  pipe constructors (2 of 3 cases fixed,
  [e36eb6dc](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e36eb6dc);
  see Known issues).

### OAuth and managed HTTP clients

- Native Client ID Metadata Document (CIMD) discovery and login
  ([d26372d2](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d26372d2)),
  and a fixed registration order: issuer-bound preregistered ID, then an
  admitted CIMD document, then explicitly authorized one-shot DCR
  ([1d6bfa8b](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1d6bfa8b)).
- A bounded HTTPS redirect authorization driver for one pre-authorized front
  channel and its exact loopback callback; no cookies, retries or general
  redirect following
  ([d01b675e](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d01b675e)).
- `http_auth::http_client::ManagedHttpClient`: catalogs, tools, resources and
  prompts acquire each call's credential through the shared single-flight
  managed OAuth renewal, rebuild connection state on credential-generation
  changes, and never replay a failed MCP request
  ([4d4db054](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4d4db054),
  [1e27506d](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1e27506d)).
- Reviewed `Mcp-Param-*` header plans: bounded repair with MRTR, and loopback
  `http` admitted for them
  ([1f91f2d2](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1f91f2d2),
  [4642a9a0](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4642a9a0)).
- The official-conformance runner gained a client mode
  ([065fbe75](https://github.com/Dicklesworthstone/fastmcp_rust/commit/065fbe75)).

### Cancellation

- `McpRequestCancellation::cancel_by_peer` / `is_peer_cancel_requested`
  distinguish a peer's `notifications/cancelled` from deadlines and shutdown,
  and the server no longer answers a request the peer cancelled
  ([0fa93022](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0fa93022),
  [6afb8d18](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6afb8d18),
  [55bee3f1](https://github.com/Dicklesworthstone/fastmcp_rust/commit/55bee3f1)).

### Fixed

- Server: cancelled queued output is reclaimed instead of holding frame/byte
  charges behind backpressure
  ([282f3a71](https://github.com/Dicklesworthstone/fastmcp_rust/commit/282f3a71));
  continuously ready requests can no longer starve the native output writer
  ([c2196ea8](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c2196ea8));
  request-region admission is retained across a connection drop, so an
  abandoned connection cannot leave an unclaimed child region open
  ([b5b87ba4](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b5b87ba4)).
- Client: tool callbacks are bounded by the caller's deadline and
  capabilities, schema-bound operations wake on caller cancellation, memory
  transport operations wake at caller deadlines, and managed catalog cursors
  are bound to the connection and catalog that issued them.
- Memory transport: a pending operation whose `Cx` has a deadline but no
  timer driver now fails at once with an I/O error instead of waiting forever
  (runtimes built normally always have a timer).
- CLI (macOS/BSD `fastmcp install`, #81): a symlinked config is refused, as on
  Linux, instead of being replaced by a regular file, and a refused or failed
  publication no longer leaves a `.fastmcp-backup.*` link behind.
- `clippy --workspace --all-targets -D warnings` is clean again (large-future
  boxing, mechanical lints), and required-features are declared for
  feature-gated test targets.

### Dependencies

- Lockfile refresh (80 transitive packages); see `UPGRADE_LOG.md`. Direct
  pins are unchanged: `zeroize` stays `=1.9.0` because the FND-01 declaration
  ratchet freezes it, and `asupersync =0.5.0` / `rich_rust =0.2.3` are
  constellation pins.

### Known issues

- One native-pipe capability case remains open (bd-8n2is): an independent
  registration defect behind
  `native_pipe_registers_only_with_its_bound_runtime_under_foreign_ambient_context`.
- Opt-in native pipes: a pipe whose own `Cx` is cancelled or past its deadline
  keeps returning `Interrupted`, which the stdio transport retries while its
  serving `Cx` is live, so the task spins
  ([#84](https://github.com/Dicklesworthstone/fastmcp_rust/issues/84)). Bind a
  native pipe to the same `Cx` that serves it.
- Three new `fastmcp-client` tests fail deterministically, all on opt-in
  surfaces new in this release
  ([#85](https://github.com/Dicklesworthstone/fastmcp_rust/issues/85)):
  - `ManagedHttpClient` makes one more request after the shared session is
    closed from a reverse handler.
  - `await_validity` misses the caller's deadline in two clock-driven tests.
- A second native-pipe test,
  `native_pipe_readiness_updates_waker_and_preserves_data_through_eof`, failed
  in the release gate alongside the bd-8n2is case.
- Repository meta-gates in the `fastmcp-rust` facade crate remain red: FND-01
  evidence binding and FND-04-B plan qualification (as in v0.11.0), and
  REL-QUAR-00-A, whose frozen workflow identity predates the 2026-10-05 action
  pin bumps and needs a deliberate re-freeze. These check repository evidence,
  not runtime behavior.
- The client deferred-control maintenance-budget test stays ignored (#79).
- `fastmcp-server` test targets do not build from a cold worker inside a
  30-minute budget (bd-8d61j); they were run from a warmed build.
- Remaining #81 follow-ups (loopback Origin opt-out, WebSocket `cors_origins`,
  `request_read_timeout` scope) are open.

## [v0.11.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.11.0) -- 2026-10-04 (GitHub Release)

### Auto protocol fallback (#80)

- Under `ProtocolPolicy::Auto`, a stdio client falls back to exact 2024-11-05
  only when the first `server/discover` is answered with `-32601` Method not
  found (or a clean first-probe timeout, as before). `-32602`, application
  errors and the recognized modern errors (`-32020`..=`-32022`) prove a modern
  peer and are never a downgrade signal. This reverts a pre-release change
  that would have let a misbehaving or hostile server force the legacy
  protocol.


### HTTP disconnect cancellation (#76)

- On the secured native listener (`bind_secured_http`), a peer that drops its
  socket, half-closes it (FIN) or resets it while a request is in flight now
  cancels that request's `McpContext`, so a synchronous tool polling
  `ctx.is_cancelled()` stops early instead of running until its deadline.
  Sibling requests, including ones that reuse the same JSON-RPC ID, and the
  listener's own `Cx` are unaffected. Normal completion still finalizes the
  request without cancelling it.
- This covers both `Accept: application/json` and
  `Accept: application/json, text/event-stream`. Previously, the second form
  ran a JSON-elected dispatch inline with an unowned cancellation token and no
  peer monitor, so the disconnect was never observed.
- Policy: the native one-request listener treats a write-half-close (FIN)
  before the response completes as abandonment. Clients must keep their write
  side open until they have read the response.
- The plain `bind_http` listener is unchanged: there, EOF is still an ordinary
  request half-close, and a full close is observed when the response write
  fails.

### Qualification repairs

- `cargo fmt --check` and `cargo clippy --workspace --all-targets -D warnings`
  (pinned `nightly-2026-08-25`) pass, and the full workspace test suite was
  run. Several fixtures were brought back in line with the production
  contracts they test, without relaxing any security check:
  - OAuth discovery expectations now include the retained resource TLS trust.
  - The scope-authorization SSE probe now uses one token provider per
    identity.
  - The PRT-02 metadata fixture now carries the required
    `clientCapabilities`.
  - The null-ID refusal fixture now asserts its exact `InvalidResponse`.
  - The release-quarantine identity was re-frozen to the current pinned
    actions in the (disabled) workflow file.
- Known open items, tracked rather than hidden:
  - The client deferred-control maintenance-budget test is ignored (#79): its
    premise cannot occur, because `Cx::checkpoint` never consumes poll quota.
  - FND-01 evidence-binding and FND-04-B plan-qualification checks remain
    red. They track unfinished plan work (stale evidence anchors, a
    harness-only binary, and an unmet upstream asupersync stdio prerequisite),
    not regressions of shipped behavior since v0.10.0.


### MCP 2026-07-28 wire behaviour (official conformance suite findings)

- A modern request without `_meta` is answered `-32602` (HTTP 400), and a
  modern request naming an unsupported protocol version is answered `-32022`
  with `{supported, requested}`. A stdio server keeps serving after either,
  instead of exiting.
- Removed and unknown methods are HTTP 404 with `-32601`. Modern `ping` is
  gone (it is legacy-only); the clients' `ping()` probes a modern peer with a
  stateless `server/discover` round-trip.
- A POSTed JSON-RPC notification is accepted with HTTP 202.
- The default HTTP listener admits loopback `Origin` values
  (`localhost`, `127.0.0.0/8`, `[::1]`) without adding CORS headers. Every
  HTTP route refuses a non-admitted `Origin` with 403, and the WebSocket
  upgrade refuses it with 400.
- The default HTTP listener closes a connection that has not delivered a
  complete request within `HttpServerConfig::request_read_timeout` (30 s by
  default), so idle or byte-trickling peers no longer hold connection slots.
  The WebSocket upgrade handshake shares the same bound.
- Elicitation resumes over stateless HTTP through `inputResponses` and
  single-use `requestState`, like sampling and roots.
- Elicitation `mode` defaults to `form` when absent. `SamplingCapability`
  carries `tools` and `context`.
- Under `Auto`, only `-32601` to the first discovery falls back to exact
  2024-11-05; see "Auto protocol fallback" above.
- `fastmcp install` works on macOS and other non-Linux Unix. It replaces the
  config atomically and keeps a hard-linked backup of the previous file.
- The README server snippets use `auto::ServerBuilder`, so they also serve the
  pre-2026 `initialize` that the MCP Inspector and desktop hosts open with.
- `conformance_server` and `conformance_client` binaries drive the official
  `@modelcontextprotocol/conformance` suite in server and client mode.

### Schemas

- `#[derive(JsonSchema)]` describes Serde's externally tagged enum payloads,
  honors Serde renames, `rename_all`, missing-field defaults and
  `deny_unknown_fields`, emits exact schemas for tuples, fixed arrays, `char`
  and every integer width, keeps the constraints of `Option<CustomType>`, and
  gives recursive and repeated derived types shared, bounded `$defs`
  definitions, including through `Box`, `Rc`, `Arc` and `Cow`. Asymmetric
  Serde names or skips are refused at compile time with a diagnostic.

### OAuth and OIDC

- Operator-configured issuers and endpoint bases accept the path-less RFC 8414
  spelling (`https://issuer.example`); redirect URIs remain byte-exact.
- OIDC discovery for a base with a trailing slash advertises the endpoint paths
  the server routes, instead of `//authorize` and similar.
- The built-in authorization server (`builtin-auth-server`) serves the
  UserInfo endpoint that discovery already advertised. A Bearer token with the
  `openid` scope receives the claims; a missing, invalid or under-scoped token
  receives an RFC 6750 challenge. A JWKS path that collides with UserInfo is
  refused at setup.

### Server

- HTTP listener shutdown no longer waits on a separate session-reaper task;
  expired modern sessions are reaped in the accept loop.
- Live HTTP dispatch runs on the caller's runtime handles instead of a nested
  `block_on`, so a synchronous exact-2024 tool that bridges a reverse request
  such as `ctx.sample` with `block_on` no longer panics.
- A synchronous handler that bridges `ctx.sample`, `ctx.elicit_form` or
  `ctx.list_roots` with `block_on` from the thread driving the runtime receives
  a named `InvalidRequest` error instead of hanging. Handlers on a blocking
  lane, including the exact-2024 dispatch worker, still complete these calls.
- On an unsplit transport, a notification, acknowledgement or response sent
  while the receive loop waits for input is queued and written when the
  receive returns, instead of failing the connection.
- Without the legacy feature, a `subscriptions/listen` on an unsplit transport
  no longer blocks the receive loop, so client cancellation and EOF still
  reach the server.
- Graceful shutdown keeps a subscription's graceful completion that it had
  already won instead of cancelling it.
- Live `bind_http` SSE response bodies, including `subscriptions/listen`, no
  longer drop the connection when a handler commits an event while the writer
  is polling.

### CLI

- `fastmcp inspect` keeps the operation's error code, such as
  `RequestCancelled`, when both the operation and its cleanup fail.

### Documentation

- The README's TL;DR, Quick Example, Quick Start and FAQ handler-test code is
  compiled verbatim and exercised over stdio by `tests/readme_examples.rs`.
  The FAQ test no longer needs asupersync's `test-internals` feature.
- Corrected README Troubleshooting and Limitations rows (the unknown-tool
  error, the request-timeout symptom and unsplit transport output) and the
  WebSocket claim, which now states that exact-2024 handlers receive sampling
  and roots replies.
- Reconciled README, FEATURE_PARITY and the Tasks module docs with the code:
  - A default server serves `tasks/get`, `tasks/update` and `tasks/cancel` but
    cannot create a task until the application installs a task service with
    `FinalTaskRuntime::install_task_service` and polls its runner.
  - `Client` is the stdio client; `Client::http_with_cx` and
    `Client::sse_with_cx` return an `HttpClient`, and `WebSocketClient` needs
    `websocket-experimental`.
  - Unix stdio runs modern requests in independent bounded children and
    exact-2024 requests in one lifecycle worker.
  - The CLI `tasks` commands, the published version (0.10.0) and the opt-in
    MCP Apps feature are now described as they ship, and the SSE and
    WebSocket rows are rated once.
  - The server's `enterprise-auth`, `jwt-resource-auth` and
    `oauth-client-credentials` features and the transport's
    `websocket-experimental` are documented as gating no code.

MCP 2026-07-28 support remains under implementation; these changes do not
claim aggregate conformance.

## [v0.10.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.10.0) -- 2026-09-13

- Breaking: custom `FinalTaskStore` implementations must provide
  `retention_clock_now` and `task_retention_deadline_if_current`. Return the
  store's monotonic time and the retention deadline for the exact requested
  generation; stale or absent generations return `None`. The built-in
  `InMemoryFinalTaskStore` implements both methods.
- Tasks supervisors stop polling expired work, release its owned execution,
  and let eligible successor work proceed without aborting the service.
- CLI task watches end on terminal snapshots and reconcile state after the
  subscription acknowledgment, covering completion before subscription
  admission. Cancelling reconciliation preserves the connection for reuse.
- HTTP waits observe caller cancellation; rejected redirects do not replay
  credentials. Authentication rejects nested mixed-case credential aliases,
  and OAuth session ownership includes the verifier's resource identity.
- Server child cancellation remains cancellation instead of being reported as
  a worker panic. Tests exercise live child-region drain and public retention
  expiry through the actual runtime and HTTP interfaces.
- Cancelled blocking-handler drains explicitly yield to the caller runtime
  while waiting for physical completion, preventing shutdown from spinning
  indefinitely on a current-thread executor.
- Update asupersync to 0.5.0, preserving caller capability restrictions, and
  update console, dirs, html5ever, TOML, and trybuild to their current stable
  releases. The pinned nightly toolchain remains unchanged.
- Add explicit application-owned timeout and retry configuration for embedders
  that need larger limits. Ordinary setters retain their existing bounds;
  application settings still observe cancellation and checked clock arithmetic.
- Add opt-in application tool content on legacy connections, preserving audio
  and optional resource payloads. Exact legacy routes remain strict by default.
- Correct the release quarantine inventory after an earlier workflow action
  pin change, retaining its manual, read-only checks and negative controls.

MCP 2026-07-28 support remains under implementation. The historical FND-01
attestation is not reissued for this dependency snapshot; this release does
not claim aggregate conformance.

## [v0.9.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.9.0) -- 2026-09-11

Pre-1.0 minor release with breaking runtime API changes. MCP 2026-07-28
support remains under implementation; this release does not establish
aggregate conformance or complete runtime migration.

The optional frozen FND-01 attestation verifier still rejects the current
workspace dependency snapshot. Its historical asupersync 0.4.9 proof is not
reissued for this release, which uses asupersync 0.4.10.

### Runtime ownership and cancellation

- Removed `ServerHttpSession::handle`; embedders now await `handle_async`
  from their caller-owned asupersync runtime. Stdio startup likewise requires
  a caller-owned context. Modern request handlers run in request-owned child
  regions, including concurrent ModernOnly dispatch.
- Unix stdio initialization, partial-frame reads, subscription polling, and
  child reaping yield to the caller runtime. Bounded writes retire failed
  connections; receive cancellation retains incomplete frame prefixes.
- Added cooperative `close_with_cx` and connected CLI teardown to it.
  Cancellation leaves unfinished cleanup retryable instead of discarding it.
- Rebinding a request context preserves spent quota, local deadlines, and
  pending cancellation. Leaving the final cancellation mask wakes waiters.
- Proxy connection, catalog discovery, subscriptions, typed calls, MRTR
  continuations, and Tasks controls now await their upstream operations on
  the caller context. Failed resource subscriptions restore local state.

### Client, server, and CLI

- Async public tool/resource/prompt calls follow installed modern MRTR
  handlers. Pending HTTP and WebSocket callbacks observe cancellation and
  deadlines; abandoned callbacks cannot send a continuation.
- Stateless HTTP MRTR retries retain framework-issued, single-use state
  across POSTs, bound to the method, target, arguments, and principal.
- Modern clients retain notifications received alongside final responses;
  servers emit protocol-appropriate catalog and resource notifications.
- Connected HTTPS bearer-token files to CLI and SDK builders. HTTP
  authentication requires the Authorization header and rejects credentials
  supplied through query strings or request bodies.
- Authenticated Tasks and subscriptions enforce principal ownership. The
  optional CLI `tasks` feature exposes get, watch, update, and cancel commands;
  default prebuilt binaries retain the default CLI feature set.
- Exposed modern cache controls and the Auto WebSocket typed client surface.

### Build and verification repairs

- Updated pinned dependencies, including asupersync 0.4.10, while retaining
  the dated nightly-2026-08-25 toolchain.
- Replaced yanked transitive `chacha20` 0.10.1 with 0.10.2, which fixes use
  of an SSE4.1 instruction in the SSE2 RNG and legacy-cipher backend.
- Restored facade E2E execution and explicit CLI/server composition checks.
  Windows tests now handle native path separators and CRLF source checkouts;
  WebSocket API documentation resolves its intra-doc links.
- Corrected the Tasks lifecycle test to distinguish handler invocation from
  durable task creation, retaining its one-slot-store rejection check.

**Exact changes:** [v0.8.1...v0.9.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.8.1...v0.9.0)

## [v0.8.1](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.8.1) -- 2026-08-30 (GitHub Release)

The first published 0.8 release. It contains the full v0.8.0 candidate change
set described below and supersedes that quarantined tag; no v0.8.0 GitHub
Release, binary assets, or crates.io packages were published.

### Fixed

- Root `fastmcp --help` now freezes Clap's public binary name as `fastmcp` on
  every platform. Windows previously rendered `Usage: fastmcp.exe <COMMAND>`,
  which the exact DOC-01 help contract correctly rejected before release.
  Windows-like argv and one-field executable-suffix mutation tests now cover
  both admission and unchanged-state refusal behavior.

**Exact changes:** [v0.7.1...v0.8.1](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.7.1...v0.8.1)

## [v0.8.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.8.0) -- 2026-08-29 (quarantined release candidate; not published)

Pre-1.0 minor release making caller-owned asupersync contexts explicit across
library connection and server-runner boundaries. This release does **not**
claim aggregate MCP 2026-07-28 conformance, FND-01 freeze, or production
qualification of every in-tree profile.

### Runtime ownership and cancellation

- **Caller-owned contexts at library boundaries.** HTTP, configuration, and
  subprocess-stdio client constructors now require `&Cx`; retrying stdio
  connection setup is async and remains under that same caller context.
  Returning server runners and custom-transport runners likewise require a
  caller-owned context. Only process-owning CLI/top-level entry points install
  an ambient context.
- **No facade `block_on` export.** The facade no longer encourages nested or
  hidden runtime creation; applications drive async work from their own
  asupersync runtime boundary.
- **Cancel-correct admission and cleanup.** Client and server setup paths check
  cancellation before spawning, tear down children when connection admission
  fails, and preserve explicit cleanup errors instead of silently orphaning
  subprocess or transport state.

### Fixed

- Exact-2024 HTTP proxy connection, initialization, catalog discovery, and
  reverse-callback reception retain caller-owned context. Legacy SSE writers
  are wake-driven; async tool execution is frozen at registration on the
  caller runtime, while synchronous dispatch uses per-thread adapters and a
  bounded blocking lane. This prevents callback deadlocks without sacrificing
  handler isolation or admitting an unbounded blocking queue.
- Non-rich console rendering now preserves `Renderable` content instead of
  replacing it with a `[Complex Output]` placeholder.
- Unified all-feature builds use the explicit Auto server facade in the CLI
  interoperability fixture and current facade/component APIs in compile probes.
- The FND bootstrap entry-point compile probe now carries the same platform
  availability condition as the entry point it references.
- `ArgTransform::required()` now marks optional transformed arguments as
  required in emitted legacy and final tool schemas, including after renames.
- Split Unix stdio receive halves now preserve a partial-frame deadline as the
  elected timeout outcome before latching the connection closed, while a
  complete aligned frame that finishes across a short readiness-poll boundary
  remains available to the request deadline owner.
- `fastmcp test --protocol-policy` now binds client negotiation and the spawned
  FastMCP server to the same explicit `auto`, `modern-only`, or `legacy-only`
  profile.
- WebSocket request cancellation now preserves the client-owned receive half,
  so a silent cancelled request or one late terminal response cannot make an
  otherwise reusable connection lose ingress.
- Modern HTTP requests advertise the official Tasks extension only on
  Tasks-aware operations, and `FinalTaskHandle::watch` now reaches the
  task-capable subscription path instead of the task-refusing catalog helper.
- Ordinary proxied tool calls and MRTR resume legs suppress upstream Tasks
  negotiation, preventing a peer from creating an unowned task. Auto HTTP
  fallback does not cache an exact-2024 binding until live initialize
  validation succeeds.
- Modern handler futures now retain request-owned cancellation and deadline
  classification through nested tool, resource, and prompt calls. MRTR
  continuations require a live transport-owned connection rather than merely
  a state object.
- Final subscription acknowledgement, event delivery, peer cancellation, and
  server termination now share one ordered election. Modern HTTP response
  bodies have distinct ownership even when clients reuse JSON-RPC IDs, and
  bounded listener shutdown retains any nonquiescent child handles for caller
  settlement.
- Exact-2024 cancellation notifications preserve application `_meta` while
  rejecting final-era reserved metadata, and malformed response-shaped legacy
  frames cannot trigger response-to-response loops.
- Legacy SSE message POSTs no longer perform a redundant TCP write-half close
  after sending their complete `Content-Length`-framed request. This prevents a
  fast-closing peer from masking its HTTP response with macOS `EINVAL`.
- macOS development-process cleanup distinguishes zombie-only process groups
  and treats signal-zero `EPERM` as existence evidence.
- Explicit rich-console construction is deterministic even when ambient
  `NO_COLOR` is set, while automatic console construction still honors
  environment detection.

### Packaging

- Removed the deferred `redis-tasks` feature and Redis dependency from the
  active workspace graph; the retained Docket source remains excluded.
- Removed the empty `safe-icon-rendering` feature rather than advertising a
  capability with no implementation behind it.
- Aligned every published crate on the rider-bearing root `LICENSE` through
  Cargo `license-file` metadata. `LICENSE-MIT` remains a reference copy of the
  underlying MIT text, not an alternative project license.
- Marked the FND-01 evidence executables as non-test examples so
  `cargo test --all-targets` compiles the runners without executing their
  environment-bound verifier modules as ordinary example tests.
- Updated the all-feature syntax-highlighting graph to `plist 1.10.0` and
  `quick-xml 0.41.0`, clearing the two high-severity RustSec denial-of-service
  advisories affecting the previous XML parser.

**Exact changes:** [v0.7.1...v0.8.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.7.1...v0.8.0)

## [v0.7.1](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.7.1) -- 2026-08-24 (GitHub Release)

A patch release with one wire-visible change. The bulk of the 110 commits since
v0.7.0 are FND-01 supply-chain verification harness maintenance — assertion
baselines, pinned tool identities, fixture digests — which changes no public
API and is not enumerated here.

Consumers on `^0.7` pick this up without a manifest edit, which is the point:
the schema fix below was requested by a downstream that is pinned there.

### Macros / schema generation

- **`Option<T>` tool parameters are now nullable on the wire.** The generated
  input schema widens `Option<T>` to a `["<T>", "null"]` type union, and the
  generated extraction treats an explicit JSON `null` argument exactly like an
  omitted field (both produce `None`; a declared `default` still applies).
  Previously an explicit `null` failed input-schema validation and, past that,
  deserialization — surfacing as `InvalidParams` naming the field. Required
  (non-`Option`) parameters still reject `null` loudly. The same widening
  applies to `Option<T>` fields in `#[derive(JsonSchema)]` structs, whose
  serde deserialization already accepted `null`. Schemas without a `"type"`
  keyword (empty or custom `json_schema()` shapes) are left untouched.
  (Requested via mcp_agent_mail_rust GH#255 transcript-safe identity parity.)

### Fixed

- **Null-union widening is now idempotent.** Re-running schema generation over
  an already-widened `Option<T>` no longer nests a second `"null"` into the
  type union.

### Internal

- FND-01 evidence harness: re-froze assertion baselines and dependency
  verification digests after tool-identity rebinds, restored the audited redis
  probe candidate pin `=1.4.1` (an unauthorized `=1.6.0` bump had broken
  `E_SHA256_MISMATCH` admission across roughly two dozen shared-verifier
  tests), and fixed an `E0252` collision where a peer-gate conversion made
  `bootstrap::harness_main` export on plain `linux-x86_64` builds.
- Release quarantine: checked-in reachability matrix plus a fail-closed
  checker; quarantine identity re-frozen after action-pin bumps.

---

## [v0.7.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.7.0) -- 2026-08-20 (GitHub Release)

Product + maintenance release (pre-1.0 minor bump). Workspace crates move to
0.7.0. This does **not** claim aggregate MCP 2026-07-28 conformance, FND-01
freeze, or GATE-ALL-MCP-READY.

### Toolchain

- **Dated nightly** -- `rust-toolchain.toml` moves from `nightly-2026-08-19`
  to `nightly-2026-08-20` / rustc 1.100.0-nightly. Workspace `rust-version`
  stays `1.100`. The last FND-01 evidence snapshot still records
  `nightly-2026-07-11` until that harness is re-attested.

### Dependencies

- **asupersync** `=0.4.8` → `=0.4.9` -- latest crates.io patch on the v0.4.3
  public compatibility floor (additive `RuntimeHandle` request-Cx / blocking-pool
  APIs, SQLite cancel correctness, owned-OTLP mapping). No public item was
  removed or renamed. Transitive FrankenSuite crates (`franken-kernel`,
  `franken-evidence`, `franken-decision`, `asupersync-macros`) move with it.
- **cap-std / cap-fs-ext** `=4.0.2` → `=4.0.3` -- latest capability-fs patch
  used by the filesystem resource provider.
- **rich_rust** stays `=0.2.3` (already latest stable). FastMCP does not
  directly depend on frankensqlite, frankensearch, or franken_networkx.
- All other direct exact pins remain latest stable (notify 9 / argon2 0.6
  remain RC-only and were not taken).

### Server / proxy product fixes

- **as_proxy WebSocket completions advertise/omit** -- live `bind_websocket`
  as_proxy_typed has the same initialize advertise/omit split as HTTP and
  stdio. (`bd-campaign-product-remainder-2t3gf.10`, [`0f0a5bf`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0f0a5bf))
- **Prefixed subscribe / resource updates** -- mounted and as_proxy subscribe
  rewrite inbound URIs; nested prefixes strip at `://` rather than
  `split_once('/')`; identity rewrites no longer double-deliver
  `resources/updated`. ([`41cbf0e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/41cbf0e), [`af9c0b0`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/af9c0b0), [`c99f71e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c99f71e))
- **TransformedTool final hooks** -- rename/hide wrappers forward timeout,
  exact final catalog, MRTR resume, and `call_final` instead of promoting
  legacy `call()`. ([`29c4fb9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/29c4fb9))
- **HTTP proxy listen** -- handshake and SSE wait no longer hold the route
  mutex. ([`619d621`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/619d621), [`360c225`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/360c225))
- **Nested era dispatch / exact-2024 list cursors / SSE opener bind /
  hidden-arg defaults / completion mount transfer** -- remaining dual-era
  product holes closed after v0.6.0. ([`9208fb5`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9208fb5), [`bc7cdf3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/bc7cdf3), [`879eead`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/879eead), [`f4a21c3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f4a21c3), [`d5e184b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d5e184b))

**Exact changes:** [v0.6.0...v0.7.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.6.0...v0.7.0)

---

## [v0.6.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.6.0) -- 2026-08-18 (GitHub Release)

Maintenance release: latest crates.io library pins, current dated nightly, and
a pre-1.0 minor bump. Workspace crates move to 0.6.0. This does **not** claim
aggregate MCP 2026-07-28 conformance, FND-01 freeze, or GATE-ALL-MCP-READY.

### Toolchain

- **Dated nightly** -- `rust-toolchain.toml` moves from `nightly-2026-07-11`
  / rustc 1.99.0-nightly to `nightly-2026-08-19` / rustc 1.100.0-nightly.
  Workspace `rust-version` is `1.100`. The last FND-01 evidence snapshot still
  records the previous nightly until that harness is re-attested.

### Dependencies

- **asupersync** `=0.4.5` → `=0.4.8` -- latest crates.io patch on the v0.4.3
  public compatibility floor (timer/cancel, HTTP/1 RFC OWS, ambient `Cx` guard
  teardown). No public item was removed or renamed.
- **redis** (optional `redis-tasks` only) `=1.4.1` → `=1.6.0` -- additive
  streams/cluster/sentinel fixes. Redis remains absent from the default graph.
- All other direct exact pins were already at latest stable (notify 9 / argon2
  0.6 remain RC-only and were not taken).

**Exact changes:** [v0.5.0...v0.6.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.5.0...v0.6.0)

---

## [v0.5.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.5.0) -- 2026-08-18 (GitHub Release)

Feature release (pre-1.0 minor bump) of the dual-era `as_proxy` gateway.
Workspace crates move to 0.5.0. This does **not** claim aggregate MCP
2026-07-28 conformance, FND-01 freeze, or GATE-ALL-MCP-READY.

### Proxy gateway

- **Completions advertise/omit** -- `as_proxy` advertises `completions` only
  when the proxied upstream's initialize payload includes that member (exact
  2024) or discovery reports a final completion handler (modern). Public
  `completion_handler` / `legacy_completion_handler` /
  `legacy_resource_template_completion_handler` builders now set the same
  capability. Prefixed catalog install binds completion handlers only after
  the target actually registers. ([`23190f9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/23190f9), [`8feeedf`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8feeedf))
- **on_duplicate / strict input / list page / session state** -- colliding
  catalog members skip one component and keep the rest; gateway
  `strict` input is honored on proxied FinalTools; list page size and
  session-state bags are proven over HTTP, WebSocket, and stdio. ([`252090e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/252090e), [`c07d870`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c07d870), [`7f138fc`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7f138fc))
- **Compose, request timeout, includeTags** -- `as_proxy` compose-from-prompt,
  gateway `request_timeout` via `hold_echo`, and includeTags filtering are
  live. Nested `isError` tool text is preserved through the proxy. ([`3e9fb00`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3e9fb00), [`369a5d0`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/369a5d0))
- **Exact-2024 completion progressToken** -- stdio completion forwards stamp
  the request `progressToken`. Panic sanitization on the gateway is covered
  by e2e. ([`2511b76`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2511b76), [`1613bfa`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1613bfa))

### Release packaging

- First GitHub Release to include a Windows `x86_64-pc-windows-msvc` CLI
  archive (`fastmcp-windows-amd64.zip`) alongside the existing Linux and
  macOS `tar.xz` assets. Native Windows build hosts were offline; the
  Windows binary is produced with `cargo-xwin` on the Linux builder.

**Exact changes:** [v0.4.0...v0.5.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.4.0...v0.5.0)

---

## [v0.4.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.4.0) -- 2026-08-17 (GitHub Release)

Breaking release (pre-1.0 minor bump): `Legacy2024EnvelopeError` gains a new
public `Method` variant, which breaks exhaustive matchers downstream. All
workspace crates move to 0.4.0. This release covers work landed since the
v0.3.2 release on 2026-06-18.

### MCP 2026-07-28 support (in progress)

MCP 2026-07-28 support is under implementation and remains unverified.  
Aggregate MCP 2026-07-28 support is not claimed by FND-01.

- **FND-01 foundation work (in progress)** — preparing authoritative protocol/SDK/toolchain evidence, core crypto/URI pins, and integration-surface dependency policy for final attestation. Supported compiler: `nightly-2026-07-11` / rustc 1.99.0-nightly (`rust-version = "1.99"`). JWT (`jsonwebtoken`) and Redis are absent from the current workspace dependency graph; Redis Tasks and enterprise auth remain later packages.

### Protocol and Runtime Maintenance

- **JSON-RPC error taxonomy correction for unknown legacy methods (breaking)** -- A structurally valid JSON-RPC request naming a method outside the exact MCP 2024-11-05 inventory is now refused with `-32601` Method Not Found instead of `-32600` Invalid Request, matching the JSON-RPC 2.0 taxonomy (`-32600` remains reserved for envelope-structure failures). `Legacy2024EnvelopeError` gains a `Method` class, which is API-breaking for exhaustive matchers; this change is what makes v0.4.0 a breaking (pre-1.0 minor) version bump. ([`2a5ee3b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2a5ee3bf769f94b0b2fca33b0b699874ca8f833f))
- **Streamable HTTP survives malformed POST bodies** -- A well-framed HTTP POST whose body fails JSON-RPC decoding no longer strands the connection's single response slot: the receive path still surfaces the codec error so a server can answer with a correlated `-32700` response, but if the server declines and receives again (era admission skips malformed opening frames), the transport completes the abandoned exchange with `400 Bad Request` and keeps serving subsequent exchanges instead of terminating on a phantom `WouldBlock`.
- **Proxy gateways adopt upstream `Implementation` extras** -- `as_proxy` gateways propagate upstream implementation metadata and preserve upstream JSON-RPC error codes through the proxy boundary. ([`b1c4f59`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b1c4f59c7c9fa134e5a55b0ebdc36afa0b84f0e6))
- **MCP wire corrections** -- Correct tool-annotation field names and the lifecycle notification method name. ([`f8ec1e0`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f8ec1e0ab86501439fd437f52ce825da4641ed97))
- **Runtime upgrades** -- Adapt the workspace to later asupersync 0.3 releases and their context/deadline APIs. ([`a0f6a39`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a0f6a3948341efc60f969ee196e694c263f6acfb), [`6cebdde`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/6cebdde16664101393d5dc8bcae00171d903f384), [`5c6cd65`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5c6cd6585c0d5b36801993130fb578d43f351193))
- **Client dual request deadlines (breaking, in progress)** -- Replace the single client `timeout_ms` setting with `RequestTimeoutPolicy` (30-second idle and 120-second non-resettable absolute response-wait defaults, both starting after send commit). Replace `fastmcp test --timeout` with independent bounded `--idle-timeout` and `--absolute-timeout` options. Historical release entries below retain their original API names.
- **Observable client cleanup (breaking, in progress)** -- `Client::close` now requires `&mut self` and returns `McpResult<()>`; transport and subprocess cleanup failures are no longer silently discarded. After a successful connection, the `fastmcp test` runner reports explicit final cleanup as a distinct result; initialization-cleanup failures are also reported separately. It opts into an anchored Unix process group with owner-death signalling. Non-Unix subprocess testing fails before spawn pending Job Object/equivalent support. Drop remains best effort, group/session escape and hostile/global reapers remain outside the proof boundary, and this work is not FND-04 or aggregate protocol closure.
- **Development subprocess custody (in progress)** -- Unix `fastmcp dev` build/server groups now contain a signal-immune watchdog bound to a private owner-held control pipe. Normal shutdown, child-handle drop, and CLI owner death release the watchdog to perform bounded TERM-then-KILL cleanup without later signalling a remembered PGID. Host-fork descriptor copies, group/session escape, and non-Unix process-tree ownership remain unqualified.
- **Stdio and returning-runner hardening (in progress)** -- Unix primary-stdio receive uses a stop-aware readiness pump, and ordinary pipe/socket output uses serialized bounded nonblocking commits. Notification encode/lock/write failure is connection-fatal; shutdown hooks run only after dispatch-worker quiescence. `run_transport_returning*` now returns fatal receive/send/close failures and preserves simultaneous run-plus-close errors. Generic synchronous HTTP reads still cannot be preempted once blocked in the kernel, non-Unix stdio retains blocking boundaries, and no conformance claim follows from these source changes.

### Current Capability Boundaries

Current safety posture (2026-08-02): advisory
`ToolAnnotations.readOnlyHint` metadata is not an execution-safety boundary.
The old sessionful HTTP listener is private and unreachable. Public native HTTP
routing separates modern MCP 2026-07-28 admission from exact MCP 2024-11-05
lifecycle handling. Multi-client isolation, cancellation, and `await_cleanup`
remain partial rather than isolated end-to-end guarantees, and aggregate
MCP 2026-07-28 support remains unverified.

- **`dispatch_request_concurrent` API name retained without a lock-free guarantee** -- The public entry point exists, but the current implementation serializes through the same shared session mutex as ordinary dispatch. Historical lock-free and sub-microsecond snapshot claims are withdrawn. ([`d2fd587`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d2fd587e158b644b32e3b20a66416d6e155dced3))
- **Historical turnkey HTTP server (quarantined)** -- `run_http` / `run_http_with_cx` / `run_http_returning` were introduced with a sessionful listener. That listener is private and unreachable because it shared mutable legacy state across clients. Current public native HTTP routing separates modern MCP 2026-07-28 admission from exact MCP 2024-11-05 lifecycle handling; aggregate qualification remains unverified. ([`693bc06`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/693bc06f83ab6e579f1d8ea3167d4a5495b3e430))
- **OAuth/OIDC limits** -- CSPRNG-backed opaque-token draws and PKCE verification are not evidence of complete OAuth 2.0/2.1 or OIDC conformance. The current OIDC surface advertises no signing algorithms or JWKS endpoint and fails closed for ID-token issuance.

**Exact changes:** [v0.3.2...v0.4.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.3.2...v0.4.0)

---

## [v0.3.2](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.3.2) -- 2026-06-18 (GitHub Release)

- Restored source compatibility with published asupersync 0.3.4 and migrated tests to its wall-clock timeout API. ([`a6459f5`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a6459f51a2490c23af49f4bd4a3a4e059b962cfc), [`1a9bb92`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1a9bb92958e462ca56fa03201f0ae8fa8a3357d5))
- Bumped all workspace crates to 0.3.2. ([`9e3a443`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9e3a443a7c9b15b2a11c70cb4bd93ed80afe4e4c))

**Exact changes:** [v0.3.1...v0.3.2](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.3.1...v0.3.2)

## [v0.3.1](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.3.1) -- 2026-05-08 (GitHub Release)

- Corrected MCP configuration discovery across BSD and other Unix-family targets and treated an empty `XDG_CONFIG_HOME` as unset. ([`975f6bc`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/975f6bc2a40141578b4676b8c218c64f1226ee47), [`cf7bf68`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/cf7bf68e578eaccbd6712e9bfa09f7aee073d244), [`b9c4284`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b9c428479e95c03b8367ec1534a7832fc094bc50))
- Refreshed dependencies and bumped all workspace crates to 0.3.1. ([`c597ffb`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c597ffbb37c510be5df47b2928aa033c18375df8), [`d5c3e01`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d5c3e012ececb08ec0de32255a9b99fe2ff4d11b))

**Exact changes:** [v0.3.0...v0.3.1](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.3.0...v0.3.1)

## [v0.3.0](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.3.0) -- 2026-04-21 (GitHub Release)

- Moved the workspace to asupersync 0.3.0 and bumped all workspace crates to 0.3.0; the release commit records no source changes for that runtime update. ([`7f211e1`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7f211e1ae3cf2f21d6f6fcc7658c5fcf9d62d8ed), [`7a274a4`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7a274a4cbee14351ab7f947c1e6f454537910ebf))
- Fixed release CI dependencies and Windows-specific E2E/test portability before the version bump. ([`18b4b2d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/18b4b2d1ed5e07e9757fadd9a3201fee4f09b62a), [`72462ff`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/72462ffe7ce016bc7e2594ce15d8a4aa86eb4916), [`5896695`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/589669520aa2e5f9f19390eb93868d89a80f19cd))

**Exact changes:** [v0.2.1...v0.3.0](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.2.1...v0.3.0)

## [v0.2.1](https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.2.1) -- 2026-04-16 (GitHub Release)

- Added concurrent combinators and bounded HTTP acceptance, plus a read-only session-snapshot experiment that is now withdrawn. The sessionful HTTP listener is quarantined, and `dispatch_request_concurrent` currently provides no lock-free guarantee. ([`9a24313`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9a243130c0660e1465030d662d5494c43cd4ca88), [`402bc43`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/402bc43b7a2470abebef3ed2a04088f39feb7d53), [`d2fd587`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d2fd587e158b644b32e3b20a66416d6e155dced3))
- Added public direct request dispatch, request-scoped auth context, typed session state, resource-template validation, and middleware/resource handling refinements. ([`27f00a6`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/27f00a62c29c7bb68c4c5425b344f916d70c8663), [`5e9086c`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5e9086c94f74a3cd1e36c6aee391b0ac229769f1), [`36bcf82`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/36bcf826d925327b5cafc7485d99df4e3b2f481b))
- Fixed nested `block_on` I/O readiness and context installation, duplicate request-ID handling, task-state and quorum edge cases, and poisoned-lock diagnostics. ([`d26379f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d26379f8686e9a85487f2af49d551f29abf4702e), [`a3d0cb7`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a3d0cb73b7f68710d2002300fcad36fb2ce3ed80), [`1f265da`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1f265dae0c263eafce184fec9dc740404ea24a05), [`ade6f9d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ade6f9de7e0b6300725b8d8c0c6d92276aeaf9a0), [`7fa856a`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7fa856a27bb28a359a082df606d7616ae475bf65))
- Updated dependencies, licensing, and release automation and re-exported `ToolAnnotations` from `fastmcp-protocol`. ([`9c882fc`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9c882fc348084903506b776bca7ddba7bdc04360), [`35c685b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/35c685bdce89a8e3ffba6f0c660dce867678576a), [`c6e6e1c`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c6e6e1c6064fa5a22f9da858ed49e2963a194e33), [`99a66dc`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/99a66dcafd18a93ae7bfa3c8c4053ec83beaa2cc))

**Exact changes:** [v0.2.0...v0.2.1](https://github.com/Dicklesworthstone/fastmcp_rust/compare/v0.2.0...v0.2.1)

## [v0.2.0] -- 2026-02-15 (GitHub Release)

Second release. Major themes: comprehensive test coverage, crates.io publishing readiness, security hardening, and macro improvements. 344 commits from initial commit to this tag.

**Release notes:** <https://github.com/Dicklesworthstone/fastmcp_rust/releases/tag/v0.2.0>

### Crates Published

| Crate | Version |
|-------|---------|
| fastmcp-rust (facade) | 0.2.0 |
| fastmcp-core | 0.2.0 |
| fastmcp-derive | 0.2.0 |
| fastmcp-protocol | 0.2.0 |
| fastmcp-transport | 0.2.0 |
| fastmcp-server | 0.2.0 |
| fastmcp-client | 0.2.0 |
| fastmcp-console | 0.2.0 |
| fastmcp-cli | 0.2.0 |

### Test Coverage Campaign (2026-02-09 through 2026-02-15)

A massive test campaign added hundreds of unit and E2E tests across every crate, organized through the beads issue tracker. Key areas covered:

- **Server:** auth token extraction/verification, session lifecycle, handler dispatch, builder fluent API, middleware trait delegation, router registration/filtering/pagination/mount, task manager state transitions, proxy progress/catalog failures, docket cancellation/FIFO ordering, bidirectional request sender cancellation, OAuth revocation/expired validation/redirect state. ([`d0b88c1`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d0b88c1b07bed253ac6b58fddd525aaf315679ef), [`7d389f8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7d389f8bdc8bad6b4f691866cce19a3da4828c2e), [`d17dc5f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d17dc5f840079198b7f37c77732b88b6339dc837), [`7d32716`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7d3271669cf7455d2ba9fca9ff7227beb7807126), [`b6ba48e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b6ba48ec923d49af687365730459f1b4f0827ea4), [`40e0d64`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/40e0d649284b878c5a9e9211f7700753d7d72d41))
- **Transport:** codec, memory transport, Transport trait, SendPermit, TransportError, SSE event type/writer/reader, WebSocket frame edge cases, stdio CRLF handling. ([`4077f0d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4077f0d808beb8a44e03b20e9c4eccca6e7c12aa), [`15bb1f9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/15bb1f9c1850bf6808aa99f3aed25ef4ac88327d), [`31b188a`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/31b188a3ee7b746d54ee4b22a0e95723e1c3208f), [`a4a957c`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a4a957c0cf0810e4f0ccd49e234cf51b4757bbf3), [`347a8bd`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/347a8bd6b9e9577e636691eb0d102ce97955ea73))
- **Client:** session, builder, config, progress debug, IO detail preservation, capabilities, rich rendering branches. ([`a0d30d8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a0d30d858d4a8f0c31649b85253c0e5497fe79b2), [`177c341`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/177c34121646098f16601b81fb0611350ab4a61a), [`5e90f16`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5e90f16e2928159c28712fd90247ed60f232940e))
- **Protocol:** ToolAnnotations, Icon, Content factories, schema.rs validation. ([`caefc30`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/caefc302870f3ff6cdbe2958109bb96fdfa26244), [`1b6e04b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1b6e04b4658d76758be2417a52ab1228263318c3))
- **Core:** context helper types, error.rs and duration.rs edge cases, context sampling/elicitation and McpContext builders. ([`3d37595`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3d37595c6793548713f6a6ef5c8921a05c20f1ee), [`05f38cb`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/05f38cbd59377a7453df421c49961c6c1dfedeb3), [`2b98a19`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2b98a19c4e257497051f06898d496c6524a9ef27))
- **Console:** banner, diagnostics, status, config, tables, stats renderer, formatter, tracing levels, logging. ([`ef7cedd`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ef7cedd9a4e20feebde0b60dd95c4c3c6da17cd6), [`67314c8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/67314c82727acaf60e6df24647b24aecbf5e8f3a))
- **Macros:** helper function unit tests, macro expansion tests, trybuild compile-time tests. ([`25f0a9b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/25f0a9b57d17befb39793b76d803c158daa9b241), [`a8054233`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a8054233bab30c917f828607ec1447b71cbeca5e))
- **E2E suites:** transport (stdio NDJSON, SSE streaming, WebSocket, HTTP), CLI commands, client session management, task management, middleware integration, background tasks, auth flows (static, JWT, OAuth). ([`0d7451b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0d7451b9eb0503e09cf41e1ca84f4908082e2750), [`098059f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/098059f721bbba446637feade3317a0772ede23a), [`8e8855c`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8e8855c4e22a1c9df159e169e8263f0151435dcd), [`baf839b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/baf839be34200728233b6ae14acc259dee545528))

### Macro Enhancements

- **`#[tool]` annotations and version support** -- `#[tool(annotations(read_only = true, destructive = false), version = "1.0")]` syntax for rich tool metadata at the macro level. ([`4244ab8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4244ab8ec9ae58ed96fe4945fc3e2fc4ea3d2cb0))
- **`#[resource]` and `#[prompt]` version and tags** -- `#[resource(version = "2.0", tags = ["config"])]` and `#[prompt(tags = ["greeting"])]` support. ([`0f78298`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0f782988e6761e1a0a3d5ad190fcd3042f363f1e))
- **`Vec<ResourceContent>` return type in `#[resource]`** -- Resources can now return multiple content items. ([`f9f3f3e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f9f3f3ee64061763c6ad5b8359b76dce805aac3a))
- **Tool tags macro support** -- `#[tool(tags = ["math", "utility"])]` for tag-based tool filtering. ([`c4257d8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c4257d8e7fbb6085f91ea7196d0fc953c534856e))
- **E2E handler conversion to macros** -- Systematic refactoring of all manual `ToolHandler`/`ResourceHandler`/`PromptHandler` impls in tests to `#[tool]`/`#[resource]`/`#[prompt]` macros, validating real-world macro correctness. ([`4332672`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/43326722ce639abdec71b8bf1bc6027abfbf8b4a), [`dba5092`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/dba5092a7150c529c74aa274797622298ac7978a), [`58e2f6a`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/58e2f6a5ef3088d6438cf10bd7d52baf04b0f096), [`fcc3180`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fcc31800a645ab53dea3238cc0f55fa044c9fccc))

### Security

- **Redact access token values from Debug output** -- Prevents accidental credential leakage in logs. ([`5615ee4`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5615ee4f9e22563df41bbb45e21f5bf84fb6080a))
- **Historical token, PKCE, and parser hardening** -- Replaced placeholder opaque-token draws with a CSPRNG-backed source, replaced placeholder SHA-256/HMAC helpers, and hardened HTTP parsing. The associated OIDC signing/JWKS path has since been withdrawn, and these changes did not establish OAuth/OIDC profile conformance or current OIDC support. ([`df51b46`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/df51b46adbc4b2f3c30bf501b539edc1bd8fbeab))
- **Historical OIDC RS256/JWKS work (now withdrawn)** -- Earlier code attempted RS256/JWKS validation. The current source advertises no signing algorithms or JWKS endpoint and fails closed for ID-token issuance; this entry is provenance, not a current capability claim. ([`2fb19c6`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2fb19c61e1a678992cdc34c593e54103b093fbd4))

### Robustness and Bug Fixes

- **Harden TaskManager runtime startup and task scheduling** -- Prevent race conditions during task manager initialization. ([`c6ec853`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c6ec853df55345ff04fcae5ba97ea0f1a69705f7))
- **Pagination cursor overflow** -- Fix integer overflow when router list pagination cursors exceed bounds. ([`3ea17f8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3ea17f8f8ab9f7489c8589d9d95d49793d2deccf))
- **ClientBuilder retry overflow for `u32::MAX`** -- Prevent arithmetic overflow when max retries is set to `u32::MAX`. ([`225e4ec`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/225e4ec9d88686c25c7b8efeba617be5382c24b0))
- **Harden macros and stream queues from deep audit** -- Address edge cases found during code audit of macro expansion and stream queue implementations. ([`20ee715`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/20ee71504a977a3794f493b7284a7d985e181c28))
- **Poison-safe locks** -- OAuth stats, pending-request lock, and stream helper queues all recover gracefully from mutex poisoning instead of panicking. ([`20375f8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/20375f81de71120b0712074599749a7c76bdfe1d), [`2522c0b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2522c0bc0199dfd85d9f3005eeaea929183a2f32), [`074ce51`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/074ce51b0d138b39bb2efefca4dd5e519f19e14d))
- **Client `cx` cancellation in stdio retry loop** -- Honor cancellation during client reconnection attempts. ([`e7371b3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e7371b341926c7619ded6491265ca62019f073f7))
- **FIFO stream queues and invalid stream send rejection** -- Enforce ordering and reject malformed stream sends in transport layer. ([`3b7998e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3b7998e7b2d227f402d82677d43cd44f089b128d))
- **Propagate mutex poison errors in StreamableHttpTransport** -- Surface errors instead of silently dropping them. ([`5d4c2c3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5d4c2c3119238461e97c7878346767e08b4ab59c))
- **Pagination safety limits and infinite loop detection** -- Client `list` methods detect and break out of infinite pagination loops. ([`5077aca`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/5077aca66b3912e767237a4adf3c295fc3624dbc))
- **Resolve all clippy pedantic warnings** across the workspace. ([`f9cd3d8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f9cd3d833efa0e5730fbf987e1b42df0d076c3f0))
- **Remove UBS-critical `panic!` macros** in transport and middleware tests, replacing with `assert` + `let-else`. ([`d768948`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d768948892459c4d704fe49ece5b2207854b9b64))

### CI and Publishing

- **CI coverage job with lcov artifacts** -- Add code coverage collection and artifact upload to CI pipeline. ([`4abbbf8`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4abbbf8e3c08006f7f196b458a54f72d9586b154))
- **Tighten CI coverage gate and upload test trace artifacts** -- Coverage thresholds enforced in CI. ([`878bf3f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/878bf3ff836280554467cf9cf29d2679bbd4f918))
- **CI dependency setup hardening** -- Replace fragile Cargo.toml path rewriting with symlinks for sibling repo dependencies. ([`c3f3ad9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c3f3ad9a35f051a79fed569ea7a5ff3f24ff53d3))
- **Prepare all crates for crates.io publishing** -- Add required metadata, version specifications, module documentation, and README files across all workspace crates. ([`965dad9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/965dad971b42e2955db52797a6fe17ba7a935bcb))
- **Rename `fastmcp-macros` to `fastmcp-derive`** -- Align crate naming with Rust ecosystem conventions. ([`e50dbd1`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e50dbd1eecbd611f3f1fb57fc7932b61bb143f2e))
- **Rename facade crate to `fastmcp-rust`** -- Align published crate name with repository. ([`0a53d3c`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0a53d3c7376157af98d53a413a1955c3de74e9ce))
- **Switch asupersync and rich_rust to crates.io** -- Remove local path dependencies in favor of published versions. ([`2ab2c8d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2ab2c8d577675aae46a040fdb8dc89805a8b8607), [`9893f6d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9893f6d27cd686772e7e7d67a39ccad78796f239))

---

## Initial Development (v0.1.0 era) -- 2026-01-18 through 2026-01-28

The foundational development period established the initial FastMCP Rust framework. No tagged release was cut for this phase; the code was subsequently published as part of v0.2.0. Historical parity assessments from this period are provenance, not verified current support claims.

### Core Framework (2026-01-18)

- **Initial commit** -- Batteries-included MCP framework with cancel-correct async via asupersync, `#[tool]`/`#[resource]`/`#[prompt]` macros, budget-based timeouts, 4-valued `Outcome` type, structured concurrency with region-scoped tasks, and zero unsafe code. Workspace organized as `fastmcp-core`, `fastmcp-protocol`, `fastmcp-transport`, `fastmcp-server`, `fastmcp-client`, and `fastmcp-derive` crates. ([`fe916bf`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fe916bf4c40eb34ddcc1c497526f511a9fd56b25))

### Console and Terminal UI (2026-01-20 through 2026-01-21)

- **`fastmcp-console` crate** -- Rich terminal output via `rich_rust` integration. Startup banner shows server name, version, and capability counts on stderr (preserving JSON-RPC on stdout). Suppressible via `FASTMCP_NO_BANNER=1`. ([`62fe623`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/62fe623f3226d9fb4c13ba66d55b32b0d9a26fd5))
- **Table renderers and stats integration** -- `ResourceTableRenderer` with URI highlighting and tree view, stats renderer module, comprehensive table rendering for tools, resources, and prompts. ([`457ce8f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/457ce8fbfd952ad4243e39962218d5863f115958), [`e8d938b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e8d938b1565f51894d2606c5d19ab3b1c43da903), [`9e97040`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9e97040921c24fc1421991c11bb72bb32b472242))

### Server Architecture (2026-01-21 through 2026-01-25)

- **Client module and error boundaries** -- MCP client implementation with error boundary handling. ([`a4f8f06`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a4f8f0629ccbb55b5b3e4d1f5309fc541d06be7a))
- **Server builder and console logging** -- Fluent `ServerBuilder` API, refactored console logging subsystem. ([`991a8c3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/991a8c32c530396ab68208d2b0c0b31d9dc4612f))
- **Transport runners and doc alignment** -- Transport abstraction layer with runner implementations for stdio. ([`734945d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/734945d39d54a61c82a6a1cad4dab551a66a1fe0))
- **Budget cancellation semantics** -- Implement budget-based cancellation where exhausted budgets trigger graceful `Cancelled` outcomes rather than hard errors. ([`fa47763`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fa47763e630b85537c4e80aea4e67cb9c35721f0))
- **Auth, state management, middleware, and task systems** -- Server-side authentication, session state management, middleware pipeline, and background task infrastructure. ([`41c4104`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/41c4104643f0e8ab8e530e8e9e1ab63e4ac3ef03), [`244db06`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/244db06e02aa6b7c535b691deba3348b344d6d81))

### Transport Layer (2026-01-25 through 2026-01-27)

- **Enhanced codec and transport robustness** -- Strengthen NDJSON codec parsing, transport error handling, and connection lifecycle. ([`f5a9479`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f5a9479c6922c3bb8be41c243c43cd95a4a97bbe))
- **Historical HTTP transport prototype** -- Introduced HTTP parsing/framing and a sessionful listener; that listener is now quarantined and is not current public HTTP support. ([`286eed9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/286eed930723e7a3a4bc18a94e58cd3f6350734a))
- **WebSocket RFC 6455 compliance** -- Reject invalid frames, enforce mask requirement with CSPRNG mask keys, reject interleaved binary frames during fragmentation. ([`8103b30`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8103b30d9cc2500281dc7b44ab229dfa889e4982), [`ddeaf57`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ddeaf577ad9d0deb3c582b21b975849341f2b16c), [`825a9a0`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/825a9a0670407d93bd75819cfda60909474195e3))
- **SSE memory exhaustion prevention** -- Bounded line and event size limits for SSE streams. ([`4a86245`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/4a862455abb1914ad3e96cbf0af5c862c4b61e5c))

### Protocol Extensions (2026-01-27)

- **Sampling/createMessage protocol** -- Implement the MCP sampling request type for LLM completion capability. ([`2a296c9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2a296c93d92c97679deced913140cbb8e691bdc8))
- **Elicitation and Roots protocol methods** -- User input request capability and workspace roots listing. ([`1e3973a`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1e3973a35630c4b9ccaaa81dbbd7ada75a468ffa))
- **Completion messages and expanded elicitation types** -- Protocol support for auto-completion suggestions. ([`3114837`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/3114837096c597de02fda3629a9fac1ed03ac50c))
- **ToolAnnotations for MCP tool metadata** -- `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` annotations on tool definitions. ([`94d3c7b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/94d3c7b15cc6ad784a6cf680d93d7adeebdcf7af))
- **Icon infrastructure for component metadata** -- Icon type for visual component identification in MCP clients. ([`af5b567`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/af5b5675eee4680cfc4b523a46c0b509fd2b80e8))
- **`output_schema` field on Tool definition** -- Structured output schema for tool return types. ([`ad59248`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ad59248a03c7d4287b2c833ff635a5cd8b79b61c))
- **Version and tags metadata** -- Version strings and tag arrays on tools, resources, and prompts for component lifecycle and filtering. ([`c7b4fe0`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c7b4fe01cb000206afdb3c671e969f6ed3378d83), [`7ca0d59`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7ca0d59d7373d3dcbe87908b4ca651598fef5296))

### Server Features (2026-01-27)

- **Historical OAuth authorization-server prototype** -- Introduced authorization-code, opaque-token, revocation, client-registration, scope-validation, and PKCE-verification surfaces. Its initial placeholder cryptographic helpers were hardened later; neither change established OAuth 2.0/2.1 conformance or current production readiness. ([`ecc4b9d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ecc4b9dd086e33b4353bc2b79a976b3d5385f7a4), [`df51b46`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/df51b46adbc4b2f3c30bf501b539edc1bd8fbeab))
- **Historical OIDC integration prototype (quarantined)** -- Introduced provider-discovery and claims surfaces, but current source advertises no signing algorithms/JWKS and fails closed for ID-token issuance. JWKS fetch/cache and ID-token validation are not current supported capabilities. ([`ecc4b9d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ecc4b9dd086e33b4353bc2b79a976b3d5385f7a4))
- **Historical bidirectional MCP building blocks** -- Introduced `BidirectionalSenders` and capability queries for sampling, elicitation, and roots. Current split response routing is limited to the primary stdio path; custom/SSE/WebSocket paths remain sequential and public HTTP is fail-closed, so aggregate full-duplex support is not claimed. ([`ecc4b9d`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ecc4b9dd086e33b4353bc2b79a976b3d5385f7a4))
- **Docket distributed task queue** -- Background job processing with `DocketClient`, worker pool, `DocketBackend` trait, memory backend (with Redis stub). Task lifecycle: submit, claim, execute, retry with backoff. ([`154136b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/154136bd2c5bc3ea11596bba521b59c540c8ca38))
- **Middleware pipeline** -- Response caching with LRU eviction, token-bucket rate limiting, tool transformation pipeline, SSE event store with TTL for resumability. ([`e6801d9`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/e6801d9dfa1691b08847961931d0497cb335a115))
- **Providers module** -- Filesystem resource provider and auth/caching infrastructure refactoring. ([`aaa9845`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/aaa98456aea44c88ca8cb8ec45d049217123e9af))
- **Tag-based filtering** -- Filter tools, resources, and prompts by tags in list requests. ([`56497ce`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/56497ced6875da2c48f0d0974482ce11385660d9))
- **Dynamic enable/disable** -- Per-session visibility control for tools, resources, and prompts. ([`1309d4e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/1309d4edc10969f89c4083c2dfc5c7b39fae22d9))
- **Strict input validation** -- Optional `strict_input_validation` setting for schema enforcement. ([`2536c29`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/2536c29807e41c16b2c1a6895fd2bd7b858dc1fd))
- **Cross-component access and server composition** -- Enable servers to reference each other's tools, resources, and prompts for compositional architectures. ([`b19bdd2`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b19bdd25d308254e6b61a05e49918ce37bc9a430))
- **Error masking and server builder improvements** -- Core error type improvements and builder pattern refinements. ([`f698b93`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/f698b931239678fae7f6cb8b86b0a9b9873cd696))

### Client Features (2026-01-27 through 2026-01-28)

- **MCP configuration file support** -- Client-side server registry loaded from configuration files, supporting named server definitions. ([`36fe087`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/36fe08784cdec5b0fef8167af284100dfa810809))
- **Capabilities access from McpContext** -- Handlers can query server and client capabilities at runtime. ([`940ae19`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/940ae19eefcb2f81440c7f4dfb3ba6d85097b639))
- **Resource cleanup and request ID validation** -- Client properly cleans up resources on disconnect and validates request IDs. ([`8b583fb`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/8b583fb6307609c42f524259ce5419e3da629357))

### CLI (2026-01-27 through 2026-01-28)

- **`fastmcp-cli` crate** -- Command-line tool for MCP server development and management. ([`b71c2d3`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b71c2d38882a85f139f5c89b0d1f45a82e9aa41b))
- **`list` and `test` commands** -- Introspect server tools/resources/prompts and run test suites. ([`dfb8a0e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/dfb8a0e3f5c01e5476859c04388cb626b6c0c3f9))
- **`dev` command with hot reloading** -- Watch for source changes and restart the server automatically. ([`92aefba`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/92aefbac6a04d930876dac4f66b8282aa8f372ee))
- **`tasks` command** -- Background task management via CLI. ([`c669f1b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/c669f1b2ad2dc9220daa53a42903249e00735f72))
- **Install commands with shared config helpers** -- CLI install subcommands with common configuration management. ([`142f583`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/142f583a02164c2dcf67d1bcc63b2418537b8b2d))

### Performance (2026-01-27)

- **`Cow<'static, str>` for JSON-RPC version field** -- Avoid allocating the constant `"2.0"` string on every message. ([`9c3fb79`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9c3fb7929bb36ac34f08d32ae7982af5a7b021c5))
- **Deferred buffer compaction in codec** -- Reduce unnecessary memory copies in the NDJSON codec. ([`7093766`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7093766c3c7ce22a84e72a377df7fd801358827a))
- **Pre-sort resource template keys by specificity** -- Improve resource routing lookup performance. ([`7a40f56`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/7a40f56e8f3df70971f7df739465a7b7264feb4b))
- **Optimize schema validation algorithms** -- Reduce validation overhead for JSON schema checks. ([`d9ac701`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/d9ac701412ea839c02eb899b78f45d69ddca5260))

### Hardening (2026-01-27)

- **Graceful lock recovery** -- Replace `panic!` on mutex poisoning with graceful recovery in server and router. ([`fc5eb8f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/fc5eb8fbe490270928b66ab5aa6505bf6758ed38))
- **Fail-safe URI template fallback** -- Router falls back gracefully instead of panicking on invalid URI templates. ([`9db1215`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/9db121531bc42aa0ade88f7f06f42186b1645b90))
- **Client timeout propagation** -- `Client::from_parts` correctly passes `timeout_ms`. ([`67366d5`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/67366d553f56bf9b56c76489f86fb1155be04f88))

### Testing Infrastructure (2026-01-28)

- **Testing module** -- `McpContext::for_testing()`, `TestServer`, `TestClient` constructors for unit testing handlers without a running server. ([`51459a5`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/51459a5de7cfd016e79a1fb599be65934f035a4f))
- **Comprehensive E2E test suites** -- End-to-end tests for all transport types, CLI commands, task management, middleware, and protocol workflows. ([`0d7451b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/0d7451b9eb0503e09cf41e1ca84f4908082e2750), [`b67cb49`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/b67cb490dcb228f042b3ed759d0b2820e2fc650a), [`098059f`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/098059f721bbba446637feade3317a0772ede23a))

### Documentation and Licensing

- **Historical feature-parity assessment** -- Contemporary project documents estimated parity with Python FastMCP v2.14.4 at ~90-95% and later recorded 100%. Those estimates were not a protocol-conformance attestation and are not a current aggregate-support claim. ([`408b50e`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/408b50e762851c3e04fd3dda0979dadfc22195c9), [`a075688`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/a0756881d864d952d1d725880816b3e9797e76dd))
- **MIT License** with attribution to original FastMCP Python library. ([`812269b`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/812269b51b7972689d2fdaed691d3a5512e35d8c), [`ca4964a`](https://github.com/Dicklesworthstone/fastmcp_rust/commit/ca4964ae161b59fe53949194fe91444af4e68b1f))
