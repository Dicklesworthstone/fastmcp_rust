# Dependency Upgrade Log

**Date:** 2026-12-15 | **Project:** fastmcp_rust | **Language:** Rust

## 2026-12-14/15 `rust-minor` patch bumps (`chrono`, `getrandom`, `trybuild`)

Commit `fbf41198` (`63518e93`) merged three exact-pin patch updates in root
`Cargo.toml` and `Cargo.lock`:

- **`chrono = "=0.4.46"`** (replaces `=0.4.45`; checksum
  `5431821880927e54cba8ee9780c01a498b96e7ae3e8fc9916bdd85c073c1e8cb`).
- **`getrandom = "=0.4.4"`** (replaces `=0.4.3`; checksum
  `5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f`).
  Baselined as `dependency.getrandom` in
  `tools/xtask/tests/fnd_01_declaration_drift.rs` (against `Cargo.toml` blob
  `ec7b30fd52233e51d60e211c59214c15e341aeb1` and `rust-toolchain.toml` blob
  `b3534cdf9afa71f52a52df6b879dce35fc432367`) without altering frozen FND-01
  evidence or weakening any planted negative arm.
- **`trybuild = "=1.0.127"`** (replaces `=1.0.126`; checksum
  `4cffd62fb9c4de6cf29d1245b175a02a0e758731e63dec0eaaf25c5ad78fe259`).

## 2026-12-09 dependency refresh and `serde_json` 1.0.157 migration

Direct registry pins were audited against crates.io `max_stable_version` on the
pinned `nightly-2026-12-02` toolchain (`rustc 1.102.0-nightly (852931e6d 2026-12-01)`):

- **`serde = "=1.0.230"`** (replaces yanked `=1.0.229`; clears all 3 yanked
  warnings across `serde` checksum
  `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9`,
  `serde_core` checksum
  `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28`, and
  `serde_derive` checksum
  `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e`).
- **`serde_json = "=1.0.157"`** (replaces `=1.0.154`; checksum
  `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`). Resolves
  all three `serde_json` advisories (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`,
  `RUSTSEC-2026-0659`) and stays inside the existing `dependency.serde_json`
  FND-01 drift baseline without introducing any new drift entry. Because
  `serde_json` 1.0.157 moved `Number::from_string_unchecked` out of the public
  API (`serde_json::number` is crate-private), `JsonInteger` in
  `crates/fastmcp-protocol/src/common_types.rs` now stores validated
  `Box<serde_json::value::RawValue>` (matching `ExactNonNegativeJsonNumber`) to
  preserve exact source lexemes (`-326e2`, `-2147483648e0`) verbatim across
  `FromStr`, `as_str()`, `Display`, and `Serialize`, while `Value::Number`
  call sites across `fastmcp-protocol`, `fastmcp-transport`, `fastmcp-client`,
  `fastmcp-rust`, and `fastmcp-cli` were migrated to public
  `str::parse::<serde_json::Number>()` (commits `2e73a35d` and `0abfda15`).
- **`console = "=0.16.8"`** (replaces `=0.16.7`; checksum
  `dd750a4de70c5061be919fd94fc5a79d6edb134ca5c1b18e0826c8de9e4f72f3`).
- **`getrandom = "=0.4.3"`** was intentionally **held** (vs `0.4.4`):
  `ROOT-GETRANDOM` is FND-01 policy-bound (not in `KNOWN_DRIFTS`) with zero
  advisories, matching the v0.12/v0.13/v0.14 retention precedent.
- **`asupersync = "=0.7.0"`**, **`url = "=2.5.9"`**, **`notify = "=9.0.0"`**,
  **`sha2 = "=0.11.3"`**, **`trybuild = "=1.0.126"`**, and all other direct
  exact pins remain current.

Compatible transitive lockfile updates (`cargo update`):

- Root `Cargo.lock` (22 crates): `android_system_properties` 0.1.7, `anstream`
  1.0.1, `anstyle` 1.0.15, `anstyle-parse` 1.0.1, `anstyle-query` 1.1.6,
  `anstyle-wincon` 3.0.12, `bincode-next` 3.2.1, `bincode_derive-next` 3.2.1,
  `block-buffer` 0.12.2, `cc` 1.13.0, `colorchoice` 1.0.6, `ctutils` 0.4.9,
  `find-msvc-tools` 0.1.17, `futures-lite` 2.7.0, `hybrid-array` 0.4.16,
  `memchr` 2.8.4, `os_pipe` 1.2.4, `polling` 3.12.0, `rustls` 0.23.48,
  `schannel` 0.1.31, `signal-hook-registry` 1.4.9, `unicode-segmentation`
  1.14.0.
- `consumer-closure-probe/Cargo.lock` (37 crates): synced with the refreshed
  workspace pins, `serde 1.0.230`, `serde_json 1.0.157`, `windows-sys 0.101.0`,
  `windows-link 0.101.0`, and compatible transitives.

Security audit (`cargo audit` against `0abfda15`):

- Vulnerabilities reduced from **4 to 1**: all three `serde_json` advisories
  (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) are cleared.
  The sole remaining vulnerability is upstream `RUSTSEC-2026-0620`
  (`curve25519-dalek` 4.1.3 via `asupersync =0.7.0` -> `nkeys` ->
  `ed25519-dalek`; fix `>=5.1.0`), which stays owned by `asupersync`.
- Yanked warnings reduced from **3 to 0** (`serde`/`serde_core`/`serde_derive`
  1.0.229 replaced by 1.0.230). Four pre-existing unmaintained warnings remain
  (`bincode`, `chrono`, `unsafe-libyaml`, `yaml-rust`).

Validation against `0abfda15` on `nightly-2026-12-02` (RCH offloaded except
std-only fence):

- `banned_dependency_fence`: **8/8 passed** against the refreshed `Cargo.lock`.
- `cargo check --locked --workspace --all-targets --all-features`: **passed**
  (0 errors, 0 warnings).
- `cargo check --locked --workspace --all-targets --no-default-features`:
  **passed** (0 errors, 0 warnings).
- `cargo check --locked --manifest-path consumer-closure-probe/Cargo.toml --all-targets`:
  **passed** (0 errors, 0 warnings).
- `cargo test --locked -p fastmcp-xtask --tests`: **all passed** (153 unit +
  `fnd_01_declaration_drift`, `fnd_02_a/b/i`, `optional_dependency_usage` 4/4,
  `readme_mechanical_claims` 32/32, `rel_071` 2/2,
  `transfer_excluded_compile_time_reads` 2/2).
- Crate unit suites (`--locked --lib`): `fastmcp-core` **639/639**,
  `fastmcp-protocol` **849/849**, `fastmcp-console` **357/357**,
  `fastmcp-derive` **64/64**, `fastmcp-transport` **722/722**.
- Targeted `serde_json 1.0.157` lexeme/number regressions: `fastmcp-client`
  `executor_progress_*` **5/5**, `fastmcp-cli`
  `modern_inspect_retains_number_lexemes_in_open_fields_and_resource_size`
  **1/1**.
- Facade integration suites (`-p fastmcp-rust --features testing`):
  `prt_01_integration` **4/4**, `prt_02_integration` **4/4**,
  `public_reexport_closure` **12/12**, `readme_examples` **13/13**,
  `sch_02_a` **2/2**.
- Not executed in this pass: exhaustive full-workspace `fastmcp-server` /
  `fastmcp-client` integration matrices, `trybuild` UI suite, or live official
  `@modelcontextprotocol/conformance` runs.

## 2026-12-02 nightly pin and registry patches

The supported compiler is now the channel manifest dated 2026-12-02:
`rustc 1.102.0-nightly (852931e6d 2026-12-01)`, commit
`852931e6d0b2fc1b2f3f353f1f004b77cc02409f`, host `aarch64-apple-darwin`,
LLVM 23.1.6. `rust-toolchain.toml` pins `nightly-2026-12-02` with the same
minimal profile, rustfmt, clippy, and the five existing targets. Workspace
`rust-version` stays `"1.100"`; that field is Cargo's lower bound, and
`CURRENT_ORDINARY_RUST_VERSION` stays equal to it. Historical measurement
rows, CHANGELOG entries, the FND-01 evidence policy (still
`nightly-2026-07-11`), and `.github/workflows/` were not rewritten.
`SUPERSEDED_CAMPAIGN_TOOLCHAINS` stays `nightly-2026-07-11` and
`nightly-2026-08-20`.

Direct registry pins were compared with crates.io `max_stable_version`.
`sha2` 0.11.3 (2026-11-30, MSRV 1.88, checksum
`820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c`) replaces
`=0.11.1`. 0.11.2 is yanked. 0.11.3 is backend fixes only (big-endian
aarch64 SHA-2/SHA-3, an explicit aarch64-sha2 compile error, and riscv zknh
unrolling). Default features stay off. `trybuild` 1.0.126 (2026-11-30, MSRV
1.88, checksum `d932f611d53bd71afb08d2776f4cc9cac7903aabe5263a3dded47198f6a84194`)
replaces `=1.0.125`. Its optional `diff` feature stays off. The trybuild UI
suite was not executed in this pass.

`url` is pinned at `=2.5.9` since `1fd4b6c4` (2026-11-23, "fix(deps): use the patched URL parser on the 0.12 runtime"; default features off, `std` explicit). That intentional patch bump over the frozen FND-01 `=2.5.8` declaration is baselined as `dependency.url` in `tools/xtask/tests/fnd_01_declaration_drift.rs` without altering frozen FND-01 evidence or weakening any planted negative arm (`RH-1`).

`notify` is already `=9.0.0` from `ef5de31d`. Its lock edge has no `tokio`
dependency; the optional tokio feature is not enabled. The CLI watcher passes
`Config` by value into `RecommendedWatcher::new` and uses `Watcher::watch`.
`serde_yaml` `0.9.34+deprecated` and `toml` `1.2.3+spec-1.1.0` are metadata
labels, not newer semver. Every other exact direct pin was already at its
max stable release, including `asupersync =0.7.0`. Evidence-probe manifests
were left alone. `serde_yml` was not substituted for `serde_yaml`.

`cargo update` then moved only compatible transitive packages:
`allocator-api2` 0.2.22, `anyhow` 1.0.105, `cc` 1.12.0, `crc32fast` 1.5.6,
`find-msvc-tools` 0.1.16, `fs-set-times` 0.20.4, `io-extras` 0.19.1,
`io-lifetimes` 3.0.2, `ipnet` 2.12.3, `litrs` 1.1.0, `lru` 0.19.2,
`plist` 1.10.5, `sysinfo` 0.40.5, `toml_edit` 0.25.21, `windows-sys` 0.101.0
(replacing 0.59 and 0.60), `winx` 0.36.5, `zerocopy` 0.8.66,
`zerocopy-derive` 0.8.66, and `zlib-rs` 0.6.9. Workspace `tokio` stays
1.54.1, and its only lock reverse dependency is still `wasm-bindgen-futures`.

Validation on this machine: `rustc +nightly-2026-12-02 -vV` reports
`1.102.0-nightly (852931e6d 2026-12-01)`. The std-only
`banned_dependency_fence` tests, compiled with that rustc and run against the
updated lock, passed 8/8, including the live lock admission. `cargo check -p
fastmcp-core --locked --offline` with that toolchain's cargo and rustc finished
in 43.70s and checked `sha2 v0.11.3`. RCH did not admit the check: workers
still preflight `nightly-2026-12-02` as missing even after
`rch workers sync-toolchain vmi1153651` reported an install, and several
workers are under the 21 GiB disk-headroom floor. An offline
`cargo check -p fastmcp-cli` then failed only because `fs-set-times` 0.20.4
was not in the local registry cache. The same check with network allowed
finished in 5.59s after a one-line repair in
`crates/fastmcp-protocol/src/schema.rs`: `validate_schema_dialect_checks`
had left its work-limit closure unclosed, which was already on `a99731ba`
and is unrelated to `sha2` or `trybuild`. No workspace test suite, trybuild
UI run, or DSR qualification is claimed. The new rustfmt would reformat
existing sources; that sweep was not applied.

`cargo audit` 0.22.0 against this lock reported one vulnerability,
RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 via `asupersync` → `nkeys` →
`ed25519-dalek`; fix is `>=5.1.0`). This refresh does not take it:
`asupersync` stays `=0.7.0` and owns that edge. Four allowed unmaintained
warnings were already present (`bincode`, `chrono`, `unsafe-libyaml`,
`yaml-rust`). `sha2` 0.11.3 and `trybuild` 1.0.126 added no advisory.

## 2026-11-29 asupersync 0.7 adoption

The workspace selects registry `asupersync =0.7.0`, matching the runtime
version adopted by FrankenGraphDB. Runtime defaults are disabled; the required
host capabilities are explicit: `proc-macros`, `runtime-core`, `native-runtime`,
`process`, and `service-protocols`. Transport and client manifests retain their
TLS selections. FastMCP does not enable `nightly-outcome-try`; the workspace's
dated nightly and supported compiler floor are unchanged.

Cargo regenerated both workspace and isolated consumer-probe lockfiles. The
runtime, macros and three Franken support crates move to 0.7.0, `sysinfo` moves
to 0.40.4, and `portable-atomic` 1.15.0 is added. The probe also resolves the
release's newer minimums for `cc`, `form_urlencoded`, `pin-project` and its
internal macro, `pin-project-lite`, `toml_edit`, `url`, and both `zerocopy`
packages. The release archive is bound to checksum
`dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2`;
its source revision is `d6364ac476b51b5dea9abeb10d7897d96ac8fba3`.

The November 22 Tokio explanation below is superseded: the optional benchmark
adapter is not a new production dependency introduced by 0.7. The existing
forbidden-dependency checks and reviewed WASM-only exception are unchanged.
Applications exchanging a `Cx` with FastMCP must align runtime version and
package source. A host consuming the Git-pinned runtime through FrankenGraphDB
must patch registry resolution to that same revision; equal version numbers
alone do not merge registry and Git package identities.

FND-04 now exercises an admitted caller task's cancellation separately from
physical blocking-worker retirement. The caller-release deadline stays below
two seconds. After cancellation the test proves that the worker, its result,
and its region drain obligation remain owned until explicit worker release;
it then verifies capture retirement and pool reuse. Existing filesystem
operations that require physical retirement retain their full-drain contract.

The source prerequisite probe recognizes the runtime's public stdin/stdout
re-exports without treating API presence as I/O qualification. The release
still uses blocking reads and private fallback threads. P3 and B12/B13 remain
unqualified; this change does not close FND-04 or the wider transport gates.

Validation: both lockfiles were generated by Cargo (the probe used its cached
registry metadata after an online TLS failure). `cargo fmt --all -- --check`
passes with the pinned `nightly-2026-08-25`. The unchanged, standard-library-only
`banned_dependency_fence.rs` was compiled directly with that toolchain's
`rustc --test`; all eight tests pass against the live lock and policy, including
the planted dependency-shape and malformed-policy controls. `git diff --check`
also passes.

Executable runtime validation remains blocked in this environment. Two B10
test builds ended with SIGKILL while compiling `asupersync`, including a retry
with one compiler thread, one Cargo job, no debug information, and 256 codegen
units. A lower-memory `cargo check` attempt was also killed in `zerocopy`
before reaching FastMCP. No runtime test pass, full compile pass, RCH/DSR
qualification, or closure of the existing conformance gates is claimed.
Historical receipts are unchanged.

## 2026-11-22 upgrade run (v0.14.0 release)

Audited all exact direct registry pins in `Cargo.toml` and member manifests against the crates.io
index and refreshed transitive lockfile entries while preserving the FND-01 declaration ratchet
(`tools/xtask/tests/fnd_01_declaration_drift.rs`) and banned-dependency fence
(`crates/fastmcp/tests/banned_dependency_fence.rs`).

| Dependency | Previous | Updated | Status |
|---|---|---|---|
| `rich_rust` | `=0.2.3` | `=0.2.4` | Moved. Latest compatible release; clears upstream syntax-highlighting advisories |
| `clap` | `=4.6.7` | `=4.6.9` | Moved. Not policy-bound |
| `regex` | `=1.13.1` | `=1.13.2` | Moved. Not policy-bound |
| `toml` | `=1.2.1` | `=1.2.2` | Moved. Not policy-bound |
| `zeroize` | `=1.9.1` | `=1.9.2` | Moved. Policy-bound (`dependency.zeroize`), already in `KNOWN_DRIFTS` |
| `asupersync` | `=0.6.2` | `=0.6.2` | Held: `0.7.0` introduces an optional direct `tokio` edge that violates `banned_dependency_fence` and changes the `Cx` API boundary shared across sibling crates |
| `url` | `=2.5.8` | `=2.5.8` | Held: policy-bound (`dependency.url`, not in `KNOWN_DRIFTS`); no security advisory |
| `notify` | `=8.2.2` | `=8.2.2` | Held: `9.0.0` adds an optional `tokio` dependency forbidden by `banned_dependency_fence` |
| `trybuild` | `=1.0.122` | `=1.0.122` | Held: `1.0.125` breaks the synthetic `features.json` harness in `trybuild_tests` |
| lockfile | — | — | `cargo update` refreshed 84 transitive packages (`ctutils 0.4.8`, `pulldown-cmark 0.13.6`, `rustls 0.23.46`, `rustls-webpki 0.103.17`, `webpki-roots 1.0.12`, `tokio 1.54.1`, `fancy-regex 0.20.2`, `lru 0.19.1`, `libc 0.2.191`, etc.) |

Security audit (`cargo audit`): **9 vulnerabilities + 1 unsound warning → 0 vulnerabilities, 0 unsound warnings** (4 pre-existing upstream unmaintained warnings remain: `bincode 1.3.3` and `yaml-rust 0.4.5` via `syntect`, `chrono 0.4.45`, and `unsafe-libyaml 0.2.11` via `serde_yaml`).

## 2026-11-20 FND-01 declaration-ratchet disposition for `serde_json =1.0.154` and `zeroize =1.9.1` (`bd-oi73c`)

After the v0.13.0 currency sweep, two FND-01 policy-bound root pins advanced in `Cargo.toml`
(blob `a4e631904721ba69c1b5c073f7db83a127635ebf`):

| Dependency | FND-01 Policy Pin | Current Workspace Pin | Disposition |
|---|---|---|---|
| `serde_json` | `=1.0.151` | `=1.0.154` | Kept at `=1.0.154` (required by `bd-5kreb` in `crates/fastmcp-protocol/src/common_types.rs:4083` for negative-zero `-0` preservation; reverting to `1.0.151` breaks protocol number handling) |
| `zeroize` | `=1.9.0` | `=1.9.1` | Kept at `=1.9.1` (current stable security/memory-zeroization patch release, already active across the lockfile and `argon2`/`fastmcp-protocol` consumers) |

Under explicit user disposition (RULE 0, 2026-11-20) to resolve `bd-oi73c` without regressing
`bd-5kreb` or weakening FND-01's two-way declaration ratchet (`RH-1`), `dependency.serde_json`
and `dependency.zeroize` are recorded in `KNOWN_DRIFTS` in
`tools/xtask/tests/fnd_01_declaration_drift.rs` against exact `Cargo.toml` blob
`a4e631904721ba69c1b5c073f7db83a127635ebf`. The frozen `evidence/fnd-01/` snapshot is NOT
rewritten (full FND-01 re-attestation remains tracked on `bd-dmnn6` / `bd-3zzrz`), and all three
two-way planted negative arms (fresh drift detection, repair detection, and toolchain-input
detection) remain strictly enforced.

## 2026-11-09 asupersync =0.5.0 -> =0.6.2

Dependabot's f0264c96 moved asupersync to 0.6.2, asupersync-macros to 0.6.0
and franken-decision, franken-evidence and franken-kernel to 0.6.0. frankenterm
moved to asupersync 0.6.2 as well and hands its `Cx` to fastmcp (its MCP server
and client). A `Cx` of one asupersync version is not a `Cx` of another, so the
two have to agree. asupersync 0.6.0 removed or renamed no public item; its
changelog lists six breaks (new fields and enum variants, generic child
regions, lost auto traits), and none of them reaches fastmcp: every workspace
target compiles unchanged. The README consumer pins now say `=0.6.2`.

The bump makes asupersync's futures larger, so pedantic Clippy reports more
`clippy::large_futures` sites; the typical HTTP-auth RPC future grows from
22,504 to 31,464 bytes. Strict Clippy (`-D warnings`) on the pinned nightly
also denied four deprecated `fetch_update` calls (now `try_update`), two
hand-written range checks, one `is_none_or` in fastmcp-core and three
`Duration` constants spelled in seconds in fastmcp-protocol; those are fixed.
Strict Clippy is still not green: the workspace keeps the bump's extra
`large_futures` sites and lints that predate it, such as the wildcard parent
import in `restore/recovery.rs`, which its tests reach through.

FND-01 binds `dependency.asupersync` in its policy (at `=0.3.9`), and that key
is already a baselined drift in `KNOWN_DRIFTS`, so the declaration ratchet
accepts the new value without a policy change.

## Current upgrade run (v0.13.0 release)

A currency sweep of the 30 exact direct registry pins in the root manifest and
the nine in member manifests against the crates.io API found six behind latest
stable. Four moved and two are held by the FND-01 dependency policy. `asupersync =0.5.0` and
`rich_rust =0.2.3` are constellation pins and were the latest published
versions at the sweep (asupersync 0.6.0 was not on crates.io).

`evidence/fnd-01/dependency-verification.toml` binds eleven root pins by exact
version (asupersync, flate2, getrandom, hmac, proc-macro2, ring, semver,
serde_json, sha2, url, zeroize). `fnd_01_policy_declarations_have_not_drifted_further`
refuses a new mismatch on any of them, and accepts a different value only for a
key already in its `KNOWN_DRIFTS` baseline (asupersync, flate2, hmac, sha2).

| Dependency | Current | Target | Status |
|---|---|---|---|
| sha2 | 0.11.0 | 0.11.1 | Moved. Policy-bound, but `dependency.sha2` is already a baselined drift (policy `=0.10.9`), so the ratchet accepts it |
| toml | 1.1.6 | 1.1.8 | Moved. Not policy-bound |
| trybuild | 1.0.121 | 1.0.122 | Moved. Dev-dependency, not policy-bound |
| syn | 3.0.6 | 3.0.9 | Moved (`crates/fastmcp-macros`). Proc-macro build dependency only; the ratchet reads the root manifest and does not bind it |
| serde_json | 1.0.151 | 1.0.154 | Held at =1.0.151: policy-bound and not a baselined drift, so the bump would be NEW FND-01 declaration drift. Needs the policy re-measured (bd-dmnn6) |
| zeroize | 1.9.0 | 1.9.1 | Held at =1.9.0 for the same reason (measured in the v0.12.0 run below) |
| lockfile | - | - | `cargo update` within the requirements above: 11 transitive packages advanced (cc 1.8.0, smallvec 1.16.3, zerocopy and zerocopy-derive 0.8.62, unicode-ident 1.0.27, litrs 1.0.1, serde_spanned 1.1.2, toml_datetime 1.1.2, toml_edit 0.25.17, toml_parser 1.1.5, toml_writer 1.1.3) |

Verification: `cargo test --locked -p fastmcp-xtask` on the RCH lane with these
pins, 202 passed and 0 failed, including the declaration ratchet. The full
per-crate release gate ran on the same lockfile.

## 2026-10-07 upgrade run (v0.12.0 release)

A currency sweep of every exact direct registry pin (root and member
manifests) against the crates.io API found all of them at latest stable except
`zeroize` (1.9.1). `asupersync =0.5.0` and `rich_rust =0.2.3` are constellation
pins and are also the latest published versions.

| Dependency | Current | Target | Status |
|---|---|---|---|
| zeroize | 1.9.0 | 1.9.1 | Reverted, kept at =1.9.0: the bump compiled and passed clippy, but `fnd_01_policy_declarations_have_not_drifted_further` (tools/xtask/tests/fnd_01_declaration_drift.rs) refuses it as NEW FND-01 declaration drift (`dependency.zeroize: policy="=1.9.0"`). Moving the pin needs the FND-01 policy re-measured (bd-dmnn6), not a release-time edit |
| lockfile | - | - | `cargo update` within existing requirements: 80 transitive packages advanced (cc 1.6.0, mio 1.2.4, libc 0.2.190, rustls-webpki 0.103.15, quick-xml 0.42.0, smallvec 1.16.2, icu_* 2.3, futures-* 0.3.34, ...); `base64 0.22.1` dropped out of the graph and `synstructure 0.14.0` entered it |


## 2026-09-15 upgrade run

**Date:** 2026-09-15 | **Project:** fastmcp_rust | **Language:** Rust

A fresh currency sweep of all 29 exact direct registry pins (root and member
manifests) against the crates.io API found 27 already at latest stable and
advanced two. Registry build metadata suffixes are ignored when comparing
versions: `serde_yaml 0.9.34+deprecated` and `toml 1.1.6+spec-1.1.0` are the
current stable versions. Internal path dependencies and the dated nightly
toolchain remain outside dependency upgrades.

| Dependency | Current | Target | Status |
|---|---|---|---|
| clap | 4.6.6 | 4.6.7 | Passed: scoped locked `cargo check -p fastmcp-cli` on the RCH lane, exit 0 |
| html5ever | 0.40.0 | 0.40.1 | Passed: scoped locked `cargo check` of both optional Apps graphs (`fastmcp-client` and `fastmcp-server`, `--no-default-features --features apps`) on the RCH lane, exit 0 |

### clap 4.6.6 -> 4.6.7

Released 2026-09-14. Purely additive: one new derive attribute,
`#[command(defer = <bool>)]`, opting in to lazy subcommand initialisation.
No existing API, default, or derive behavior changes. The lockfile also moves
`clap_builder` and `clap_derive` to 4.6.7. The CLI argument surface is
unchanged; the scoped check compiles the shipped CLI crate against the new
pin (RCH, `cargo check --locked -p fastmcp-cli`, exit 0).

### html5ever 0.40.0 -> 0.40.1

Released 2026-09-14. Patch release with two fixes: preserve non-NBSP UTF-8
bytes during HTML serialization, and compare prefix and local name when
looking for duplicate attributes. html5ever remains an optional Apps-graph
dependency; no FastMCP production code calls its parser. Both optional Apps
graphs compile under the new pin (RCH, `cargo check --locked` with
`--no-default-features --features apps` for `fastmcp-client` and
`fastmcp-server`, both exit 0). Per the standing boundary, a compile earns no
parser or sanitizer runtime-behavior claim.

## Skipped

- The other 27 exact direct pins are at latest stable as of the 2026-09-15 sweep.
- frankensqlite / fsqlite and frankensearch remain absent; no FastMCP code consumes them.

## Verification boundary

- The scoped RCH checks above are intermediate worker evidence bound to this
  working revision, not the final workspace batch. The revision-bound workspace
  all-target check, strict Clippy, formatting, focused tests, and banned-runtime
  graph inspection remain with the designated batch-verification lane.
- The frozen FND-01 evidence continues to bind its original dependency snapshot
  and is excluded from this sweep; its hashes are not rewritten around upgrades.
- No aggregate MCP 2026-07-28 conformance, maturity, or release-readiness claim.

---

**Date:** 2026-09-12 | **Project:** fastmcp_rust | **Language:** Rust

## Current upgrade run

The crates.io API was queried for all 38 direct registry dependencies. Six have
new stable releases; the other 32 pins are current. Registry build metadata
suffixes are ignored when comparing versions. Internal path dependencies and
the dated nightly toolchain remain outside dependency upgrades.

| Dependency | Current | Target | Status |
|---|---|---|---|
| asupersync | 0.4.10 | 0.5.0 | Passed: original shutdown/capability regressions and default/all-feature product profiles after the scheduling and test-caller fixes below |
| console | 0.16.4 | 0.16.6 | Passed: CLI units 186, help contract 2, live CLI integration 74 |
| dirs | 6.0.0 | 7.0.0 | Passed: all 727 client library tests with all features |
| html5ever | 0.39.0 | 0.40.0 | Passed: both Apps graphs compile and their selected tests pass |
| toml | 1.1.5 | 1.1.6 | Passed: 46 client configuration tests and all 186 CLI unit tests |
| trybuild | 1.0.120 | 1.0.121 | Passed: all six downstream compilation harness tests, no golden regeneration |

### asupersync 0.4.11

[Published release](https://github.com/Dicklesworthstone/asupersync/releases/tag/v0.4.11)
at `9b114c1f2305f20f8373a476c9decc74122b961c` retains the documented public API
floor. It repairs runtime teardown, cancellation and I/O readiness. Its
current-thread runtime now drives child tasks on the calling thread while
`block_on` runs; a root that synchronously waits for a child can deadlock.
FastMCP's bridge and proxy consumers therefore require runtime tests, not just
a successful compile. The first all-feature library/binary run compiled and
completed CLI, client, console, core, derive, protocol, and facade suites, but
the server's nonquiescent stdio shutdown test failed and its noncooperative
HTTP shutdown test stalled. RCH then lost its connection and exited 103;
server and transport suite completion is not claimed. The focused stdio test
also failed its 30-second result bound; releasing its child allowed teardown
to complete. The failed runs are retained as
`/tmp/fastmcp-release-asupersync-0411-tests-20260912.log` and
`/tmp/fastmcp-release-asupersync-0411-stdio-diagnostic-20260912.log`.

An initial HTTP diagnostic incorrectly wrapped shutdown in `timeout_at`:
0.4.11's cancellation-aware sleep completed early when the probe deliberately
cancelled its caller, producing a spurious deadline error in both ownership
tests. Those wrappers were removed. The release-on-failure guard remains,
with all original shutdown assertions. The cooperative case then passed;
the noncooperative case still exceeded 60 seconds. These attempts are retained
in the `http-ssh-01` and `http-ssh-02` logs under `/tmp/fastmcp-release-asupersync-0411-*`.

The baseline verification snapshot retains 0.4.10 and the exact preceding lockfile selection
(asupersync-macros and the three franken support crates at 0.4.9). No upstream
root cause or successful runtime migration is claimed. The user authorized
direct SSH builds in isolated directories without sync deletion or cleanup,
after the installed RCH synchronization path was found to delete files.

### asupersync 0.5.0

A registry recheck at 19:14 UTC found [0.5.0](https://github.com/Dicklesworthstone/asupersync/releases/tag/v0.5.0),
published at 06:22 UTC during the pause. The other five upgrade targets are
unchanged. This release preserves existing public method signatures while
making ambient context installation retain capability restrictions. FastMCP
must not depend on installing a narrowed context to regain authority.
It also retires workers and wake callbacks outside their locks and exposes
inherited blocking-pool handles only with spawn authority. The source is
`78b64636e99fea4ea2d868096576021dd3b8e519`; the registry checksum is
`f34b1a19ffd6b74570339a156912436335bb09c594c675c62ea164b19a1f2511`.
The identical four shutdown tests passed on the restored 0.4.10 lockfile
(4 passed, 0 ignored, 10.78 seconds). On 0.5.0 the cooperative HTTP and SSE
ownership cases passed, but the stdio case again failed its 30-second result
bound and the noncooperative HTTP case stalled for over six minutes. The
isolated candidate process group was then terminated; this is a failed run,
not completed suite evidence. The logs are
`/tmp/fastmcp-release-asupersync-0410-shutdown-ssh-03-20260912.log` and
`/tmp/fastmcp-release-asupersync-050-shutdown-ssh-04-20260912.log`.
These failures initially led to retaining 0.4.10 while investigating the
runtime interaction. No assertions or shutdown bounds were weakened.

Subsequent fetch found independently pushed commit `57899320`, which adopts
0.5.0 for caller capability ceilings. That work includes a real polling
regression. It was preserved in merge `d0d62955`. The failure was then traced
to two FastMCP blocking-completion loops: cancelled `Sleep` becomes ready
immediately, so HTTP cleanup and modern router dispatch can monopolize one
current-thread scheduler poll. Both loops now explicitly yield after cancelled
sleep while retaining the exact physical-completion requirement.

The HTTP-only correction passed all three ownership cases in source07; stdio
still failed because the router loop had the same defect. A wakeable-channel
test-harness experiment in source08 did not fix stdio and was reverted. The
original stdio channel, 30-second deadline, and all assertions are restored.
Source09 verifies both production fixes with the original four shutdown tests
and the upstream caller-capability regression: all five passed, none ignored,
in 15.79 seconds. Snapshot SHA256:
`5e4d5cad839d2bd61ff4b97911d57f2bb9b437a28f5472b35b3923216f039fcf`.
Log: `/tmp/fastmcp-release-asupersync-050-shutdown-ssh-09-20260912.log`.
Independent review checked both production loops and confirmed that physical
completion, error handling, and the original test assertions remain intact.
The full workspace matrix remains required before release.

### console 0.16.6

Source snapshot `151041c934692eb62af8177847e11b6ee9b218419b39ea6e0e101ce73f3f2e7b`
passed all 262 selected CLI tests (186 unit, 2 documentation contract, 74 live
integration), with zero ignored or filtered tests. Direct SSH log:
`/tmp/fastmcp-release-console-0166-ssh-05b-20260912.log`. The first invocation
incorrectly selected a nonexistent CLI library target and exited before
compilation; the corrected command selects its binary targets.
The fixture binary contains no unit tests and earns no test credit. An earlier
progress count incorrectly carried forward a 16-test contract inventory;
the actual two discovered contract tests are authoritative.

### Remaining migration research

Trybuild 1.0.121 passed all six downstream harness tests, with zero ignored or
filtered tests, in 742.91 seconds. This includes unchanged diagnostic fixtures,
direct Tasks derives, feature and symbol isolation, renamed-facade consumers,
and bounded child-process exit handling. Source12 SHA256:
`3ebbe445b2440140ae5ec7548fa65498684c18ae4d8f60aa6a237006b42f43e0`.
Log: `/tmp/fastmcp-release-trybuild-121-csd-12-20260912.log`; command exited zero.

The first source12 attempt on hz3 was interrupted with exit 143 after sustained
filesystem waits; it is not a completed test result. Only its two observed
process groups were terminated, and all files were retained. The identical
source ran on the previous release host, csd, using the pinned real Cargo in
a task-private command path. The replacement profile disables debug symbols
and incremental artifacts (`CARGO_PROFILE_DEV_DEBUG=0`,
`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`), retaining debug assertions.
It uses eight compilation jobs and a separate target directory. No shared
toolchain, RCH routing, or security configuration was modified.

TOML 1.1.6 passed all 46 selected client configuration tests and all 186 CLI
unit tests, with zero ignored tests. The CLI run includes schema rejection,
credential redaction, and actual server command execution. Source11 SHA256:
`e0e6022ad89f3642ce2b3e998a7dd218efe714eab96d6c900d54c7161d92e79a`.
Log: `/tmp/fastmcp-release-toml-116-ssh-11-20260912.log`; command exited zero.

The html5ever 0.40 update compiled both optional Apps graphs. Source10
(`1d259515d5c2f4fe19ace1a69c158f75ac27b5422fb63050053431ee8e5de8ad`)
passed the selected client and server Apps tests, with no ignored tests.
Log: `/tmp/fastmcp-release-html5ever-040-ssh-10b-20260912.log`.
The first invocation started before source transfer completed and failed
before compilation; that failed attempt remains in the corresponding `10` log.
Only the corrected invocation after successful transfer provides test evidence.

The dirs 7 update passed all 727 client library tests, zero ignored or
filtered, in 23.47 seconds on source09. The run includes configuration-path
selection, actual configured connections, HTTP, and WebSocket consumers.
Log: `/tmp/fastmcp-release-dirs-070-ssh-09-20260912.log`.

- [console 0.16.4–0.16.6](https://github.com/console-rs/console/compare/0.16.4...0.16.6):
  repairs OSC/DCS stripping and UTF-8 truncation, improves visible-width
  calculation. The CLI consumes its terminal and styling APIs.
- [dirs 6–7 source comparison](https://codeberg.org/dirs/dirs-rs/compare/00511bdc252f491a72ac89f6d6a2463406266fb2...793c8a97bea55669a806499839abd7b1d844279f):
  Windows `preference_dir` changes from local to roaming application data.
  FastMCP uses `home_dir` and `data_dir`, whose APIs remain unchanged.
- [html5ever 0.39–0.40 source comparison](https://github.com/servo/html5ever/compare/ce64836c685025a5fef0860fa2e9c80b2683e8d0...a193ea7f2492d1e51eb32955a09c241345348dba):
  updates markup5ever and prevents a truncated meta-charset panic. Its Rust
  1.85 minimum is below this project's pinned compiler. It is an optional
  dependency in both Apps graphs, but no current production code calls its
  parser. Compile those graphs and run their existing Apps tests; do not claim
  parser/sanitizer runtime verification or newly implemented HTML handling.
- [toml 1.1.5–1.1.6 source comparison](https://github.com/toml-rs/toml/compare/e93ed4e1dec245fb523aec2afd0a300da4207f4e...572c005d80cca5f7bd163805c2f33ba0a5207b6d):
  removes unnecessary parser key clones; verify CLI configuration parsing.
- [trybuild 1.0.120–1.0.121](https://github.com/dtolnay/trybuild/compare/1.0.120...1.0.121):
  renames its target metadata dependency from `target-triple` to `target-tuple`.
  All six downstream compile harness tests must run after upgrading.

### Release verification

The default and all-feature product profiles passed through a composed,
scope-derived verification run. Source15 (`7f6aaad3`) completed the unchanged
CLI, client, core, protocol, and facade default tests, including all six
downstream compilation tests. It then exposed a test-caller error: the modern
pump integration harness synchronously blocked the current-thread executor.
The corrected harness uses the caller's blocking pool and awaits startup
cooperatively, retaining its original deadlines and assertions. Source17
(`bf37905d`) passed all eight default and eleven no-default pump scenarios.

The source17 continuation passed default server and transport tests, all-feature
component and facade product tests, both doctest profiles, both client feature
variants, and protocol/workflow integration. Its six downstream compilation
tests passed in 696.86 seconds without changing diagnostic fixtures. All 41
live CLI tests ran against the actual echo server with none ignored. Both
workspace/all-target compiler checks and both strict Clippy profiles passed.
The first strict documentation build found a link to the feature-gated
WebSocket module; the link now targets its always-present transport namespace
and names the required feature. Final documentation and artifact results are
recorded separately in the release receipts.

Logs: `/tmp/fastmcp-release-full-gate-csd-15-20260912.log`,
`/tmp/fastmcp-release-srv65-csd-17-20260912.log`, and
`/tmp/fastmcp-release-continuation-gate-csd-17-20260912.log`.
This is not a claim that either full-workspace invocation completed in one run.
The dependency audit found no new advisories outside the existing exceptions,
and the locked production graph contains no banned runtime dependencies.
The historical FND attestation target remains bound to its original dependency
snapshot and is excluded from the all-feature product invocation. Its hashes
are not rewritten, ignored examples earn no execution credit, and this release
does not claim aggregate MCP conformance.

---

**Date:** 2026-09-04  |  **Project:** fastmcp_rust  |  **Language:** Rust

## Summary
- **Updated:** 4  |  **Skipped:** remaining exact pins already latest stable; frankensqlite / frankensearch are not direct deps  |  **Failed:** 0  |  **Needs attention:** final batch verification and FND-01 evidence re-attest

## Updates

### asupersync: 0.4.9 → 0.4.10
- **Notes:** Additive ambient child-region support; no FastMCP source changes were required.
- **Verification:** Exact locked workspace/all-targets check passed at `8551966` via RCH job `30004650421780728` with no warnings.

### flate2: 1.1.9 → 1.1.10
- **Notes:** Patch upgrade for the HTTP transport's gzip/deflate support. The lockfile contains optional `zlib-rs`, but it is not active in the workspace feature graph.
- **Verification:** Exact locked workspace/all-targets check passed at `8a1998f` via RCH job `30004650421780759` with no warnings.

### toml: 1.1.4 → 1.1.5
- **Notes:** Patch upgrade for CLI configuration parsing.
- **Verification:** Exact locked workspace/all-targets check passed at `de48ccb` via RCH job `30004650421780769` with no warnings.

### argon2: 0.5.3 → 0.6.0
- **Notes:** Optional `builtin-auth-server` dependency. The current server source does not yet consume Argon2 as a production verifier, so this update earns no authentication or security capability credit.
- **Verification:** The exact shipped-library profile (`--lib --no-default-features --features builtin-auth-server`) passed at `8535837` via RCH job `30004650421780774`. The first all-targets/no-default-features attempt, RCH job `30004650421780771`, correctly failed because two legacy-only integration targets lacked Cargo feature gates. Commit `7c71457` adds those gates; the unchanged all-targets command passed there via RCH job `30004650421780779`. The final workspace batch remains pending.

## Skipped
- `fsqlite` / `frankensqlite` and `frankensearch` are not current FastMCP dependencies and are not added.
- No aggregate MCP 2026-07-28 conformance or maturity promotion is claimed from this maintenance bump.

## Verification boundary
- The entries above record only completed commands bound to their named revisions. They do not claim the final workspace clippy, formatting, or test batch before those commands run.
- The frozen FND-01 evidence still binds older manifests and toolchain state. It must be regenerated by its real producer before re-attestation; hashes are not rewritten around the upgrades.

---

**Date:** 2026-08-20  |  **Project:** fastmcp_rust  |  **Language:** Rust

## Summary
- **Updated:** 3  |  **Skipped:** remaining exact pins already latest stable; frankensqlite / frankensearch / franken_networkx are not direct deps  |  **Failed:** 0  |  **Needs attention:** FND-01 evidence re-attest

## Updates

### asupersync: 0.4.8 → 0.4.9
- **Breaking:** None. Changelog states 0.4.9 preserves the v0.4.3 public floor (additive APIs only).
- **Notes:** `RuntimeHandle::request_cx_with_budget`, `Cx::with_blocking_pool_handle`, SQLite cancel/row-metadata correctness, owned-OTLP mapping. Transitive `franken-kernel` / `franken-evidence` / `franken-decision` / `asupersync-macros` 0.4.9.
- **Tests:** `cargo check --workspace --all-targets --locked` green on
  `nightly-2026-08-20` / rustc 1.100.0-nightly.

### cap-std / cap-fs-ext: 4.0.2 → 4.0.3
- **Breaking:** None expected (patch).
- **Notes:** Filesystem resource provider capability-fs handles.
- **Tests:** included in the same locked workspace `cargo check`.

## Skipped (already latest stable)

Queried crates.io `max_stable_version` on 2026-08-20:

rich_rust 0.2.3, rustix 1.1.4, serde 1.0.229, serde_json 1.0.151, serde_yaml 0.9.34, log 0.4.33, base64 0.23.1, semver 1.0.28, flate2 1.1.9, chrono 0.4.45, notify 8.2.0, glob 0.3.4, console 0.16.4, toml 1.1.4, dirs 6.0.0, url 2.5.8, getrandom 0.4.3, sha2 0.11.0, hmac 0.13.0, zeroize 1.9.0, ring 0.17.14, proc-macro2 1.0.107, proc-macro-crate 3.5.0, regex 1.13.1, clap 4.6.6, trybuild 1.0.120, html5ever 0.39.0, argon2 0.5.3, redis 1.6.0, time 0.3.55, syn 3.0.3.

serde_yaml `0.9.34+deprecated` and toml `1.1.4+spec-1.1.0` are the same versions with registry metadata suffixes.

frankensqlite (`fsqlite` 0.3.7), frankensearch (crates.io 0.3.2 / git v1.6.0), and franken_networkx are **not** direct FastMCP dependencies; they are not added to the graph.

## Skipped (not stable)

- notify 9.0.0-rc.4 — RC only; stay on 8.2.0
- argon2 0.6.0-rc.8 — RC only; stay on 0.5.3

## Toolchain

- rust-toolchain.toml `nightly-2026-08-19` → `nightly-2026-08-20` / rustc 1.100.0-nightly
- workspace `rust-version` stays `1.100`
- Dated pin kept (not floating `nightly`) for reproducible DSR/RCH builds

## Needs Attention

### FND-01 evidence harness
- **Issue:** `crates/fastmcp/tests/fnd_01_dependency_evidence.rs` and `evidence/fnd-01/*` still freeze `nightly-2026-07-11` / earlier workspace versions. Rewriting hashes without re-running the producer would be fake attestation.
- **Action:** Test binary remains behind `testing-lab`. FND-01 remains unverified and unclaimed.

## Workspace version

- 0.6.0 → 0.7.0 (pre-1.0 minor bump: product remainder fixes + franken pin bump)

---

# Prior log (2026-08-18)

**Date:** 2026-08-18  |  **Project:** fastmcp_rust  |  **Language:** Rust

## Summary
- **Updated:** 2  |  **Skipped:** remaining exact pins already latest stable  |  **Failed:** 0  |  **Needs attention:** FND-01 evidence re-attest

## Updates

### asupersync: 0.4.5 → 0.4.8
- **Breaking:** None. Changelog states 0.4.6–0.4.8 preserve the v0.4.3 public floor (no public item removed or renamed).
- **Notes:** Internal timer/cancel, HTTP/1 RFC OWS framing, ambient `Cx` guard identity teardown, QUIC/ATP reassembly bounds.
- **Tests:** `cargo check --workspace --all-targets --locked` green on csd
  (`nightly-2026-08-19`). Isolated `e2e_modern_http` handler test green.
  `fastmcp-core --lib` 341/341. `fastmcp-cli` `e2e_dev` 12/12 with rustup
  cargo (RCH shim refuses `/tmp` fixtures). Protocol `--lib` 580/581; the
  one fail (`final_subscriptions_listen_rejects_one_field_response_id_mismatch`)
  is unrelated to this pin bump. Full `cargo test --workspace` still log-bombs
  `fastmcp-server --lib` and includes pre-existing client/e2e_install failures.

### redis: 1.4.1 → 1.6.0 (optional `redis-tasks` / FND-01 probe only)
- **Breaking:** None listed 1.4.1 → 1.6.0 (additive XNACK, reconnect limits, cluster/sentinel fixes).
- **Notes:** Still absent from the default workspace graph. Not published with `--all-features`.
- **Tests:** default graph does not compile this edge; pin-only update

## Skipped (already latest stable)

asupersync siblings and all other direct exact pins were queried against crates.io `max_stable_version` on 2026-08-18:

rich_rust 0.2.3, rustix 1.1.4, serde 1.0.229, serde_json 1.0.151, serde_yaml 0.9.34, log 0.4.33, base64 0.23.1, semver 1.0.28, flate2 1.1.9, chrono 0.4.45, notify 8.2.0, glob 0.3.4, console 0.16.4, toml 1.1.4, dirs 6.0.0, url 2.5.8, getrandom 0.4.3, sha2 0.11.0, hmac 0.13.0, zeroize 1.9.0, ring 0.17.14, proc-macro2 1.0.107, proc-macro-crate 3.5.0, cap-std 4.0.2, cap-fs-ext 4.0.2, regex 1.13.1, clap 4.6.6, trybuild 1.0.120, html5ever 0.39.0, argon2 0.5.3, syn 3.0.3, quote 1.0.47, time 0.3.55, strip-ansi-escapes 0.2.1, tracing 0.1.44, tracing-subscriber 0.3.23, tempfile 3.27.0, chacha20poly1305 0.11.0.

serde_yaml `0.9.34+deprecated` and toml `1.1.4+spec-1.1.0` are the same versions with registry metadata suffixes.

## Skipped (not stable)

- notify 9.0.0-rc.4 — RC only; stay on 8.2.0
- argon2 0.6.0-rc.8 — RC only; stay on 0.5.3

## Toolchain

- rust-toolchain.toml `nightly-2026-07-11` / rustc 1.99.0-nightly → `nightly-2026-08-19` / rustc 1.100.0-nightly (`e71c0f1e3` 2026-08-18)
- workspace `rust-version` `1.99` → `1.100`
- Dated pin kept (not floating `nightly`) for reproducible DSR/RCH builds

## Needs Attention

### FND-01 evidence harness
- **Issue:** `crates/fastmcp/tests/fnd_01_dependency_evidence.rs` and `evidence/fnd-01/*` still freeze `nightly-2026-07-11` / workspace 0.5.0. Rewriting hashes without re-running the producer would be fake attestation.
- **Action:** Gated the test binary behind `testing-lab` so the default 0.6.0 product test gate does not compile it. FND-01 remains unverified and unclaimed.

## Workspace version

- 0.5.0 → 0.6.0 (pre-1.0 minor bump requested with this upgrade)
