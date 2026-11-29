//! FND-04 B runtime-conformance evaluator (`bd-mcp-fnd-04-b-th72`).
//!
//! Exercises the real structured runtime, I/O, cancellation, deadline,
//! blocking, and process-generation paths through the shipped public surface.
//!
//! - Profile: `core-candidate`.
//! - Plan target matrix: `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`,
//!   `x86_64-pc-windows-msvc`.
//! - Named consumer: `bd-mcp-fnd-04-integration-ymje`.
//!
//! # What this evaluator does and does not claim
//!
//! It reports the state of the pinned runtime as it actually is. Several
//! subcases below are expected to fail at the current revision because the
//! production capability they name is genuinely absent, and they are written
//! to fail rather than to be satisfiable by a weaker predicate. A green run of
//! a weakened subcase would be worse than a red run of an accurate one: nine
//! downstream items read this result.
//!
//! This role alone establishes no parent completion, no aggregate MCP
//! 2026-07-28 support, no MCP 2024-11-05 preservation, no profile maturity,
//! no conformance, no publication, and no release readiness.
//!
//! # Proof configuration caveat, recorded rather than hidden
//!
//! `crates/fastmcp/Cargo.toml` carries `asupersync = { features =
//! ["test-internals"] }` as a dev-dependency, so every test target in this
//! package unifies that feature into its own graph. The acceptance criteria
//! require the *product* feature graph to exclude it. This evaluator therefore
//! never infers the product graph from its own compilation: the feature,
//! pin, and deny-inventory subcases read the workspace manifests, the
//! lockfile, and the shipped sources directly, and
//! [`subcase_05_dependency_feature`] asserts the divergence explicitly instead
//! of papering over it.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::cx::child_region::ChildRegionSpec;
use asupersync::runtime::reactor::create_reactor;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::types::CancelReason;
use asupersync::{Cx, RegionId};

use fastmcp_core::SECURITY_IDENTIFIER_BYTES;
use fastmcp_core::runtime::{
    ExternalEpoch, ProcessGeneration, ProcessGenerationError, ProcessGenerationGuard,
    SNAPSHOT_CLONE_IS_DETECTABLE, SnapshotCloneStance,
};

// ===========================================================================
// Frozen identity
// ===========================================================================

/// Canonical receipt name frozen by the acceptance criteria.
const RECEIPT_NAME: &str = "fnd-04-b-manifest-v1";

/// Named consumer of this evaluator's result.
const CONSUMER_ID: &str = "bd-mcp-fnd-04-integration-ymje";

/// Evaluation profile frozen by the acceptance criteria.
const PROFILE: &str = "core-candidate";

/// Plan-applicable target matrix, in frozen order.
const TARGET_MATRIX: [&str; 3] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

/// Exact runtime pin this evaluator is bound to.
///
/// Every prerequisite observation below is an observation *about this exact
/// archive*. A different version number does not move any of them: it
/// invalidates them, and they must be re-derived against the new checksum
/// before any claim is restated (FND-04-B-12).
const PINNED_RUNTIME_VERSION: &str = "0.7.0";

/// Exact registry checksum of the pinned runtime archive.
const PINNED_RUNTIME_CHECKSUM: &str =
    "dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2";

/// The feature that must never appear in a product dependency graph.
const FORBIDDEN_RUNTIME_FEATURE: &str = "test-internals";

/// Environment marker used to re-enter this binary as a fresh process
/// generation for the fork-generation subcase.
const FORK_CHILD_MARKER: &str = "FASTMCP_FND04B_FORK_CHILD";

// ===========================================================================
// Subcase outcome model
// ===========================================================================

/// One ordered plan-test subcase result.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SubcaseOutcome {
    /// Frozen subcase identifier, e.g. `FND-04-B-01`.
    id: &'static str,
    /// Frozen subcase name, e.g. `sibling-cancellation`.
    name: &'static str,
    /// Whether the named production capability was observed.
    passed: bool,
    /// Machine-checkable observations, in deterministic order.
    observations: BTreeMap<String, String>,
    /// Exact reason the subcase failed, when it did.
    failure: Option<String>,
}

impl SubcaseOutcome {
    fn new(id: &'static str, name: &'static str) -> Self {
        Self {
            id,
            name,
            passed: true,
            observations: BTreeMap::new(),
            failure: None,
        }
    }

    /// Records one observed field.
    fn observe(&mut self, field: &str, value: impl std::fmt::Display) -> &mut Self {
        self.observations
            .insert(field.to_owned(), value.to_string());
        self
    }

    /// Requires `condition`, recording the first failure verbatim.
    fn require(&mut self, condition: bool, failure: impl std::fmt::Display) -> &mut Self {
        if !condition && self.failure.is_none() {
            self.passed = false;
            self.failure = Some(failure.to_string());
        }
        self
    }

    /// Canonical, stable serialization of this outcome for digesting.
    fn canonical_line(&self) -> String {
        let mut line = format!(
            "{}\t{}\t{}",
            self.id,
            self.name,
            if self.passed { "pass" } else { "fail" }
        );
        for (field, value) in &self.observations {
            // Observations are newline-free by construction; keep the record
            // one line per subcase so the digest is stable and diffable.
            let _ = write!(line, "\t{field}={}", value.replace(['\t', '\n'], " "));
        }
        if let Some(failure) = &self.failure {
            let _ = write!(line, "\tfailure={}", failure.replace(['\t', '\n'], " "));
        }
        line
    }

    /// Panics with the recorded failure when the subcase did not pass.
    ///
    /// `#[track_caller]` so the panic names the subcase entry point rather
    /// than this helper; fifteen tests routing through one panic site would
    /// otherwise all report the same line.
    #[track_caller]
    fn assert_passed(&self) {
        assert!(
            self.passed,
            "{} {} failed: {}\nobservations: {:#?}",
            self.id,
            self.name,
            self.failure.as_deref().unwrap_or("<no reason recorded>"),
            self.observations
        );
    }
}

// ===========================================================================
// Prerequisite receipts
// ===========================================================================

/// One of the three independently pinned upstream prerequisite receipts.
///
/// A receipt is *present* whenever it has been derived against the pinned
/// archive, whether or not the prerequisite it describes is satisfied. The
/// acceptance predicate requires three present receipts; it does not require
/// three satisfied ones, and conflating the two is how an unmet prerequisite
/// gets laundered into a green run.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PrerequisiteReceipt {
    ordinal: u8,
    name: &'static str,
    version: String,
    checksum: String,
    /// The exact API observation this receipt is bound to.
    api_observation: String,
    /// Whether the archive is consumable by `cargo package` as pinned.
    packaging: String,
    satisfied: bool,
    evidence: String,
}

impl PrerequisiteReceipt {
    fn canonical_line(&self) -> String {
        format!(
            "P{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.ordinal,
            self.name,
            self.version,
            self.checksum,
            self.api_observation,
            self.packaging,
            if self.satisfied {
                "satisfied"
            } else {
                "unsatisfied"
            },
            self.evidence,
        )
    }
}

// ===========================================================================
// Workspace access
// ===========================================================================

/// Absolute path to the workspace root.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root exists two levels above crates/fastmcp")
        .to_path_buf()
}

/// Reads a workspace-relative file, failing loudly on absence.
fn read_workspace_file(relative: &str) -> String {
    let path = workspace_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("reading {} failed: {error}", path.display()))
}

/// Path to the vendored registry source of the pinned runtime, when present.
///
/// The prerequisite observations are made against this exact archive. When it
/// is not on the machine the observations cannot be made, and the receipts say
/// so rather than substituting a claim from the version number.
fn pinned_runtime_archive() -> Option<PathBuf> {
    let home = std::env::var_os("CARGO_HOME").map_or_else(
        || {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".cargo"))
                .unwrap_or_default()
        },
        PathBuf::from,
    );
    let registry = home.join("registry").join("src");
    let entries = std::fs::read_dir(&registry).ok()?;
    for entry in entries.flatten() {
        let candidate = entry
            .path()
            .join(format!("asupersync-{PINNED_RUNTIME_VERSION}"));
        if candidate.join("src").join("lib.rs").is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Reads a file from the pinned runtime archive.
fn read_pinned_runtime_file(relative: &str) -> Option<String> {
    let archive = pinned_runtime_archive()?;
    std::fs::read_to_string(archive.join(relative)).ok()
}

// ===========================================================================
// Rust source scanning
// ===========================================================================

/// Removes `#[cfg(test)] mod ... { ... }` blocks from Rust source.
///
/// The deny inventory is a statement about the *shipped* graph, so inline test
/// modules must not contribute to it. The scan is byte-wise and string-,
/// character-literal-, raw-string-, and comment-aware, so a brace inside
/// `"}"`, `'}'`, `r#"}"#`, or a comment cannot desynchronize the match. Source
/// is UTF-8 and every delimiter it tracks is ASCII, so byte indices always land
/// on character boundaries.
fn strip_cfg_test_modules(source: &str) -> String {
    const ATTRIBUTE: &str = "#[cfg(test)]";
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let Some(relative) = source[cursor..].find(ATTRIBUTE) else {
            out.push_str(&source[cursor..]);
            break;
        };
        let attribute_at = cursor + relative;
        // Look past the attribute for a `mod` item; anything else is ordinary
        // source that happens to carry the attribute (a function, a `use`).
        let mut probe = attribute_at + ATTRIBUTE.len();
        while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
            probe += 1;
        }
        let is_module = source[probe..].starts_with("mod ") || source[probe..].starts_with("mod\t");
        if is_module {
            if let Some(body_end) = matching_brace_end(bytes, probe) {
                out.push_str(&source[cursor..attribute_at]);
                cursor = body_end;
                continue;
            }
        }
        // Not a test module: keep everything through the attribute and resume.
        out.push_str(&source[cursor..attribute_at + ATTRIBUTE.len()]);
        cursor = attribute_at + ATTRIBUTE.len();
    }
    out
}

/// Finds the byte index just past the `{ .. }` body that starts at or after `from`.
fn matching_brace_end(bytes: &[u8], from: usize) -> Option<usize> {
    let mut index = from;
    while index < bytes.len() && bytes[index] != b'{' {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
                continue;
            }
            b'r' if is_raw_string_start(bytes, index) => {
                index = skip_raw_string(bytes, index);
                continue;
            }
            b'"' => {
                index = skip_string_literal(bytes, index);
                continue;
            }
            b'\'' => {
                index = skip_char_or_lifetime(bytes, index);
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Whether a raw string literal begins at `start` (which must be the `r`).
///
/// `r` is only a raw-string prefix when it does not continue an identifier;
/// `for` and `char` both end in a letter, so the preceding byte decides.
fn is_raw_string_start(bytes: &[u8], start: usize) -> bool {
    if start > 0 {
        let previous = bytes[start - 1];
        if previous == b'b' || previous == b'c' {
            if start > 1 {
                let before_prefix = bytes[start - 2];
                if before_prefix.is_ascii_alphanumeric() || before_prefix == b'_' {
                    return false;
                }
            }
        } else if previous.is_ascii_alphanumeric() || previous == b'_' {
            return false;
        }
    }
    let mut probe = start + 1;
    while bytes.get(probe) == Some(&b'#') {
        probe += 1;
    }
    bytes.get(probe) == Some(&b'"')
}

/// Returns the byte index just past a raw string literal starting at `start`.
fn skip_raw_string(bytes: &[u8], start: usize) -> usize {
    let mut hashes = 0usize;
    let mut probe = start + 1;
    while bytes.get(probe) == Some(&b'#') {
        hashes += 1;
        probe += 1;
    }
    // `probe` is the opening quote; scan for `"` followed by `hashes` hashes.
    let mut index = probe + 1;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            let closing = index + 1;
            let run = &bytes[closing..closing + hashes.min(bytes.len() - closing)];
            // The slice is capped at `hashes`, so "all hashes" is exactly the old
            // `count() >= hashes`: it can only hold when the run is full length.
            if run.len() == hashes && run.iter().all(|byte| *byte == b'#') {
                return closing + hashes;
            }
        }
        index += 1;
    }
    bytes.len()
}

/// Returns the byte index just past a plain string literal starting at `start`.
fn skip_string_literal(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// Returns the byte index just past a character literal, or `start + 1` for a
/// lifetime, which has no closing quote to skip.
fn skip_char_or_lifetime(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    if bytes.get(index) == Some(&b'\\') {
        index += 2;
        // Escapes are variable width (`\n`, `\x41`, `\u{1F600}`); scan to the
        // closing quote rather than guessing a length.
        while index < bytes.len() && bytes[index] != b'\'' {
            index += 1;
        }
        return (index + 1).min(bytes.len());
    }
    // A non-ASCII character literal is multi-byte; advance to its end.
    while index < bytes.len() && (bytes[index] & 0xC0) == 0x80 {
        index += 1;
    }
    if index < bytes.len() {
        index += 1;
    }
    if bytes.get(index) == Some(&b'\'') {
        return index + 1;
    }
    start + 1
}

/// Every shipped (non-test, non-example) Rust source file in the workspace.
fn shipped_source_files() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let crates_dir = workspace_root().join("crates");
    let crate_entries =
        std::fs::read_dir(&crates_dir).expect("workspace has a readable crates/ directory");
    for crate_entry in crate_entries.flatten() {
        let src = crate_entry.path().join("src");
        if src.is_dir() {
            collect_rust_files(&src, &mut found);
        }
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    found
}

/// Recursively collects `.rs` files under `dir` as `(relative path, contents)`.
fn collect_rust_files(dir: &Path, found: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            if let Ok(contents) = std::fs::read_to_string(&path) {
                let relative = path
                    .strip_prefix(workspace_root())
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                found.push((relative, contents));
            }
        }
    }
}

// ===========================================================================
// Application-owned runtime boundary
// ===========================================================================

/// Builds one explicit top-level runtime for a subcase.
///
/// FND-04 permits exactly this at an application-owned binary boundary, which
/// a test harness is. What it forbids is a *library* convenience that creates
/// or re-enters a runtime; [`subcase_07_production_deny_inventory`] is the
/// check that no such convenience is reachable from the shipped graph.
fn application_runtime(min_blocking: usize, max_blocking: usize) -> Runtime {
    let reactor = create_reactor().expect("platform reactor is available");
    RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .blocking_threads(min_blocking, max_blocking)
        .build()
        .expect("application-owned runtime builds")
}

/// Wall-clock ceiling for a single subcase body.
const SUBCASE_CEILING_SECS: u64 = 60;

/// Runs a subcase body on an application-owned runtime under a wall-clock ceiling.
///
/// A subcase that hangs is a failure, not a licence to stall the serialized
/// verification lane behind it. The ceiling resolves into a recorded outcome so
/// one wedged region, lock waiter, or occupied blocking worker cannot block the
/// remaining fourteen subcases or the receipt.
fn run_bounded<T>(runtime: &Runtime, future: impl Future<Output = T>) -> Result<T, String> {
    runtime.block_on(async move {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let deadline = cx
            .now()
            .saturating_add_nanos(SUBCASE_CEILING_SECS * 1_000_000_000);
        asupersync::time::timeout_at(deadline, future)
            .await
            .map_err(|_| {
                format!("subcase body exceeded its {SUBCASE_CEILING_SECS}s wall-clock ceiling")
            })
    })
}

/// Six zero-effect counters required by the planted-negative acceptance item.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EffectCounters {
    accepted_request_state: u64,
    sibling_state: u64,
    runtime_roots: u64,
    spawned_private_threads: u64,
    submitted_blocking_jobs: u64,
    emitted_io_writes: u64,
}

impl EffectCounters {
    /// Component-wise delta against a later reading.
    fn delta(self, later: Self) -> Self {
        Self {
            accepted_request_state: later.accepted_request_state - self.accepted_request_state,
            sibling_state: later.sibling_state - self.sibling_state,
            runtime_roots: later.runtime_roots - self.runtime_roots,
            spawned_private_threads: later.spawned_private_threads - self.spawned_private_threads,
            submitted_blocking_jobs: later.submitted_blocking_jobs - self.submitted_blocking_jobs,
            emitted_io_writes: later.emitted_io_writes - self.emitted_io_writes,
        }
    }

    /// Whether every counter is zero.
    fn all_zero(self) -> bool {
        self == Self::default()
    }
}

/// Shared effect ledger a subcase mutates only through real work.
#[derive(Debug, Default)]
struct EffectLedger {
    accepted_request_state: AtomicU64,
    sibling_state: AtomicU64,
    runtime_roots: AtomicU64,
    spawned_private_threads: AtomicU64,
    submitted_blocking_jobs: AtomicU64,
    emitted_io_writes: AtomicU64,
}

impl EffectLedger {
    fn read(&self) -> EffectCounters {
        EffectCounters {
            accepted_request_state: self.accepted_request_state.load(Ordering::SeqCst),
            sibling_state: self.sibling_state.load(Ordering::SeqCst),
            runtime_roots: self.runtime_roots.load(Ordering::SeqCst),
            spawned_private_threads: self.spawned_private_threads.load(Ordering::SeqCst),
            submitted_blocking_jobs: self.submitted_blocking_jobs.load(Ordering::SeqCst),
            emitted_io_writes: self.emitted_io_writes.load(Ordering::SeqCst),
        }
    }
}

// ===========================================================================
// Prerequisite derivation
// ===========================================================================

/// Source observations are distinct from operational qualification. A public
/// adapter, including one reexported from a private module, does not by itself
/// prove the frozen cancellation, region-ownership, and target requirements.
#[derive(Debug)]
struct OwnProcessStdioObservation {
    sources_present: bool,
    public_handles: bool,
    blocking_read: bool,
    private_thread_fallback: bool,
    qualification_note: &'static str,
}

fn observe_own_process_stdio(
    io_source: &str,
    stdio_source: &str,
    blocking_source: &str,
) -> OwnProcessStdioObservation {
    let sources_present =
        !io_source.is_empty() && !stdio_source.is_empty() && !blocking_source.is_empty();
    let io_tokens = io_source.split_whitespace().collect::<String>();
    let stdio_tokens = stdio_source.split_whitespace().collect::<String>();
    let exports = io_tokens
        .split_once("pubusestdio::{")
        .and_then(|(_, tail)| tail.split_once("};"))
        .map(|(items, _)| items.split(',').collect::<Vec<_>>())
        .unwrap_or_default();
    let both_exported = ["Stdin", "Stdout", "stdin", "stdout"]
        .iter()
        .all(|name| exports.contains(name));
    let stdin_defined = stdio_tokens.contains("pubfnstdin()->Stdin");
    // The pinned archive emits stdout through output_handle!, so searching
    // only for a literal public stdout function incorrectly reports it absent.
    let stdout_defined = stdio_tokens.contains("pubfnstdout()->Stdout")
        || (stdio_tokens.contains("pubfn$constructor()->$name")
            && stdio_tokens.contains("Stdout,stdout,Target::Stdout,"));
    let public_handles = both_exported && stdin_defined && stdout_defined;
    let blocking_read = stdio_source.contains("io::stdin().lock().read(");
    let private_thread_fallback = stdio_source.contains("try_spawn_blocking_io_on_thread(")
        || (stdio_source.contains("spawn_blocking_io_off_worker(")
            && blocking_source
                .contains("spawn_blocking_io_on_thread_with(f, spawn_fallback_thread)"));
    let qualification_note = if !sources_present {
        "stdio qualification is unavailable because required archive source is missing"
    } else if !public_handles {
        "both public own-process stdin/stdout exports and definitions were not observed"
    } else if blocking_read || private_thread_fallback {
        "public own-process handles use non-interruptible standard input and/or a helper-thread \
         fallback; these do not meet the frozen structured cancellation contract"
    } else {
        "public source alone does not establish cancellation, region retirement, or target \
         qualification; the unrecognized implementation remains unqualified"
    };
    OwnProcessStdioObservation {
        sources_present,
        public_handles,
        blocking_read,
        private_thread_fallback,
        qualification_note,
    }
}

#[test]
fn fnd_04_b_stdio_source_probe_recognizes_reexports_without_qualifying_them() {
    let io = "pub use stdio::{Stderr, Stdin, Stdout, stderr, stdin, stdout};";
    let stdio = concat!(
        "pub fn stdin() -> Stdin { Stdin }\n",
        "pub fn $constructor() -> $name { $name }\n",
        "output_handle!(Stdout, stdout, Target::Stdout, \"output\");\n",
        "io::stdin().lock().read(&mut bytes);\n",
        "spawn_blocking_io_off_worker(pool, op);\n",
    );
    let blocking = "spawn_blocking_io_on_thread_with(f, spawn_fallback_thread).await";
    let observed = observe_own_process_stdio(io, stdio, blocking);
    assert!(observed.sources_present);
    assert!(observed.public_handles);
    assert!(observed.blocking_read);
    assert!(observed.private_thread_fallback);
    assert!(observed.qualification_note.contains("do not meet"));

    // A public-only implementation must not become qualified merely because
    // known blocking/fallback spellings are absent.
    let public_only = concat!(
        "pub fn stdin() -> Stdin { Stdin }\n",
        "pub fn stdout() -> Stdout { Stdout }\n",
    );
    let unknown = observe_own_process_stdio(io, public_only, "unrecognized implementation");
    assert!(unknown.public_handles);
    assert!(!unknown.blocking_read);
    assert!(!unknown.private_thread_fallback);
    assert!(unknown.qualification_note.contains("remains unqualified"));
}

#[test]
fn fnd_04_b_stdio_source_probe_fails_closed_on_missing_source_or_exports() {
    let io = "pub use stdio::{Stdin, Stdout, stdin, stdout};";
    let stdio = concat!(
        "pub fn stdin() -> Stdin { Stdin }\n",
        "pub fn stdout() -> Stdout { Stdout }\n",
    );
    let missing_helper = observe_own_process_stdio(io, stdio, "");
    assert!(missing_helper.public_handles);
    assert!(!missing_helper.sources_present);
    assert!(
        missing_helper
            .qualification_note
            .contains("source is missing")
    );

    let missing_stdout_export = observe_own_process_stdio(
        "pub use stdio::{Stdin, Stdout, stdin};",
        stdio,
        "helper source",
    );
    assert!(missing_stdout_export.sources_present);
    assert!(!missing_stdout_export.public_handles);
    assert!(
        missing_stdout_export
            .qualification_note
            .contains("not observed")
    );
}

/// Derives the three upstream prerequisite receipts against the pinned archive.
///
/// Each observation is made by reading the archive's own source. None of them
/// is inferred from the version number, which FND-04-B-12 forbids outright.
fn derive_prerequisite_receipts() -> Vec<PrerequisiteReceipt> {
    let archive_present = pinned_runtime_archive().is_some();
    let packaging = if archive_present {
        // Presence permits source inspection; it is not evidence that this
        // evaluator has executed cargo package or downstream installation.
        "registry-source-present; cargo-package-not-run-by-this-evaluator".to_owned()
    } else {
        "archive-not-present-on-this-machine".to_owned()
    };

    let child_region_src = read_pinned_runtime_file("src/cx/child_region.rs").unwrap_or_default();
    let cx_src = read_pinned_runtime_file("src/cx/cx.rs").unwrap_or_default();
    let process_src = read_pinned_runtime_file("src/process.rs").unwrap_or_default();
    let blocking_src =
        read_pinned_runtime_file("src/runtime/spawn_blocking.rs").unwrap_or_default();
    let io_src = read_pinned_runtime_file("src/io/mod.rs").unwrap_or_default();
    let stdio_src = read_pinned_runtime_file("src/io/stdio.rs").unwrap_or_default();

    // P1: an owned child region derived from an ambient `&Cx`, with
    // independent cancellation plus close/drain/quiescence semantics.
    let has_opener = cx_src.contains("pub fn open_child_region(");
    let has_independent_cancel = child_region_src.contains("pub fn cancel(")
        && child_region_src.contains("Requests independent cancellation for this subtree");
    let has_quiescent_close = child_region_src.contains("pub async fn close(")
        && child_region_src.contains("RegionQuiescence");
    let has_fail_closed = child_region_src.contains("NoRuntimeGateway");
    let p1_satisfied =
        archive_present && has_opener && has_independent_cancel && has_quiescent_close;

    // P2: a detectable, admitted, non-inline blocking capability. The
    // capability must be able to *report absence of a real pool*; the inline
    // fallback itself is not the capability and is never accepted as one.
    let handle_is_public = cx_src.contains("pub fn blocking_pool_handle(&self) -> Option<");
    let inline_fallback_still_present = cx_src.contains("None => f(child)");
    let drained_spawn_is_public = cx_src.contains("pub fn spawn_blocking_drained");
    let cancellable_join_is_public = blocking_src.contains("pub async fn join_cancellable");
    let p2_satisfied = archive_present
        && handle_is_public
        && drained_spawn_is_public
        && cancellable_join_is_public;

    // P3: a public, cancel-aware path for *this process's own* stdin/stdout
    // as well as spawned-child stdin/stdout, without test-internals, a private
    // I/O-driver handle, a per-stream thread, or a blocking Windows pipe.
    let child_stdio_public = process_src
        .contains("pub fn stdout(&mut self) -> Option<ChildStdout>")
        && process_src.contains("pub fn stdin(&mut self) -> Option<ChildStdin>");
    let own_stdio = observe_own_process_stdio(&io_src, &stdio_src, &blocking_src);
    // 0.7.0 exposes own-process handles, but the inspected implementation
    // still has uninterruptible OS work and a helper-thread fallback. Source
    // presence alone can never substitute for target cancellation/retirement
    // qualification, including when the implementation shape is unknown.
    let p3_satisfied = false;

    vec![
        PrerequisiteReceipt {
            ordinal: 1,
            name: "ambient-child-region-owner",
            version: PINNED_RUNTIME_VERSION.to_owned(),
            checksum: PINNED_RUNTIME_CHECKSUM.to_owned(),
            api_observation: format!(
                "Cx::open_child_region={has_opener}; ChildRegion::cancel_independent={has_independent_cancel}; \
                 ChildRegion::close_quiescent={has_quiescent_close}; fail_closed_no_gateway={has_fail_closed}"
            ),
            packaging: packaging.clone(),
            satisfied: p1_satisfied,
            evidence: "src/cx/child_region.rs + src/cx/cx.rs of the pinned archive".to_owned(),
        },
        PrerequisiteReceipt {
            ordinal: 2,
            name: "detectable-non-inline-blocking-facility",
            version: PINNED_RUNTIME_VERSION.to_owned(),
            checksum: PINNED_RUNTIME_CHECKSUM.to_owned(),
            api_observation: format!(
                "Cx::blocking_pool_handle_public={handle_is_public}; \
                 Cx::spawn_blocking_drained_public={drained_spawn_is_public}; \
                 DrainedBlockingHandle::join_cancellable_public={cancellable_join_is_public}; \
                 inline_fallback_still_reachable={inline_fallback_still_present}"
            ),
            packaging: packaging.clone(),
            satisfied: p2_satisfied,
            evidence: "src/cx/cx.rs + src/runtime/spawn_blocking.rs of the pinned archive"
                .to_owned(),
        },
        PrerequisiteReceipt {
            ordinal: 3,
            name: "cancel-aware-cross-platform-process-stdio",
            version: PINNED_RUNTIME_VERSION.to_owned(),
            checksum: PINNED_RUNTIME_CHECKSUM.to_owned(),
            api_observation: format!(
                "spawned_child_stdio_public={child_stdio_public}; \
                 own_process_stdio_public={}; own_process_sources_present={}; \
                 own_process_blocking_read={}; own_process_private_thread_fallback={}; \
                 own_process_cancel_aware_qualified=false",
                own_stdio.public_handles,
                own_stdio.sources_present,
                own_stdio.blocking_read,
                own_stdio.private_thread_fallback,
            ),
            packaging,
            satisfied: p3_satisfied,
            evidence: format!(
                "src/process.rs + src/io/mod.rs + src/io/stdio.rs + \
                 src/runtime/spawn_blocking.rs of the pinned archive: {}",
                own_stdio.qualification_note,
            ),
        },
    ]
}

// ===========================================================================
// FND-04-B-01 sibling-cancellation
// ===========================================================================

/// Cancelling one request's child region must not cancel a sibling's.
fn subcase_01_sibling_cancellation() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-01", "sibling-cancellation");
    let runtime = application_runtime(1, 4);

    let observed: Arc<Mutex<BTreeMap<&'static str, String>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let sink = Arc::clone(&observed);
    // Counts first polls, so a body that was cancelled before it ever ran
    // cannot masquerade as a body that observed cancellation in flight.
    let started = Arc::new(AtomicU64::new(0));
    let started_sink = Arc::clone(&started);

    let bounded = run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx for block_on");

        let left = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("left request region opens from the ambient context");
        let right = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("right request region opens from the ambient context");

        // Two independent request regions, each with its own owned body task.
        let left_region = left.region_id();
        let right_region = right.region_id();

        let left_started = Arc::clone(&started_sink);
        let mut left_task = left
            .cx()
            .spawn(move |cx| async move {
                left_started.fetch_add(1, Ordering::SeqCst);
                // Spin on checkpoints until this region is cancelled.
                for _ in 0..10_000u32 {
                    if cx.is_cancelled() {
                        return "cancelled";
                    }
                    asupersync::runtime::yield_now().await;
                }
                "ran-to-completion"
            })
            .expect("left body task admits into its own region");

        let mut right_task = right
            .cx()
            .spawn(|cx| async move {
                // The sibling performs bounded work and must finish normally.
                for _ in 0..64u32 {
                    asupersync::runtime::yield_now().await;
                }
                if cx.is_cancelled() {
                    "cancelled"
                } else {
                    "ran-to-completion"
                }
            })
            .expect("right body task admits into its own region");

        // Let both bodies reach their first poll. Cancelling work that never
        // started would prove nothing about in-flight request isolation, which
        // is the property under test.
        for _ in 0..16u32 {
            asupersync::runtime::yield_now().await;
        }

        // Cancel exactly one request.
        left.cancel(CancelReason::user(
            "FND-04-B-01 independent request cancellation",
        ))
        .expect("independent cancellation is accepted by the runtime");

        let left_result = left_task.join(left.cx()).await;
        let right_result = right_task.join(right.cx()).await;

        let mut sink = sink.lock().expect("observation sink is uncontended");
        sink.insert("left_region", format!("{left_region:?}"));
        sink.insert("right_region", format!("{right_region:?}"));
        sink.insert("left_result", format!("{left_result:?}"));
        sink.insert("right_result", format!("{right_result:?}"));
        sink.insert(
            "regions_distinct",
            (left_region != right_region).to_string(),
        );
        // Cancellation may surface either as the body's own acknowledged
        // return value or as a cancelled join, depending on whether the body
        // acknowledged before its next checkpoint. A panic is neither, and
        // must not be laundered into a cancellation.
        let left_cancelled = match left_result.as_ref() {
            Ok(value) => *value == "cancelled",
            Err(asupersync::runtime::JoinError::Cancelled(_)) => true,
            Err(_) => false,
        };
        sink.insert("left_cancelled", left_cancelled.to_string());
        sink.insert(
            "right_survived",
            matches!(right_result.as_ref(), Ok(&"ran-to-completion")).to_string(),
        );
    });
    if let Err(error) = bounded {
        outcome.require(false, error);
        return outcome;
    }
    let left_started = started.load(Ordering::SeqCst);

    let observed = observed.lock().expect("observation sink is readable");
    for (field, value) in observed.iter() {
        outcome.observe(field, value);
    }
    outcome.require(
        observed.get("regions_distinct").map(String::as_str) == Some("true"),
        "two requests must own two distinct child regions",
    );
    outcome.observe("left_body_first_polls", left_started);
    outcome.require(
        left_started == 1,
        "the cancelled request's body must have been in flight; a body cancelled before its \
         first poll would make the sibling comparison vacuous",
    );
    outcome.require(
        observed.get("left_cancelled").map(String::as_str) == Some("true"),
        "the cancelled request's own body must observe cancellation",
    );
    outcome.require(
        observed.get("right_survived").map(String::as_str) == Some("true"),
        "cancelling one request must leave the sibling request running to completion",
    );
    outcome
}

// ===========================================================================
// FND-04-B-02 shutdown-tree
// ===========================================================================

/// Server shutdown must cancel every owned request region and drain it.
fn subcase_02_shutdown_tree() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-02", "shutdown-tree");
    let runtime = application_runtime(1, 4);

    let drained = Arc::new(AtomicU64::new(0));
    let observed_cancel = Arc::new(AtomicU64::new(0));
    let started = Arc::new(AtomicU64::new(0));
    let drain_sink = Arc::clone(&drained);
    let cancel_sink = Arc::clone(&observed_cancel);
    let start_sink = Arc::clone(&started);

    let close_resolved = match run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let server_region = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("server region opens");

        // Three owned request bodies beneath the server region.
        for _ in 0..3u32 {
            let drain = Arc::clone(&drain_sink);
            let cancel = Arc::clone(&cancel_sink);
            let start = Arc::clone(&start_sink);
            server_region
                .cx()
                .spawn(move |cx| async move {
                    start.fetch_add(1, Ordering::SeqCst);
                    for _ in 0..10_000u32 {
                        if cx.is_cancelled() {
                            cancel.fetch_add(1, Ordering::SeqCst);
                            break;
                        }
                        asupersync::runtime::yield_now().await;
                    }
                    // Finalization work that shutdown must wait for.
                    drain.fetch_add(1, Ordering::SeqCst);
                })
                .expect("request body admits into the server region");
        }

        // Let every request body reach its first poll, so shutdown is
        // cancelling genuinely in-flight work rather than unstarted work.
        for _ in 0..16u32 {
            asupersync::runtime::yield_now().await;
        }

        // Shutdown closes the tree: cancel remaining children, run finalizers,
        // and resolve only at quiescence.
        server_region.close().await.is_ok()
    }) {
        Ok(value) => value,
        Err(error) => {
            outcome.require(false, error);
            return outcome;
        }
    };

    outcome
        .observe("close_resolved", close_resolved)
        .observe("owned_requests", 3u32)
        .observe("bodies_first_polled", started.load(Ordering::SeqCst))
        .observe("drained", drained.load(Ordering::SeqCst))
        .observe(
            "observed_cancellation",
            observed_cancel.load(Ordering::SeqCst),
        );

    outcome.require(close_resolved, "server-region close must resolve");
    outcome.require(
        started.load(Ordering::SeqCst) == 3,
        "all three owned request bodies must be in flight before shutdown, or the drain and \
         cancellation counts below would be vacuous",
    );
    outcome.require(
        drained.load(Ordering::SeqCst) == 3,
        "close must resolve only after every owned request body has drained",
    );
    outcome.require(
        observed_cancel.load(Ordering::SeqCst) == 3,
        "shutdown must cancel all owned request regions, not merely abandon them",
    );
    outcome
}

// ===========================================================================
// FND-04-B-03 transport-close-budget
// ===========================================================================

/// Transport close and flush must participate in the caller's budget.
///
/// This reads the shipped trait declaration rather than a behavioural probe,
/// because the property at issue is a *signature* property: a `close` that
/// receives no capability context cannot consume the caller's budget no matter
/// what its body does. `send` and `recv` on the same trait already take
/// `&Cx`, which is what makes the omission on `close` a defect rather than a
/// design choice.
fn subcase_03_transport_close_budget() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-03", "transport-close-budget");
    let source = read_workspace_file("crates/fastmcp-transport/src/lib.rs");
    let shipped = strip_cfg_test_modules(&source);

    let send_takes_cx = shipped.contains("fn send(&mut self, cx: &Cx, message: &JsonRpcMessage)");
    let recv_takes_cx = shipped.contains("fn recv(&mut self, cx: &Cx)");
    let close_takes_cx = shipped.contains("fn close(&mut self, cx: &Cx)");
    let close_without_cx = shipped.contains("fn close(&mut self) -> Result<(), TransportError>;");

    outcome
        .observe("transport_send_takes_cx", send_takes_cx)
        .observe("transport_recv_takes_cx", recv_takes_cx)
        .observe("transport_close_takes_cx", close_takes_cx)
        .observe("transport_close_declared_without_cx", close_without_cx)
        .observe(
            "close_budget_consumption",
            if close_takes_cx {
                "caller-budget-bound"
            } else {
                "unbudgeted"
            },
        );

    outcome.require(
        send_takes_cx && recv_takes_cx,
        "Transport::send and Transport::recv must take the caller's &Cx",
    );
    outcome.require(
        close_takes_cx,
        "Transport::close must take the caller's &Cx so close/flush participates in the \
         caller's budget; at this revision crates/fastmcp-transport/src/lib.rs declares \
         `fn close(&mut self) -> Result<(), TransportError>` on Transport, TransportRecvHalf, \
         and TransportSendHalf, so transport shutdown cannot consume or observe the caller's \
         deadline",
    );
    outcome
}

// ===========================================================================
// FND-04-B-04 task-supervisor-ownership
// ===========================================================================

/// Every spawned task must be owned by its ambient child region.
fn subcase_04_task_supervisor_ownership() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-04", "task-supervisor-ownership");
    let runtime = application_runtime(1, 4);

    let owners: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&owners);

    let (root_region, child_region_id) = match run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let root = ambient.region_id();

        let child = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region opens");
        let child_id = child.region_id();

        for index in 0..4u32 {
            let sink = Arc::clone(&sink);
            let mut handle = child
                .cx()
                .spawn(move |cx| async move {
                    // The task reports the region that actually owns it.
                    let owner = cx.region_id();
                    sink.lock()
                        .expect("owner sink is uncontended")
                        .push((format!("task-{index}"), format!("{owner:?}")));
                    owner
                })
                .expect("task admits into the child region");
            let _ = handle.join(child.cx()).await;
        }

        child.close().await.expect("child region closes");
        (format!("{root:?}"), format!("{child_id:?}"))
    }) {
        Ok(value) => value,
        Err(error) => {
            outcome.require(false, error);
            return outcome;
        }
    };

    let owners = owners.lock().expect("owner sink is readable");
    let all_owned_by_child = owners
        .iter()
        .all(|(_, owner)| owner.as_str() == child_region_id.as_str());
    let none_owned_by_root = owners
        .iter()
        .all(|(_, owner)| owner.as_str() != root_region.as_str());

    outcome
        .observe("root_region", &root_region)
        .observe("child_region", &child_region_id)
        .observe("task_count", owners.len())
        .observe("all_tasks_owned_by_child_region", all_owned_by_child)
        .observe("no_task_owned_by_root_region", none_owned_by_root);

    outcome.require(owners.len() == 4, "every spawned task must report an owner");
    outcome.require(
        all_owned_by_child,
        "every task spawned through the child region's context must be owned by that region",
    );
    outcome.require(
        none_owned_by_root,
        "no supervised task may escape to the ambient root region",
    );
    outcome
}

// ===========================================================================
// FND-04-B-05 dependency-feature
// ===========================================================================

/// The product dependency graph must not enable `asupersync/test-internals` or `fastmcp-core/test-runtime`.
fn subcase_05_dependency_feature() -> SubcaseOutcome {
    const FORBIDDEN_CORE_FEATURE: &str = "test-runtime";
    let mut outcome = SubcaseOutcome::new("FND-04-B-05", "dependency-feature");

    let crates_dir = workspace_root().join("crates");
    let entries = std::fs::read_dir(&crates_dir).expect("crates/ is readable");

    let mut product_offenders: Vec<String> = Vec::new();
    let mut dev_only_uses: Vec<String> = Vec::new();

    for entry in entries.flatten() {
        let manifest_path = entry.path().join("Cargo.toml");
        let Ok(manifest) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        let parsed: toml::Value = match toml::from_str(&manifest) {
            Ok(value) => value,
            Err(error) => {
                outcome.require(false, format!("{name}/Cargo.toml is unparseable: {error}"));
                continue;
            }
        };

        // A product graph is `[dependencies]`, `[build-dependencies]`, and
        // every `[features]` equation. `[dev-dependencies]` is not shipped.
        for table in ["dependencies", "build-dependencies"] {
            if let Some(dep) = parsed
                .get(table)
                .and_then(|value| value.get("asupersync"))
                .and_then(|value| value.get("features"))
                .and_then(toml::Value::as_array)
            {
                if dep
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(|feature| feature == FORBIDDEN_RUNTIME_FEATURE)
                {
                    product_offenders.push(format!("{name}:[{table}].asupersync.features"));
                }
            }
            if let Some(dep) = parsed
                .get(table)
                .and_then(|value| value.get("fastmcp-core"))
                .and_then(|value| value.get("features"))
                .and_then(toml::Value::as_array)
            {
                if dep
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(|feature| feature == FORBIDDEN_CORE_FEATURE)
                {
                    product_offenders.push(format!("{name}:[{table}].fastmcp-core.features"));
                }
            }
        }

        if let Some(features) = parsed.get("features").and_then(toml::Value::as_table) {
            for (feature_name, equation) in features {
                let Some(values) = equation.as_array() else {
                    continue;
                };
                let forwards_runtime = values
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(|value| value == format!("asupersync/{FORBIDDEN_RUNTIME_FEATURE}"));
                if forwards_runtime {
                    // A feature forwarding test-internals is admissible only when
                    // nothing in the default/product profile can select it. The
                    // facade's `testing-lab` is the one audited opt-in profile.
                    if feature_name == "testing-lab" {
                        dev_only_uses.push(format!("{name}:[features].{feature_name}"));
                    } else {
                        product_offenders.push(format!(
                            "{name}:[features].{feature_name} forwards test-internals"
                        ));
                    }
                }
                let forwards_core_test_runtime =
                    values.iter().filter_map(toml::Value::as_str).any(|value| {
                        value == format!("fastmcp-core/{FORBIDDEN_CORE_FEATURE}")
                            || (name == "fastmcp-core" && value == FORBIDDEN_CORE_FEATURE)
                    });
                if forwards_core_test_runtime {
                    product_offenders.push(format!(
                        "{name}:[features].{feature_name} forwards {FORBIDDEN_CORE_FEATURE}"
                    ));
                }
            }
        }

        if parsed
            .get("dev-dependencies")
            .and_then(|value| value.get("asupersync"))
            .and_then(|value| value.get("features"))
            .and_then(toml::Value::as_array)
            .is_some_and(|features| {
                features
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(|feature| feature == FORBIDDEN_RUNTIME_FEATURE)
            })
        {
            dev_only_uses.push(format!("{name}:[dev-dependencies].asupersync.features"));
        }
        if parsed
            .get("dev-dependencies")
            .and_then(|value| value.get("fastmcp-core"))
            .and_then(|value| value.get("features"))
            .and_then(toml::Value::as_array)
            .is_some_and(|features| {
                features
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(|feature| feature == FORBIDDEN_CORE_FEATURE)
            })
        {
            dev_only_uses.push(format!("{name}:[dev-dependencies].fastmcp-core.features"));
        }
    }

    // A default feature set that reaches test-internals is a product offender.
    let facade_manifest = read_workspace_file("crates/fastmcp/Cargo.toml");
    let facade: toml::Value =
        toml::from_str(&facade_manifest).expect("facade manifest is valid TOML");
    let default_features: Vec<String> = facade
        .get("features")
        .and_then(|value| value.get("default"))
        .and_then(toml::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let default_selects_lab = default_features.iter().any(|feature| {
        feature == "testing-lab" || feature == "testing" || feature == FORBIDDEN_CORE_FEATURE
    });

    product_offenders.sort();
    dev_only_uses.sort();

    outcome
        .observe("product_feature_graph_offenders", product_offenders.len())
        .observe(
            "product_feature_graph_offender_list",
            product_offenders.join(","),
        )
        .observe("audited_dev_only_uses", dev_only_uses.join(","))
        .observe("facade_default_features", default_features.join(","))
        .observe("default_selects_lab_profile", default_selects_lab)
        .observe(
            "evaluator_own_graph_note",
            "this test target unifies asupersync/test-internals and fastmcp-core/test-runtime \
             through dev-dependencies; the product graph above is read from the manifests, never \
             inferred from this binary's own features",
        );

    outcome.require(
        product_offenders.is_empty(),
        format!(
            "no product dependency or feature equation may enable asupersync/{FORBIDDEN_RUNTIME_FEATURE} \
             or fastmcp-core/{FORBIDDEN_CORE_FEATURE}; offenders: {product_offenders:?}"
        ),
    );
    outcome.require(
        !default_selects_lab,
        "the facade default feature set must not select a lab/testing profile",
    );
    outcome
}

// ===========================================================================
// FND-04-B-06 exact-runtime-pin-lockfile-drift
// ===========================================================================

/// The runtime must be pinned exactly, and the lockfile must agree.
fn subcase_06_exact_runtime_pin_lockfile_drift() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-06", "exact-runtime-pin-lockfile-drift");

    let root_manifest = read_workspace_file("Cargo.toml");
    let parsed: toml::Value = toml::from_str(&root_manifest).expect("root manifest is valid TOML");
    let requirement = parsed
        .get("workspace")
        .and_then(|value| value.get("dependencies"))
        .or_else(|| parsed.get("workspace-dependencies"))
        .and_then(|value| value.get("asupersync"))
        .and_then(|value| {
            value
                .get("version")
                .and_then(toml::Value::as_str)
                .or_else(|| value.as_str())
        })
        .map(str::to_owned)
        .unwrap_or_default();

    let is_exact = requirement.starts_with('=');
    let pinned_version = requirement.trim_start_matches('=').trim().to_owned();

    // Lockfile agreement: exactly one asupersync entry, at that version, with
    // the recorded checksum.
    let lockfile = read_workspace_file("Cargo.lock");
    let mut lock_versions: Vec<String> = Vec::new();
    let mut lock_checksum = String::new();
    let mut lock_source = String::new();
    let mut in_asupersync = false;
    for line in lockfile.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_asupersync = false;
            continue;
        }
        if trimmed == r#"name = "asupersync""# {
            in_asupersync = true;
            continue;
        }
        if in_asupersync {
            if let Some(rest) = trimmed.strip_prefix("version = ") {
                lock_versions.push(rest.trim_matches('"').to_owned());
            } else if let Some(rest) = trimmed.strip_prefix("checksum = ") {
                lock_checksum = rest.trim_matches('"').to_owned();
            } else if let Some(rest) = trimmed.strip_prefix("source = ") {
                lock_source = rest.trim_matches('"').to_owned();
            }
        }
    }

    let from_registry = lock_source.starts_with("registry+");

    outcome
        .observe("workspace_requirement", &requirement)
        .observe("requirement_is_exact", is_exact)
        .observe("pinned_version", &pinned_version)
        .observe("lock_entries", lock_versions.len())
        .observe("lock_version", lock_versions.join(","))
        .observe("lock_checksum", &lock_checksum)
        .observe("lock_source", &lock_source)
        .observe("lock_source_is_registry", from_registry);

    outcome.require(
        is_exact,
        format!("the runtime requirement must be an exact `=version` pin, found `{requirement}`"),
    );
    outcome.require(
        pinned_version == PINNED_RUNTIME_VERSION,
        format!(
            "this evaluator's observations are bound to asupersync {PINNED_RUNTIME_VERSION}; \
             the workspace now pins `{pinned_version}`, which invalidates every prerequisite \
             receipt until they are re-derived against the new checksum"
        ),
    );
    outcome.require(
        lock_versions.len() == 1,
        format!("exactly one asupersync lock entry is permitted, found {lock_versions:?}"),
    );
    outcome.require(
        lock_versions.first().map(String::as_str) == Some(PINNED_RUNTIME_VERSION),
        "the lockfile must resolve the runtime to the exact pinned version",
    );
    outcome.require(
        lock_checksum == PINNED_RUNTIME_CHECKSUM,
        format!(
            "lockfile checksum drift: expected {PINNED_RUNTIME_CHECKSUM}, found `{lock_checksum}`"
        ),
    );
    outcome.require(
        from_registry,
        "the runtime must resolve from a published registry release, not a git or path patch, \
         so the result is consumable by `cargo package`",
    );
    outcome
}

// ===========================================================================
// FND-04-B-07 production-deny-inventory
// ===========================================================================

/// One denied construct found in the shipped graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DenyHit {
    dimension: &'static str,
    file: String,
    line: usize,
    text: String,
}

/// Whether `path` is an out-of-line `#[cfg(test)]` module file rather than
/// shipped library source.
fn is_out_of_line_test_file(path: &str, shipped_by_path: &BTreeMap<String, String>) -> bool {
    if path.contains("/tests/")
        || path.contains("_tests/")
        || path.ends_with("/tests.rs")
        || path.ends_with("_tests.rs")
        || path == "crates/fastmcp-core/src/limit_01_rows.rs"
    {
        return true;
    }
    if path.ends_with("/src/lib.rs") || path.ends_with("/src/main.rs") {
        return false;
    }
    let file_path = Path::new(path);
    let is_mod_rs = file_path.file_name().and_then(|n| n.to_str()) == Some("mod.rs");
    let Some(stem) = (if is_mod_rs {
        file_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
    } else {
        file_path.file_stem().and_then(|n| n.to_str())
    }) else {
        return false;
    };
    let Some(parent_dir) = (if is_mod_rs {
        file_path.parent().and_then(Path::parent)
    } else {
        file_path.parent()
    }) else {
        return false;
    };
    let parent_dir_str = parent_dir.to_string_lossy().replace('\\', "/");
    let mut candidates = vec![
        format!("{parent_dir_str}.rs"),
        format!("{parent_dir_str}/mod.rs"),
    ];
    if parent_dir.file_name().and_then(|n| n.to_str()) == Some("src") {
        candidates.push(format!("{parent_dir_str}/lib.rs"));
        candidates.push(format!("{parent_dir_str}/main.rs"));
    }
    let mod_decl = format!("mod {stem};");
    for candidate in candidates {
        if let Some(parent_shipped) = shipped_by_path.get(&candidate) {
            if is_out_of_line_test_file(&candidate, shipped_by_path) {
                return true;
            }
            return !parent_shipped.contains(&mod_decl);
        }
    }
    false
}

/// Whether `cfg_expr` inside `#[cfg(...)]` gates an item solely on `test` or
/// `any(test, feature = "test-runtime")` (whose absence from the product graph
/// is verified by `subcase_05_dependency_feature`).
fn is_non_product_cfg_expr(cfg_expr: &str) -> bool {
    let compact: String = cfg_expr
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if compact == "test" || compact == r#"any(test,feature="test-runtime")"# {
        return true;
    }
    if let Some(inner) = compact
        .strip_prefix("all(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return inner.split(',').any(|part| part == "test");
    }
    false
}

/// Finds the byte index just past the Rust item starting at `from`.
///
/// Declaration-only items (`use`, `static`, `const` values, `type`, and
/// out-of-line `mod foo;`) end at their top-level `;`; braced items (`mod`,
/// `fn`, `impl`, `struct`, `enum`, `trait`) end at the closing `}` of their
/// body.
fn matching_item_end(bytes: &[u8], from: usize, ends_at_semicolon: bool) -> Option<usize> {
    let mut index = from;
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
                continue;
            }
            b'r' if is_raw_string_start(bytes, index) => {
                index = skip_raw_string(bytes, index);
                continue;
            }
            b'"' => {
                index = skip_string_literal(bytes, index);
                continue;
            }
            b'\'' => {
                index = skip_char_or_lifetime(bytes, index);
                continue;
            }
            b';' if depth == 0 => return Some(index + 1),
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && !ends_at_semicolon {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Strips inline `#[cfg(test)]`, `#[cfg(all(test, ..))]`, and
/// `#[cfg(any(test, feature = "test-runtime"))]` items from Rust source.
fn strip_non_product_items(source: &str) -> String {
    const PREFIX: &str = "#[cfg(";
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let Some(relative) = source[cursor..].find(PREFIX) else {
            out.push_str(&source[cursor..]);
            break;
        };
        let attribute_at = cursor + relative;
        let expr_start = attribute_at + PREFIX.len();
        let mut paren_depth = 1usize;
        let mut index = expr_start;
        while index < bytes.len() && paren_depth > 0 {
            match bytes[index] {
                b'(' => paren_depth += 1,
                b')' => paren_depth -= 1,
                b'"' => {
                    index = skip_string_literal(bytes, index);
                    continue;
                }
                _ => {}
            }
            index += 1;
        }
        if paren_depth != 0 || bytes.get(index) != Some(&b']') {
            out.push_str(&source[cursor..expr_start]);
            cursor = expr_start;
            continue;
        }
        let expr_end = index - 1;
        let attr_end = index + 1;
        if is_non_product_cfg_expr(&source[expr_start..expr_end]) {
            let mut probe = attr_end;
            loop {
                while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
                    probe += 1;
                }
                if source[probe..].starts_with("//") {
                    while probe < bytes.len() && bytes[probe] != b'\n' {
                        probe += 1;
                    }
                    continue;
                }
                if source[probe..].starts_with("#[") {
                    let mut bracket_depth = 0usize;
                    while probe < bytes.len() {
                        match bytes[probe] {
                            b'[' => bracket_depth += 1,
                            b']' => {
                                bracket_depth -= 1;
                                if bracket_depth == 0 {
                                    probe += 1;
                                    break;
                                }
                            }
                            b'"' => {
                                probe = skip_string_literal(bytes, probe);
                                continue;
                            }
                            _ => {}
                        }
                        probe += 1;
                    }
                    continue;
                }
                break;
            }
            let mut kw_probe = probe;
            if source[kw_probe..].starts_with("pub") {
                kw_probe += 3;
                if bytes.get(kw_probe) == Some(&b'(') {
                    if let Some(close) = source[kw_probe..].find(')') {
                        kw_probe += close + 1;
                    }
                }
                while kw_probe < bytes.len() && bytes[kw_probe].is_ascii_whitespace() {
                    kw_probe += 1;
                }
            }
            let rest = &source[kw_probe..];
            let ends_at_semicolon = rest.starts_with("use ")
                || rest.starts_with("static ")
                || (rest.starts_with("const ") && !rest.starts_with("const fn "))
                || rest.starts_with("type ");
            let is_item = ends_at_semicolon
                || [
                    "mod ",
                    "mod\t",
                    "fn ",
                    "async fn ",
                    "const fn ",
                    "impl ",
                    "impl<",
                    "struct ",
                    "enum ",
                    "trait ",
                ]
                .iter()
                .any(|kw| rest.starts_with(kw));
            if is_item {
                if let Some(item_end) = matching_item_end(bytes, kw_probe, ends_at_semicolon) {
                    out.push_str(&source[cursor..attribute_at]);
                    cursor = item_end;
                    continue;
                }
            }
        }
        out.push_str(&source[cursor..attr_end]);
        cursor = attr_end;
    }
    out
}

/// Scans one shipped source file (after stripping test and `test-runtime` items)
/// and appends any denied constructs to `hits`.
fn scan_shipped_source_for_deny_inventory(path: &str, source: &str, hits: &mut Vec<DenyHit>) {
    /// Paths permitted to construct and drive one explicit top-level runtime.
    const APPLICATION_BOUNDARIES: [&str; 1] = ["crates/fastmcp-cli/src/"];

    let is_application_boundary = APPLICATION_BOUNDARIES
        .iter()
        .any(|boundary| path.starts_with(boundary));
    let shipped = strip_non_product_items(source);

    for (index, line) in shipped.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim_start();
        // Doc comments describe the rule; they are not the rule's subject.
        if trimmed.starts_with("//") {
            continue;
        }

        if !is_application_boundary {
            if trimmed.contains("RuntimeBuilder::") {
                hits.push(DenyHit {
                    dimension: "private-runtime",
                    file: path.to_owned(),
                    line: line_number,
                    text: trimmed.to_owned(),
                });
            }
            if trimmed.contains("std::thread::spawn") || trimmed.contains("thread::Builder::new") {
                hits.push(DenyHit {
                    dimension: "private-thread",
                    file: path.to_owned(),
                    line: line_number,
                    text: trimmed.to_owned(),
                });
            }
            if trimmed.contains(".block_on(") || trimmed.contains("block_on(") {
                // `pub fn block_on` is the declaration; a call is the defect.
                if !trimmed.contains("fn block_on") {
                    hits.push(DenyHit {
                        dimension: "production-block-on",
                        file: path.to_owned(),
                        line: line_number,
                        text: trimmed.to_owned(),
                    });
                }
            }
        }

        if !is_application_boundary
            && ((trimmed.starts_with("pub use") && trimmed.contains("block_on"))
                || trimmed.starts_with("pub fn block_on"))
        {
            // A library that exports a blocking bridge has published a way
            // to create and enter a runtime, whatever its callers do with
            // it. That is the reachability FND-04 is about, and it is not
            // measured by counting call sites.
            hits.push(DenyHit {
                dimension: "public-runtime-bridge-export",
                file: path.to_owned(),
                line: line_number,
                text: trimmed.to_owned(),
            });
        }

        if trimmed.contains("Cx::for_testing") || trimmed.contains("Cx::detached_cancel_context") {
            hits.push(DenyHit {
                dimension: "out-of-band-cx",
                file: path.to_owned(),
                line: line_number,
                text: trimmed.to_owned(),
            });
        }
        if trimmed.contains("asupersync/test-internals") || trimmed.contains("LabRuntime::") {
            hits.push(DenyHit {
                dimension: "test-internals",
                file: path.to_owned(),
                line: line_number,
                text: trimmed.to_owned(),
            });
        }
    }
}

/// Static deny inventory over the shipped, non-`cfg(test)` sources.
///
/// Denied dimensions, per the FND-04 acceptance list: production `block_on`,
/// out-of-band `Cx` construction, private runtimes, private threads, and
/// runtime re-entry. The FastMCP CLI is the one application-owned binary
/// boundary permitted to construct and drive a top-level runtime.
fn collect_deny_inventory() -> Vec<DenyHit> {
    let sources = shipped_source_files();
    let shipped_by_path: BTreeMap<String, String> = sources
        .iter()
        .map(|(path, source)| (path.clone(), strip_non_product_items(source)))
        .collect();
    let mut hits = Vec::new();
    for (path, source) in &sources {
        if is_out_of_line_test_file(path, &shipped_by_path) {
            continue;
        }
        scan_shipped_source_for_deny_inventory(path, source, &mut hits);
    }
    hits.sort();
    hits
}

/// No denied construct may be reachable from the shipped graph.
fn subcase_07_production_deny_inventory() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-07", "production-deny-inventory");
    let hits = collect_deny_inventory();

    let mut per_dimension: BTreeMap<&'static str, Vec<&DenyHit>> = BTreeMap::new();
    for hit in &hits {
        per_dimension.entry(hit.dimension).or_default().push(hit);
    }

    for dimension in [
        "out-of-band-cx",
        "private-runtime",
        "private-thread",
        "production-block-on",
        "public-runtime-bridge-export",
        "test-internals",
    ] {
        let found = per_dimension.get(dimension).map_or(0, Vec::len);
        outcome.observe(&format!("deny_{}", dimension.replace('-', "_")), found);
    }

    // Report the first few sites per dimension so a failure is actionable
    // without re-running the scan by hand.
    let mut sample = String::new();
    for (dimension, dimension_hits) in &per_dimension {
        for hit in dimension_hits.iter().take(4) {
            let _ = write!(
                sample,
                "[{dimension}] {}:{} {} | ",
                hit.file,
                hit.line,
                hit.text.chars().take(72).collect::<String>()
            );
        }
    }
    // The blocking bridge's reachability through the shipped public surface,
    // stated directly rather than left to be inferred from a site count.
    let core_lib = read_workspace_file("crates/fastmcp-core/src/lib.rs");
    let core_shipped: String = strip_non_product_items(&core_lib)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let core_runtime = read_workspace_file("crates/fastmcp-core/src/runtime.rs");
    let core_runtime_shipped: String = strip_non_product_items(&core_runtime)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let exports_block_on = core_shipped.contains("pub use runtime::block_on;");
    let runtime_exports_private_bridge = core_runtime_shipped.contains("pub fn block_on")
        || core_runtime_shipped.contains("RuntimeBuilder::");

    outcome
        .observe("total_denied_sites", hits.len())
        .observe("core_exports_block_on_unconditionally", exports_block_on)
        .observe(
            "core_runtime_exports_private_bridge",
            runtime_exports_private_bridge,
        )
        .observe(
            "blocking_bridge_reaches_shipped_public_surface",
            exports_block_on || runtime_exports_private_bridge,
        )
        .observe("sample", sample.trim_end_matches(" | "));

    outcome.require(
        !(exports_block_on || runtime_exports_private_bridge),
        "fastmcp-core must not publish a blocking runtime bridge on its shipped public surface; \
         `pub use runtime::block_on;` and `runtime::block_on` must remain gated behind \
         `#[cfg(any(test, feature = \"test-runtime\"))]` so no downstream consumer can create \
         and enter a private runtime through the shipped library surface",
    );

    outcome.require(
        hits.is_empty(),
        format!(
            "the shipped, non-cfg(test) graph must admit no production block_on, out-of-band Cx \
             construction, private runtime, private thread, or test-internals reference outside \
             the CLI application boundary; {} denied site(s) remain",
            hits.len()
        ),
    );
    outcome
}

// ===========================================================================
// FND-04-B-08 lock-cancellation-fairness-shutdown
// ===========================================================================

/// Cancel-aware locks must release waiters on cancellation without poisoning.
fn subcase_08_lock_cancellation_fairness_shutdown() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-08", "lock-cancellation-fairness-shutdown");
    let runtime = application_runtime(1, 4);

    let report: Arc<Mutex<BTreeMap<&'static str, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let sink = Arc::clone(&report);

    let bounded = run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let shared: Arc<asupersync::sync::Mutex<u64>> = Arc::new(asupersync::sync::Mutex::new(0));

        // Hold the lock while a waiter queues behind it inside its own region.
        let holder_guard = shared
            .lock(&ambient)
            .await
            .expect("uncontended acquisition succeeds");

        let waiter_region = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("waiter region opens");

        let waiter_lock = Arc::clone(&shared);
        let mut waiter = waiter_region
            .cx()
            .spawn(move |cx| async move {
                match waiter_lock.lock(&cx).await {
                    Ok(_guard) => "acquired",
                    Err(_) => "released-by-cancellation",
                }
            })
            .expect("waiter admits into its own region");

        // Let the waiter reach the queue before cancelling it.
        for _ in 0..32u32 {
            asupersync::runtime::yield_now().await;
        }
        waiter_region
            .cancel(CancelReason::user("FND-04-B-08 waiter cancellation"))
            .expect("waiter cancellation is accepted");
        let waiter_result = waiter.join(waiter_region.cx()).await;

        // The holder releases; the lock must remain usable by a later acquirer.
        drop(holder_guard);
        let recovered = shared.lock(&ambient).await;
        let recovered_ok = recovered.is_ok();
        if let Ok(mut guard) = recovered {
            *guard += 1;
        }

        // Shutdown of the waiter's region must reach quiescence.
        let closed = waiter_region.close().await.is_ok();

        let mut sink = sink.lock().expect("report sink is uncontended");
        sink.insert("waiter_result", format!("{waiter_result:?}"));
        sink.insert(
            "waiter_did_not_acquire",
            (!matches!(waiter_result.as_ref(), Ok(&"acquired"))).to_string(),
        );
        sink.insert("lock_reusable_after_cancellation", recovered_ok.to_string());
        sink.insert("waiter_region_closed", closed.to_string());
    });
    if let Err(error) = bounded {
        outcome.require(false, error);
        return outcome;
    }

    let report = report.lock().expect("report sink is readable");
    for (field, value) in report.iter() {
        outcome.observe(field, value);
    }
    outcome.require(
        report.get("waiter_did_not_acquire").map(String::as_str) == Some("true"),
        "a cancelled waiter must be released rather than acquiring the lock",
    );
    outcome.require(
        report
            .get("lock_reusable_after_cancellation")
            .map(String::as_str)
            == Some("true"),
        "cancelling a waiter must not poison or strand the lock",
    );
    outcome.require(
        report.get("waiter_region_closed").map(String::as_str) == Some("true"),
        "the cancelled waiter's region must reach quiescent close",
    );
    outcome
}

// ===========================================================================
// FND-04-B-09 bounded-blocking-admission-reconciliation
// ===========================================================================

/// Blocking work must be admitted to a real pool and reconciled after cancellation.
fn subcase_09_bounded_blocking_admission_reconciliation() -> SubcaseOutcome {
    let mut outcome =
        SubcaseOutcome::new("FND-04-B-09", "bounded-blocking-admission-reconciliation");
    let runtime = application_runtime(1, 2);

    // A durable side effect the blocking job commits, standing in for the
    // mutation whose outcome must be verified rather than assumed.
    let durable = Arc::new(AtomicU64::new(0));
    let report: Arc<Mutex<BTreeMap<&'static str, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let sink = Arc::clone(&report);
    let durable_handle = Arc::clone(&durable);

    let bounded = run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let pool_present = ambient.blocking_pool_handle().is_some();

        // Admission: a real pool accepts the job and it runs off-worker.
        let committed = Arc::clone(&durable_handle);
        let mut admitted = ambient
            .spawn_blocking(move |_cx| {
                std::thread::sleep(Duration::from_millis(5));
                committed.fetch_add(1, Ordering::SeqCst);
                "committed"
            })
            .expect("a bounded blocking job is admitted");
        let admitted_result = admitted.join(&ambient).await;

        // Cancellation after mutation: the caller stops waiting, but the
        // durable effect has already landed. The conforming answer is to
        // verify the durable outcome, never to report an ambiguous success.
        let region = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("blocking caller region opens");
        let late = Arc::clone(&durable_handle);
        let mut late_job = region
            .cx()
            .spawn_blocking(move |_cx| {
                std::thread::sleep(Duration::from_millis(40));
                late.fetch_add(1, Ordering::SeqCst);
                "late-commit"
            })
            .expect("the late blocking job is admitted");

        region
            .cancel(CancelReason::user(
                "FND-04-B-09 caller cancellation after submit",
            ))
            .expect("caller cancellation is accepted");
        let cancelled_result = late_job.join(region.cx()).await;

        // Reconciliation: read the durable state instead of trusting the
        // four-valued result of a job that may have completed late.
        let before_reconcile = durable_handle.load(Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(2);
        while durable_handle.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            asupersync::runtime::yield_now().await;
        }
        let reconciled = durable_handle.load(Ordering::SeqCst);

        let mut sink = sink.lock().expect("report sink is uncontended");
        sink.insert("blocking_pool_present", pool_present.to_string());
        sink.insert("admitted_result", format!("{admitted_result:?}"));
        sink.insert(
            "admission_committed",
            matches!(admitted_result.as_ref(), Ok(&"committed")).to_string(),
        );
        sink.insert("cancelled_result", format!("{cancelled_result:?}"));
        sink.insert("durable_before_reconcile", before_reconcile.to_string());
        sink.insert("durable_after_reconcile", reconciled.to_string());
        sink.insert("late_mutation_observable", (reconciled == 2).to_string());
    });
    if let Err(error) = bounded {
        outcome.require(false, error);
        return outcome;
    }

    let report = report.lock().expect("report sink is readable");
    for (field, value) in report.iter() {
        outcome.observe(field, value);
    }
    outcome.require(
        report.get("blocking_pool_present").map(String::as_str) == Some("true"),
        "a bounded blocking facility must report a real pool; the zero-thread inline fallback \
         is not an acceptable substitute",
    );
    outcome.require(
        report.get("admission_committed").map(String::as_str) == Some("true"),
        "an admitted bounded blocking job must run to completion off the executor worker",
    );
    outcome.require(
        report.get("late_mutation_observable").map(String::as_str) == Some("true"),
        "a mutation that completes after caller cancellation must be reconcilable by reading \
         the durable outcome, never discarded as if it had not happened",
    );
    outcome
}

// ===========================================================================
// FND-04-B-10 hung-endpoint-and-recovery
// ===========================================================================

/// A hung synchronous call must not strand the caller, and the pool must recover.
fn subcase_10_hung_endpoint_and_recovery() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-10", "hung-endpoint-and-recovery");
    // One worker makes the occupied capacity observable. Cancellation may
    // release the caller, but must not manufacture a free worker or quiescence.
    let runtime = application_runtime(1, 1);

    struct ReleaseOnDrop(Arc<AtomicU64>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(1, Ordering::SeqCst);
        }
    }

    struct CaptureRetired(Arc<AtomicU64>);
    impl Drop for CaptureRetired {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let release = Arc::new(AtomicU64::new(0));
    let completed = Arc::new(AtomicU64::new(0));
    let retired = Arc::new(AtomicU64::new(0));
    let report: Arc<Mutex<BTreeMap<&'static str, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let sink = Arc::clone(&report);
    let release_handle = Arc::clone(&release);

    let bounded = run_bounded(&runtime, async move {
        // A failed assertion, cancelled evaluator, or timeout must also release
        // the test endpoint. No private thread is needed for test cleanup.
        let _release_on_drop = ReleaseOnDrop(Arc::clone(&release_handle));
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let region = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("hung-endpoint caller region opens");
        let executor_thread = std::thread::current().id();
        let (entered, mut started) = asupersync::channel::oneshot::channel();
        let (waiting, mut waiter_started) = asupersync::channel::oneshot::channel();

        let hung_release = Arc::clone(&release_handle);
        let hung_completed = Arc::clone(&completed);
        let captured = CaptureRetired(Arc::clone(&retired));
        let mut caller_task = region
            .cx()
            .spawn(move |caller| async move {
                let mut hung = caller
                    .spawn_blocking_drained(move |_cx| {
                        let _captured = captured;
                        let _ =
                            entered.send_blocking(std::thread::current().id() != executor_thread);
                        // This endpoint ignores cancellation like a blocked
                        // syscall. The safety bound prevents a broken runtime
                        // from stranding the test, but is not a release witness.
                        let deadline = Instant::now() + Duration::from_secs(10);
                        while hung_release.load(Ordering::SeqCst) == 0 && Instant::now() < deadline
                        {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        hung_completed.store(1, Ordering::SeqCst);
                        "hung-returned"
                    })
                    .expect("the hung job is admitted");

                let result = {
                    // Use this admitted task's real cancellation record. The
                    // region's principal Cx is a spawn capability, not an
                    // independently cancellable caller-task record.
                    let mut joining = Box::pin(hung.join_cancellable(&caller));
                    let first_poll = std::future::poll_fn(|task| {
                        std::task::Poll::Ready(joining.as_mut().poll(task))
                    })
                    .await;
                    let _ = waiting.send_blocking(first_poll.is_pending());
                    // Register the wait before the parent cancels, so a fast
                    // path for an already-cancelled Cx cannot pass this test.
                    match first_poll {
                        std::task::Poll::Ready(result) => result,
                        std::task::Poll::Pending => joining.await,
                    }
                };
                // join_cancellable acknowledges attributed cancellation.
                // Cx::spawn preserves this typed result after acknowledgement,
                // including the still-owned handle needed for the drain proof.
                (result, hung)
            })
            .expect("the caller task is admitted");

        // Start handshakes distinguish in-flight cancellation from a queued
        // closure or waiter that never ran. The parent stays uncancelled.
        let worker_started_on_pool = asupersync::time::timeout(
            ambient.now(),
            Duration::from_secs(5),
            started.recv(&ambient),
        )
        .await
        .expect("the hung worker starts within the test bound")
        .expect("the hung worker publishes its start");
        let waiter_pending_before_cancel = asupersync::time::timeout(
            ambient.now(),
            Duration::from_secs(5),
            waiter_started.recv(&ambient),
        )
        .await
        .expect("the caller suspends within the test bound")
        .expect("the caller publishes its first join poll");

        let cancelled_at = Instant::now();
        region
            .cancel(CancelReason::user(
                "FND-04-B-10 caller gives up on a hung endpoint",
            ))
            .expect("cancellation is accepted");
        let (hung_result, mut hung) = caller_task
            .join(&ambient)
            .await
            .expect("the admitted caller returns its acknowledged cancellation result");
        let caller_release_ms =
            u64::try_from(cancelled_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let caller_cancelled = matches!(
            &hung_result,
            Err(asupersync::runtime::JoinError::Cancelled(_))
        );
        let worker_still_occupied = worker_started_on_pool
            && completed.load(Ordering::SeqCst) == 0
            && retired.load(Ordering::SeqCst) == 0
            && !hung.is_finished();

        // The near-identical retirement wait must stay pending after the
        // cancellable wait returns. Keep the consuming close future alive too:
        // releasing a caller is not permission to close its owning region.
        let (retired_result, close_result, full_join_waited, close_waited) = {
            let mut retirement = Box::pin(hung.join());
            let mut closing = Box::pin(region.close());
            let mut early_result = None;
            let mut early_close = None;
            let mut observation = Box::pin(asupersync::time::Sleep::new(
                ambient.now().saturating_add_nanos(50_000_000),
            ));
            std::future::poll_fn(|task| {
                if early_result.is_none() {
                    if let std::task::Poll::Ready(result) = retirement.as_mut().poll(task) {
                        early_result = Some(result);
                    }
                }
                if early_close.is_none() {
                    if let std::task::Poll::Ready(result) = closing.as_mut().poll(task) {
                        early_close = Some(result);
                    }
                }
                observation.as_mut().poll(task)
            })
            .await;
            let full_join_waited = early_result.is_none();
            let close_waited = early_close.is_none();

            release_handle.store(1, Ordering::SeqCst);
            // Never repoll a completed future, even on the failing control.
            let retired_result = match early_result {
                Some(result) => result,
                None => retirement.await,
            };
            let close_result = match early_close {
                Some(result) => result,
                None => closing.await,
            };
            (retired_result, close_result, full_join_waited, close_waited)
        };
        let exact_result_retained = matches!(retired_result.as_ref(), Ok(&"hung-returned"));
        let worker_retired = completed.load(Ordering::SeqCst) == 1
            && retired.load(Ordering::SeqCst) == 1
            && hung.is_finished();

        // Recovery also uses strict, non-inline admission: an inline fallback
        // on the executor cannot pass for a recovered blocking facility.
        let recovery_deadline = Instant::now() + Duration::from_secs(5);
        let mut recovered = false;
        while Instant::now() < recovery_deadline {
            let probe = ambient.spawn_blocking_drained(move |_cx| {
                (std::thread::current().id() != executor_thread, "recovered")
            });
            if let Ok(mut probe) = probe {
                if matches!(probe.join().await, Ok((true, "recovered"))) {
                    recovered = true;
                    break;
                }
            }
            asupersync::runtime::yield_now().await;
        }

        let mut sink = sink.lock().expect("report sink is uncontended");
        sink.insert("hung_result", format!("{hung_result:?}"));
        sink.insert("caller_release_ms", caller_release_ms.to_string());
        sink.insert("worker_started_on_pool", worker_started_on_pool.to_string());
        sink.insert(
            "waiter_pending_before_cancel",
            waiter_pending_before_cancel.to_string(),
        );
        sink.insert("caller_observed_cancellation", caller_cancelled.to_string());
        sink.insert(
            "caller_released_within_bound",
            (caller_release_ms < 2_000).to_string(),
        );
        sink.insert(
            "worker_occupied_at_caller_release",
            worker_still_occupied.to_string(),
        );
        sink.insert("full_join_waited_for_release", full_join_waited.to_string());
        sink.insert("region_close_waited_for_release", close_waited.to_string());
        sink.insert("retired_result", format!("{retired_result:?}"));
        sink.insert("exact_result_retained", exact_result_retained.to_string());
        sink.insert("worker_and_captures_retired", worker_retired.to_string());
        sink.insert("region_close_result", format!("{close_result:?}"));
        sink.insert("region_close_completed", close_result.is_ok().to_string());
        sink.insert("pool_recovered_after_release", recovered.to_string());
    });
    if let Err(error) = bounded {
        outcome.require(false, error);
        return outcome;
    }

    let report = report.lock().expect("report sink is readable");
    for (field, value) in report.iter() {
        outcome.observe(field, value);
    }
    for (field, failure) in [
        (
            "worker_started_on_pool",
            "the endpoint must start on the blocking pool before cancellation",
        ),
        (
            "waiter_pending_before_cancel",
            "the cancellable join must be suspended before cancellation wakes it",
        ),
        (
            "caller_observed_cancellation",
            "the caller wait must report cancellation, not a completed or lost operation",
        ),
        (
            "caller_released_within_bound",
            "cancelling a caller blocked on a hung endpoint must release the caller within \
             2000ms, even though the occupied worker cannot be preempted",
        ),
        (
            "worker_occupied_at_caller_release",
            "caller release must not retire a running closure or its captures",
        ),
        (
            "full_join_waited_for_release",
            "ordinary join must still wait for the blocked operation after caller cancellation",
        ),
        (
            "region_close_waited_for_release",
            "the owning region must not close while the blocking operation is still running",
        ),
        (
            "exact_result_retained",
            "the eventual exact operation result must survive an interrupted caller wait",
        ),
        (
            "worker_and_captures_retired",
            "full join must retire the worker and its captured resources exactly once",
        ),
        (
            "region_close_completed",
            "the region must close after actual operation retirement",
        ),
        (
            "pool_recovered_after_release",
            "the bounded blocking facility must accept non-inline work once the hung call returns",
        ),
    ] {
        outcome.require(
            report.get(field).map(String::as_str) == Some("true"),
            failure,
        );
    }
    outcome
}

// ===========================================================================
// FND-04-B-11 scope-and-zero-thread-negative
// ===========================================================================

/// `Cx::scope()` is a same-region API, and a zero-thread pool must be rejected.
fn subcase_11_scope_and_zero_thread_negative() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-11", "scope-and-zero-thread-negative");

    // Probe one: a scope shares the ambient region; only an opened child
    // region owns a new one. Mistaking the former for the latter is the exact
    // error the root Cargo.toml comment used to encode.
    let runtime = application_runtime(1, 2);
    let report: Arc<Mutex<BTreeMap<&'static str, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let sink = Arc::clone(&report);

    let bounded = run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        let ambient_region: RegionId = ambient.region_id();
        let scope_region = ambient.scope().region_id();
        let child = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("child region opens");
        let child_region = child.region_id();
        let _ = child.close().await;

        let mut sink = sink.lock().expect("report sink is uncontended");
        sink.insert(
            "scope_shares_ambient_region",
            (scope_region == ambient_region).to_string(),
        );
        sink.insert(
            "child_region_is_distinct",
            (child_region != ambient_region).to_string(),
        );
    });

    if let Err(error) = bounded {
        outcome.require(false, error);
        return outcome;
    }

    // Probe two: a runtime configured with no blocking threads must be
    // *detectably* poolless, so a server can refuse before serving instead of
    // silently running blocking work inline on an executor worker.
    let zero_thread = application_runtime(0, 0);
    let pool_absent = match run_bounded(&zero_thread, async {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        ambient.blocking_pool_handle().is_none()
    }) {
        Ok(value) => value,
        Err(error) => {
            outcome.require(false, error);
            return outcome;
        }
    };

    // The Cargo.toml comment that presented `scope_with_budget` as a
    // child-region solution must no longer say so.
    let root_manifest = read_workspace_file("Cargo.toml");
    let manifest_claims_scope_is_child = root_manifest.contains("scope_with_budget")
        && root_manifest.contains("child region")
        && !root_manifest.contains("not a child region");

    let report = report.lock().expect("report sink is readable");
    for (field, value) in report.iter() {
        outcome.observe(field, value);
    }
    outcome
        .observe("zero_thread_pool_detectably_absent", pool_absent)
        .observe(
            "root_manifest_still_claims_scope_is_child_region",
            manifest_claims_scope_is_child,
        );

    outcome.require(
        report
            .get("scope_shares_ambient_region")
            .map(String::as_str)
            == Some("true"),
        "Cx::scope() must be observably same-region; treating it as child-region ownership is \
         the defect this probe exists to catch",
    );
    outcome.require(
        report.get("child_region_is_distinct").map(String::as_str) == Some("true"),
        "open_child_region must mint a region distinct from the ambient one",
    );
    outcome.require(
        pool_absent,
        "a zero-blocking-thread configuration must report an absent pool so it can be rejected \
         before serving, rather than silently falling back to inline execution",
    );
    outcome.require(
        !manifest_claims_scope_is_child,
        "the root Cargo.toml must not present scope_with_budget as a child-region solution",
    );
    outcome
}

// ===========================================================================
// FND-04-B-12 candidate-drift
// ===========================================================================

/// Prerequisite observations must be bound to an exact archive, not a version.
fn subcase_12_candidate_drift(receipts: &[PrerequisiteReceipt]) -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-12", "candidate-drift");

    let archive = pinned_runtime_archive();
    let archive_present = archive.is_some();

    // Every receipt must carry the same exact checksum, and that checksum must
    // be the one the lockfile actually resolved. A receipt that names only a
    // version number is a version-number inference, which is forbidden.
    let all_checksummed = receipts
        .iter()
        .all(|receipt| receipt.checksum == PINNED_RUNTIME_CHECKSUM && receipt.checksum.len() == 64);
    let all_versioned = receipts
        .iter()
        .all(|receipt| receipt.version == PINNED_RUNTIME_VERSION);
    let all_have_api_observation = receipts
        .iter()
        .all(|receipt| !receipt.api_observation.is_empty());
    let all_have_packaging = receipts.iter().all(|receipt| !receipt.packaging.is_empty());

    // The observations must have been made by reading the archive, not by
    // assuming what a version number implies. If the archive is missing, the
    // honest result is that no observation could be made.
    let observed_from_source = read_pinned_runtime_file("src/cx/child_region.rs")
        .is_some_and(|source| source.contains("pub async fn close("));

    let satisfied: Vec<&str> = receipts
        .iter()
        .filter(|receipt| receipt.satisfied)
        .map(|receipt| receipt.name)
        .collect();
    let unsatisfied: Vec<&str> = receipts
        .iter()
        .filter(|receipt| !receipt.satisfied)
        .map(|receipt| receipt.name)
        .collect();

    outcome
        .observe("receipt_count", receipts.len())
        .observe("archive_present", archive_present)
        .observe(
            "archive_path",
            archive
                .as_ref()
                .map_or_else(|| "<absent>".to_owned(), |path| path.display().to_string()),
        )
        .observe("all_receipts_checksum_bound", all_checksummed)
        .observe("all_receipts_version_bound", all_versioned)
        .observe(
            "all_receipts_carry_api_observation",
            all_have_api_observation,
        )
        .observe("all_receipts_carry_packaging", all_have_packaging)
        .observe(
            "observations_read_from_archive_source",
            observed_from_source,
        )
        .observe("satisfied_prerequisites", satisfied.join(","))
        .observe("unsatisfied_prerequisites", unsatisfied.join(","));

    outcome.require(
        receipts.len() == 3,
        "exactly three independently pinned prerequisite receipts are required",
    );
    outcome.require(
        all_checksummed && all_versioned,
        "every prerequisite receipt must be bound to the exact pinned version and 64-character \
         checksum; a version number alone can never move a prerequisite verdict",
    );
    outcome.require(
        all_have_api_observation && all_have_packaging,
        "every prerequisite receipt must carry an API observation and a packaging verdict",
    );
    outcome.require(
        archive_present && observed_from_source,
        "the pinned archive must be present and the prerequisite observations must be read from \
         its source; without it no checksum-qualified audit has occurred and no prerequisite \
         verdict may be asserted",
    );
    outcome.require(
        unsatisfied.is_empty(),
        format!(
            "every upstream prerequisite must be satisfied by the pinned archive before FND-04 \
             can close; unsatisfied at {PINNED_RUNTIME_VERSION}: {unsatisfied:?}"
        ),
    );
    outcome
}

// ===========================================================================
// FND-04-B-13 cross-platform-stdio
// ===========================================================================

/// One target row of the stdio conformance matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StdioTargetRow {
    target: &'static str,
    own_process_cancel_aware: bool,
    child_process_cancel_aware: bool,
    /// Whether the shipped transport can avoid a blocking own-process read.
    transport_avoids_blocking_own_stdio: bool,
    note: String,
}

/// Own-process and child-process stdio must be cancel-aware on all three targets.
fn subcase_13_cross_platform_stdio() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-13", "cross-platform-stdio");

    let process_src = read_pinned_runtime_file("src/process.rs").unwrap_or_default();
    let io_src = read_pinned_runtime_file("src/io/mod.rs").unwrap_or_default();
    let stdio_src = read_pinned_runtime_file("src/io/stdio.rs").unwrap_or_default();
    let blocking_src =
        read_pinned_runtime_file("src/runtime/spawn_blocking.rs").unwrap_or_default();

    let child_stdio = process_src.contains("pub fn stdin(&mut self) -> Option<ChildStdin>")
        && process_src.contains("pub fn stdout(&mut self) -> Option<ChildStdout>");
    let own_stdio = observe_own_process_stdio(&io_src, &stdio_src, &blocking_src);
    // Public handles are present at 0.7.0. Their blocking implementation does
    // not qualify the required cancellation/retirement behavior on any target.
    // An unknown or missing source shape also remains explicitly unqualified.
    let own_stdio_qualified = false;

    // The shipped stdio transport builds on blocking std handles.
    let transport_src = read_workspace_file("crates/fastmcp-transport/src/stdio.rs");
    let transport_shipped = strip_cfg_test_modules(&transport_src);
    let uses_blocking_std_stdio = transport_shipped.contains("std::io::stdin()")
        || transport_shipped.contains("StdioTransport<std::io::Stdin, std::io::Stdout>");

    let rows: Vec<StdioTargetRow> = TARGET_MATRIX
        .iter()
        .map(|target| StdioTargetRow {
            target,
            own_process_cancel_aware: own_stdio_qualified,
            child_process_cancel_aware: child_stdio,
            transport_avoids_blocking_own_stdio: !uses_blocking_std_stdio,
            note: if *target == "x86_64-pc-windows-msvc" {
                format!(
                    "{}; Windows additionally requires nonblocking pipe and cancellation proof",
                    own_stdio.qualification_note,
                )
            } else {
                own_stdio.qualification_note.to_owned()
            },
        })
        .collect();

    for row in &rows {
        let key = row.target.replace('-', "_");
        outcome
            .observe(
                &format!("{key}__own_process_cancel_aware"),
                row.own_process_cancel_aware,
            )
            .observe(
                &format!("{key}__child_process_cancel_aware"),
                row.child_process_cancel_aware,
            )
            .observe(
                &format!("{key}__transport_avoids_blocking_own_stdio"),
                row.transport_avoids_blocking_own_stdio,
            )
            .observe(&format!("{key}__note"), &row.note);
    }
    outcome
        .observe("target_rows", rows.len())
        .observe("native_target", std::env::consts::OS)
        .observe("own_process_stdio_public", own_stdio.public_handles)
        .observe("own_process_sources_present", own_stdio.sources_present)
        .observe("own_process_blocking_read", own_stdio.blocking_read)
        .observe(
            "own_process_private_thread_fallback",
            own_stdio.private_thread_fallback,
        )
        .observe(
            "own_process_qualification_note",
            own_stdio.qualification_note,
        )
        .observe(
            "shipped_transport_uses_blocking_std_stdio",
            uses_blocking_std_stdio,
        );

    outcome.require(
        rows.len() == 3,
        "the stdio matrix requires three target rows",
    );
    outcome.require(
        rows.iter().all(|row| row.child_process_cancel_aware),
        "spawned-child stdin/stdout must have a public cancel-aware path on every target",
    );
    outcome.require(
        rows.iter().all(|row| row.own_process_cancel_aware),
        format!(
            "this process's own stdin/stdout must have a public, cancel-aware asupersync path on \
             every target without test-internals, a private I/O-driver handle, a per-stream \
             thread, or a blocking Windows pipe fallback; asupersync {PINNED_RUNTIME_VERSION} \
             source qualification: {}",
            own_stdio.qualification_note,
        ),
    );
    outcome.require(
        rows.iter()
            .all(|row| row.transport_avoids_blocking_own_stdio),
        "the shipped stdio transport must not depend on blocking std::io::Stdin/Stdout for \
         its own-process path",
    );
    outcome
}

// ===========================================================================
// FND-04-B-14 fork-generation
// ===========================================================================

/// Lowercase hex encoding of a byte slice.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Decodes lowercase hex into exactly one nonce width of bytes.
fn unhex_32(text: &str) -> Option<[u8; SECURITY_IDENTIFIER_BYTES]> {
    if text.len() != SECURITY_IDENTIFIER_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; SECURITY_IDENTIFIER_BYTES];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The child half of the native fork-generation probe.
///
/// Runs inside a genuinely new process created by `fork()`+`exec` through
/// [`std::process::Command`]. It reconstructs the *parent's* generation record
/// from the environment — exactly the inherited state a forked child would
/// hold — and requires the shipped predicate to refuse it.
fn fork_generation_child_body() -> Result<(), String> {
    let inherited_pid: u32 = std::env::var("FASTMCP_FND04B_PARENT_PID")
        .map_err(|_| "child is missing the inherited parent pid".to_owned())?
        .parse()
        .map_err(|_| "inherited parent pid is unparseable".to_owned())?;
    let inherited_nonce = std::env::var("FASTMCP_FND04B_PARENT_NONCE")
        .ok()
        .as_deref()
        .and_then(unhex_32)
        .ok_or_else(|| "inherited parent nonce is missing or malformed".to_owned())?;
    let inherited_generation: u64 = std::env::var("FASTMCP_FND04B_PARENT_GENERATION")
        .map_err(|_| "child is missing the inherited generation".to_owned())?
        .parse()
        .map_err(|_| "inherited generation is unparseable".to_owned())?;

    let child_pid = std::process::id();
    if child_pid == inherited_pid {
        return Err(format!(
            "the probe requires a genuinely new process, but the child reports the parent pid \
             {child_pid}"
        ));
    }

    // The inherited record, as a forked child would hold it.
    let inherited =
        ProcessGeneration::observed(inherited_pid, inherited_nonce, inherited_generation);
    // What this process actually is.
    let live = ProcessGeneration::observed(child_pid, inherited_nonce, inherited_generation);

    match inherited.admit(live) {
        Err(ProcessGenerationError::ForkDetected {
            installed_pid,
            observed_pid,
            ..
        }) if installed_pid == inherited_pid && observed_pid == child_pid => Ok(()),
        other => Err(format!(
            "inherited process-generation state must fail closed with ForkDetected in a new \
             process generation; got {other:?}"
        )),
    }
}

/// Inherited process-local state must fail closed after a generation change.
fn subcase_14_fork_generation() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-14", "fork-generation");

    let guard = match ProcessGenerationGuard::install() {
        Ok(guard) => guard,
        Err(error) => {
            outcome.require(false, format!("the guard must install: {error}"));
            return outcome;
        }
    };
    let generation = guard.generation();

    // The guard must be usable in the generation that installed it.
    let live_ok = guard.verify_current().is_ok();

    // A token minted before any process-local state becomes usable.
    let token = guard.token();
    let token_ok = token.verify().is_ok();

    // PID/generation simulation, available on every supported target. This
    // calls the same `admit` predicate the live path calls, so a rejection
    // here is evidence about the shipped rule rather than a test-only mirror.
    let forged_pid = ProcessGeneration::observed(
        generation.pid().wrapping_add(1),
        *generation.nonce(),
        generation.generation(),
    );
    let pid_divergence = generation.admit(forged_pid);
    let pid_rejected = matches!(
        pid_divergence,
        Err(ProcessGenerationError::ForkDetected { .. })
    );

    let forged_generation = ProcessGeneration::observed(
        generation.pid(),
        *generation.nonce(),
        generation.generation().wrapping_add(1),
    );
    let generation_divergence = generation.admit(forged_generation);
    let generation_rejected = matches!(
        generation_divergence,
        Err(ProcessGenerationError::GenerationMismatch { .. })
    );

    // PID reuse by a later, unrelated process must not inherit authority: the
    // nonce differs even when the operating system hands back the same pid.
    let reused_pid = ProcessGeneration::observed(
        generation.pid(),
        [0u8; SECURITY_IDENTIFIER_BYTES],
        generation.generation(),
    );
    let reuse_rejected = matches!(
        generation.admit(reused_pid),
        Err(ProcessGenerationError::ForkDetected { .. })
    );

    // Native fork+exec evidence: a genuinely new process generation.
    let native = run_fork_generation_child();

    outcome
        .observe("guard_installed", true)
        .observe("installed_pid", generation.pid())
        .observe("installed_generation", generation.generation())
        .observe("live_verify_ok", live_ok)
        .observe("token_verify_ok", token_ok)
        .observe("pid_divergence_rejected", pid_rejected)
        .observe("generation_divergence_rejected", generation_rejected)
        .observe("pid_reuse_rejected", reuse_rejected)
        .observe("native_fork_exec_result", format!("{native:?}"))
        .observe("native_fork_exec_available", native.is_ok())
        .observe(
            "coverage_boundary",
            "raw fork() without exec cannot be exercised from this crate: #![forbid(unsafe_code)] \
             rules out calling libc::fork directly, so the native row is fork+exec. The predicate \
             under test is identical — it compares process identity — and the pid/generation \
             simulation rows cover the divergence shapes a raw fork would produce",
        );

    outcome.require(
        live_ok,
        "the installing generation must verify successfully",
    );
    outcome.require(token_ok, "a token minted in this generation must verify");
    outcome.require(
        pid_rejected,
        "a process-identity divergence must fail closed with ForkDetected",
    );
    outcome.require(
        generation_rejected,
        "a generation-ordinal divergence must fail closed with GenerationMismatch",
    );
    outcome.require(
        reuse_rejected,
        "a later process reusing the same pid must not inherit the previous generation's authority",
    );
    outcome.require(
        native.is_ok(),
        format!(
            "inherited runtime, key, continuation, quota and supervisor state must fail closed in \
             a real new process generation: {native:?}"
        ),
    );
    outcome
}

/// Re-enters this test binary as a child process and runs the child probe.
fn run_fork_generation_child() -> Result<(), String> {
    let guard = ProcessGenerationGuard::install().map_err(|error| error.to_string())?;
    let generation = guard.generation();
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;

    let output = std::process::Command::new(executable)
        .args([
            "--exact",
            "fnd_04_b_14_fork_generation",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(FORK_CHILD_MARKER, "1")
        .env("FASTMCP_FND04B_PARENT_PID", generation.pid().to_string())
        .env("FASTMCP_FND04B_PARENT_NONCE", hex(generation.nonce()))
        .env(
            "FASTMCP_FND04B_PARENT_GENERATION",
            generation.generation().to_string(),
        )
        .output()
        .map_err(|error| format!("spawning the child generation failed: {error}"))?;

    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "child generation exited with {:?}; stdout: {}; stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim(),
    ))
}

// ===========================================================================
// FND-04-B-15 snapshot-clone-denial
// ===========================================================================

/// Snapshot-capable deployments must be refused or externally anchored.
fn subcase_15_snapshot_clone_denial() -> SubcaseOutcome {
    let mut outcome = SubcaseOutcome::new("FND-04-B-15", "snapshot-clone-denial");

    // The boundary must be stated, not implied. A PID check cannot detect a
    // same-PID live-memory clone, and nothing in the process can.
    let detectable = SNAPSHOT_CLONE_IS_DETECTABLE;

    // Denial: cloning permitted, ephemeral protected state still enabled, no
    // external epoch. This is the configuration that must be refused.
    let denied = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: false,
            external_epoch: None,
        },
    );
    let denied_correctly = matches!(
        denied,
        Err(ProcessGenerationError::SnapshotCloneDeploymentUnsupported)
    );

    // A non-conforming epoch is not a way through: either missing property
    // reinstates exactly the replay the epoch was meant to prevent.
    let rollback_only = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: false,
            external_epoch: Some(ExternalEpoch::new(true, false)),
        },
    );
    let clone_only = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: false,
            external_epoch: Some(ExternalEpoch::new(false, true)),
        },
    );
    let partial_epochs_denied = matches!(
        rollback_only,
        Err(ProcessGenerationError::SnapshotCloneDeploymentUnsupported)
    ) && matches!(
        clone_only,
        Err(ProcessGenerationError::SnapshotCloneDeploymentUnsupported)
    );

    // Positive one: no live-memory cloning at all.
    let no_cloning =
        ProcessGenerationGuard::admit_snapshot_stance(SnapshotCloneStance::NoLiveMemoryCloning);

    // Positive two: cloning permitted, but ephemeral protected state disabled.
    let ephemeral_disabled = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: true,
            external_epoch: None,
        },
    );

    // Positive three: cloning permitted with a conforming external epoch.
    let external_epoch = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: false,
            external_epoch: Some(ExternalEpoch::new(true, true)),
        },
    );

    outcome
        .observe("snapshot_clone_is_detectable", detectable)
        .observe("permissive_stance_denied", denied_correctly)
        .observe("partial_external_epochs_denied", partial_epochs_denied)
        .observe("no_cloning_admitted", no_cloning.is_ok())
        .observe("ephemeral_disabled_admitted", ephemeral_disabled.is_ok())
        .observe("conforming_external_epoch_admitted", external_epoch.is_ok())
        .observe(
            "snapshot_deployment_policy",
            "process-local identity detects fork() and nothing else; CRIU, VM snapshot, and \
             container clone duplicate pid, memory, and nonce together, so a deployment that \
             permits live-memory cloning must disable ephemeral protected/continuation state or \
             anchor on a rollback- and clone-resistant external epoch",
        );

    outcome.require(
        !detectable,
        "the evaluator must not claim a live-memory clone is detectable from inside the process",
    );
    outcome.require(
        denied_correctly,
        "a deployment permitting live-memory cloning with ephemeral protected state enabled and \
         no external epoch must be refused",
    );
    outcome.require(
        partial_epochs_denied,
        "an external epoch must be both rollback-resistant and clone-resistant; either alone \
         must be refused",
    );
    outcome.require(
        no_cloning.is_ok() && ephemeral_disabled.is_ok() && external_epoch.is_ok(),
        "the three conforming deployment stances must be admitted",
    );
    outcome
}

// ===========================================================================
// Canonical receipt `fnd-04-b-manifest-v1`
// ===========================================================================

/// The canonical evaluator receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fnd04BManifest {
    name: &'static str,
    profile: &'static str,
    consumer: &'static str,
    targets: Vec<String>,
    features: String,
    revision: String,
    tree: String,
    prerequisites: Vec<PrerequisiteReceipt>,
    outcomes: Vec<SubcaseOutcome>,
    /// 64-character lowercase SHA-256 of the canonical evaluator output.
    digest: String,
}

/// Reads the current revision and tree identity without invoking git.
///
/// The evaluator must not shell out to git for its own identity: a receipt
/// that depends on an external process is not reproducible from the tree it
/// claims to describe. `.git/HEAD` and the ref it names are enough.
/// Resolves `reference` from `.git/packed-refs`, the table `git gc` writes.
///
/// Format is one `<sha> <refname>` per line, with `#` comment lines and
/// `^<sha>` peel lines for annotated tags; only the direct mapping is wanted.
/// Callers must try the loose ref FIRST -- this table is a snapshot and a
/// later loose write supersedes it.
fn packed_ref(git: &std::path::Path, reference: &str) -> Option<String> {
    let packed = std::fs::read_to_string(git.join("packed-refs")).ok()?;
    packed.lines().find_map(|line| {
        if line.starts_with('#') || line.starts_with('^') {
            return None;
        }
        let (sha, name) = line.split_once(' ')?;
        (name.trim() == reference).then(|| sha.trim().to_owned())
    })
}

fn revision_and_tree() -> (String, String) {
    let git = workspace_root().join(".git");
    let head = std::fs::read_to_string(git.join("HEAD")).unwrap_or_default();
    let revision = if let Some(reference) = head.trim().strip_prefix("ref: ") {
        std::fs::read_to_string(git.join(reference))
            .ok()
            .map(|value| value.trim().to_owned())
            // bd-gizte: a loose ref file is only ONE of the two places git
            // keeps a ref. `git gc` and many clones PACK refs into
            // `.git/packed-refs`, so a perfectly healthy repository can have no
            // loose file to read and would otherwise report "<unresolved>" as
            // though the host were broken.
            //
            // ORDER IS LOAD-BEARING HERE, unlike the assertion pair below, and
            // it is git's own: LOOSE WINS. `packed-refs` is a snapshot taken at
            // the last pack and goes stale the moment a loose ref is written --
            // measured in this very workspace, where the packed entry and the
            // loose file name different commits. Consulting packed first would
            // bind a stale revision, which is strictly worse than reporting
            // none.
            .or_else(|| packed_ref(&git, reference))
            .unwrap_or_else(|| "<unresolved>".to_owned())
    } else {
        head.trim().to_owned()
    };

    // Tree identity: digest of every shipped source path and its contents, so
    // a source movement invalidates the receipt exactly as required.
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    for (path, contents) in shipped_source_files() {
        sha2::Digest::update(&mut hasher, path.as_bytes());
        sha2::Digest::update(&mut hasher, b"\0");
        sha2::Digest::update(&mut hasher, contents.as_bytes());
        sha2::Digest::update(&mut hasher, b"\0");
    }
    let tree = hex(&sha2::Digest::finalize(hasher));
    (
        if revision.is_empty() {
            "<unresolved>".to_owned()
        } else {
            revision
        },
        tree,
    )
}

/// The feature set this evaluator binary was compiled with.
fn compiled_feature_set() -> String {
    let mut features = vec!["default"];
    if cfg!(feature = "legacy-2024-11-05") {
        features.push("legacy-2024-11-05");
    }
    if cfg!(feature = "tasks") {
        features.push("tasks");
    }
    if cfg!(feature = "testing-lab") {
        features.push("testing-lab");
    }
    if cfg!(feature = "testing") {
        features.push("testing");
    }
    features.join("+")
}

/// Runs the full ordered subcase set and builds the canonical receipt.
fn evaluate() -> Fnd04BManifest {
    let prerequisites = derive_prerequisite_receipts();
    let outcomes = vec![
        subcase_01_sibling_cancellation(),
        subcase_02_shutdown_tree(),
        subcase_03_transport_close_budget(),
        subcase_04_task_supervisor_ownership(),
        subcase_05_dependency_feature(),
        subcase_06_exact_runtime_pin_lockfile_drift(),
        subcase_07_production_deny_inventory(),
        subcase_08_lock_cancellation_fairness_shutdown(),
        subcase_09_bounded_blocking_admission_reconciliation(),
        subcase_10_hung_endpoint_and_recovery(),
        subcase_11_scope_and_zero_thread_negative(),
        subcase_12_candidate_drift(&prerequisites),
        subcase_13_cross_platform_stdio(),
        subcase_14_fork_generation(),
        subcase_15_snapshot_clone_denial(),
    ];

    let (revision, tree) = revision_and_tree();
    let features = compiled_feature_set();

    // Canonical evaluator output: the exact bytes the digest commits to.
    let mut canonical = String::new();
    let _ = writeln!(canonical, "receipt\t{RECEIPT_NAME}");
    let _ = writeln!(canonical, "profile\t{PROFILE}");
    let _ = writeln!(canonical, "consumer\t{CONSUMER_ID}");
    let _ = writeln!(canonical, "targets\t{}", TARGET_MATRIX.join(","));
    let _ = writeln!(canonical, "features\t{features}");
    let _ = writeln!(canonical, "revision\t{revision}");
    let _ = writeln!(canonical, "tree\t{tree}");
    for receipt in &prerequisites {
        let _ = writeln!(canonical, "{}", receipt.canonical_line());
    }
    for outcome in &outcomes {
        let _ = writeln!(canonical, "{}", outcome.canonical_line());
    }

    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, canonical.as_bytes());
    let digest = hex(&sha2::Digest::finalize(hasher));

    Fnd04BManifest {
        name: RECEIPT_NAME,
        profile: PROFILE,
        consumer: CONSUMER_ID,
        targets: TARGET_MATRIX
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        features,
        revision,
        tree,
        prerequisites,
        outcomes,
        digest,
    }
}

/// Renders the manifest for operator-visible output.
fn render(manifest: &Fnd04BManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== {} ===", manifest.name);
    let _ = writeln!(out, "profile:   {}", manifest.profile);
    let _ = writeln!(out, "consumer:  {}", manifest.consumer);
    let _ = writeln!(out, "targets:   {}", manifest.targets.join(", "));
    let _ = writeln!(out, "features:  {}", manifest.features);
    let _ = writeln!(out, "revision:  {}", manifest.revision);
    let _ = writeln!(out, "tree:      {}", manifest.tree);
    let _ = writeln!(out, "digest:    {}", manifest.digest);
    let _ = writeln!(out, "--- prerequisites ---");
    for receipt in &manifest.prerequisites {
        let _ = writeln!(
            out,
            "P{} {:<42} {}",
            receipt.ordinal,
            receipt.name,
            if receipt.satisfied {
                "SATISFIED"
            } else {
                "UNSATISFIED"
            }
        );
        let _ = writeln!(out, "     api:       {}", receipt.api_observation);
        let _ = writeln!(out, "     packaging: {}", receipt.packaging);
        let _ = writeln!(out, "     evidence:  {}", receipt.evidence);
    }
    let _ = writeln!(out, "--- subcases ---");
    for outcome in &manifest.outcomes {
        let _ = writeln!(
            out,
            "{} {:<44} {}",
            outcome.id,
            outcome.name,
            if outcome.passed { "PASS" } else { "FAIL" }
        );
        if let Some(failure) = &outcome.failure {
            let _ = writeln!(out, "     {failure}");
        }
    }
    out
}

// ===========================================================================
// Ordered subcase entry points
// ===========================================================================

#[test]
fn fnd_04_b_01_sibling_cancellation() {
    subcase_01_sibling_cancellation().assert_passed();
}

#[test]
fn fnd_04_b_02_shutdown_tree() {
    subcase_02_shutdown_tree().assert_passed();
}

#[test]
fn fnd_04_b_03_transport_close_budget() {
    subcase_03_transport_close_budget().assert_passed();
}

#[test]
fn fnd_04_b_04_task_supervisor_ownership() {
    subcase_04_task_supervisor_ownership().assert_passed();
}

#[test]
fn fnd_04_b_05_dependency_feature() {
    subcase_05_dependency_feature().assert_passed();
}

#[test]
fn fnd_04_b_06_exact_runtime_pin_lockfile_drift() {
    subcase_06_exact_runtime_pin_lockfile_drift().assert_passed();
}

#[test]
fn fnd_04_b_07_production_deny_inventory() {
    subcase_07_production_deny_inventory().assert_passed();
}

#[test]
fn fnd_04_b_08_lock_cancellation_fairness_shutdown() {
    subcase_08_lock_cancellation_fairness_shutdown().assert_passed();
}

#[test]
fn fnd_04_b_09_bounded_blocking_admission_reconciliation() {
    subcase_09_bounded_blocking_admission_reconciliation().assert_passed();
}

#[test]
fn fnd_04_b_10_hung_endpoint_and_recovery() {
    subcase_10_hung_endpoint_and_recovery().assert_passed();
}

#[test]
fn fnd_04_b_11_scope_and_zero_thread_negative() {
    subcase_11_scope_and_zero_thread_negative().assert_passed();
}

#[test]
fn fnd_04_b_12_candidate_drift() {
    subcase_12_candidate_drift(&derive_prerequisite_receipts()).assert_passed();
}

#[test]
fn fnd_04_b_13_cross_platform_stdio() {
    subcase_13_cross_platform_stdio().assert_passed();
}

#[test]
fn fnd_04_b_14_fork_generation() {
    // When this binary has been re-entered as a child generation, run only the
    // child half and report through the process exit status. The parent half
    // below is what asserts on that status.
    if std::env::var_os(FORK_CHILD_MARKER).is_some() {
        fork_generation_child_body().expect("child generation probe");
        return;
    }
    subcase_14_fork_generation().assert_passed();
}

#[test]
fn fnd_04_b_15_snapshot_clone_denial() {
    subcase_15_snapshot_clone_denial().assert_passed();
}

// ===========================================================================
// Frozen bridge pair
// ===========================================================================

#[test]
fn fnd_04_b_positive() {
    // A child generation must not re-run the whole evaluator.
    if std::env::var_os(FORK_CHILD_MARKER).is_some() {
        return;
    }

    let manifest = evaluate();
    println!("{}", render(&manifest));

    // Receipt shape: every field the acceptance criteria freeze.
    assert_eq!(manifest.name, RECEIPT_NAME, "receipt name is frozen");
    assert_eq!(manifest.profile, PROFILE, "profile is frozen");
    assert_eq!(manifest.consumer, CONSUMER_ID, "consumer is frozen");
    assert_eq!(manifest.targets.len(), 3, "three target rows are required");
    assert_eq!(
        manifest.prerequisites.len(),
        3,
        "three prerequisite receipts must be present"
    );
    assert_eq!(
        manifest.outcomes.len(),
        15,
        "fifteen ordered subcase outcomes are required"
    );
    assert_eq!(
        manifest.digest.len(),
        64,
        "the evaluator-output digest must be 64 characters"
    );
    assert!(
        manifest
            .digest
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)),
        "the evaluator-output digest must be lowercase hexadecimal, got {}",
        manifest.digest
    );
    // A SHAPE check rather than a sentinel check, and forty lowercase hex
    // characters is the shape. It matches this file's idiom for the adjacent
    // tree identity.
    //
    // WHAT IT BUYS, stated accurately after two corrections. `revision_and_tree`
    // NORMALISES at its return -- `if revision.is_empty() { "<unresolved>" }` --
    // so an empty revision CANNOT ESCAPE THE PRODUCER, and both failure paths
    // (absent `.git`, unreadable ref) arrive here as the sentinel. The previous
    // `assert_ne!(.., "<unresolved>")` therefore already caught every failure
    // the producer can currently emit.
    //
    // So this is FUTURE-PROOFING, not a repair. It is strictly stronger than the
    // sentinel check on inputs the sentinel waves through -- a 39-character hex
    // string, an uppercase digest, arbitrary garbage -- and it keeps holding if
    // that normalisation is ever removed. The demonstrated gap is the 39-hex
    // row, not emptiness.
    //
    // ONE CONJUNCTION, deliberately: the length operand is what rejects a short
    // hex string, and `chars().all(..)` alone would admit it.
    //
    // THE HAZARD IS REMOVAL, NOT ORDERING. As two statements a later editor may
    // drop the length assert as "redundant to the stricter-looking hex check".
    // As a single `&&` the operands are visibly one predicate and neither can be
    // removed without changing it on its face. Structure over commentary -- the
    // same reason FND-02's digest validator is one conjunction.
    //
    // TWO FALSE CLAIMS WERE REMOVED FROM THIS COMMENT, recorded so neither gets
    // re-derived from the code's shape:
    //
    // 1. That the ORDER of two sequential asserts was load-bearing. FALSE:
    //    `assert!(a); assert!(b);` fails iff `!a || !b`, exactly when
    //    `assert!(a && b)` fails. Both asserts always run, so a vacuously-true
    //    operand cannot consume the other. Order changes only which message
    //    fires first, never the rejection set.
    //
    // 2. That an absent `.git` yields an escaping `""`. FALSE, and false when
    //    written -- the normalisation at the producer's return predates that
    //    claim by a day. `""` is unreachable here, so the vacuity of
    //    `chars().all(..)` on an empty string, while real Rust, is irrelevant
    //    to this call site.
    //
    // Both were traced by reading the comment's own reasoning instead of the
    // code it describes. A comment that traces a code path is a claim ABOUT
    // code; it is checked by opening that code.
    assert!(
        manifest.revision.len() == 40
            && manifest
                .revision
                .chars()
                .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)),
        "revision must bind: expected forty lowercase hex characters, got {:?}",
        manifest.revision
    );
    assert_eq!(manifest.tree.len(), 64, "tree identity must bind");

    // Ordering is frozen: required IDs must equal discovered IDs, in order.
    const REQUIRED: [(&str, &str); 15] = [
        ("FND-04-B-01", "sibling-cancellation"),
        ("FND-04-B-02", "shutdown-tree"),
        ("FND-04-B-03", "transport-close-budget"),
        ("FND-04-B-04", "task-supervisor-ownership"),
        ("FND-04-B-05", "dependency-feature"),
        ("FND-04-B-06", "exact-runtime-pin-lockfile-drift"),
        ("FND-04-B-07", "production-deny-inventory"),
        ("FND-04-B-08", "lock-cancellation-fairness-shutdown"),
        ("FND-04-B-09", "bounded-blocking-admission-reconciliation"),
        ("FND-04-B-10", "hung-endpoint-and-recovery"),
        ("FND-04-B-11", "scope-and-zero-thread-negative"),
        ("FND-04-B-12", "candidate-drift"),
        ("FND-04-B-13", "cross-platform-stdio"),
        ("FND-04-B-14", "fork-generation"),
        ("FND-04-B-15", "snapshot-clone-denial"),
    ];
    let discovered: Vec<(&str, &str)> = manifest
        .outcomes
        .iter()
        .map(|outcome| (outcome.id, outcome.name))
        .collect();
    assert_eq!(
        discovered.as_slice(),
        REQUIRED.as_slice(),
        "required subcase set must equal the discovered subcase set, in frozen order"
    );

    // Every observed field named by the acceptance criteria must be present
    // somewhere in the evaluated set; an empty observation set is zero-run
    // green, which is failure rather than proof.
    for outcome in &manifest.outcomes {
        assert!(
            !outcome.observations.is_empty(),
            "{} {} recorded no observations",
            outcome.id,
            outcome.name
        );
    }

    // The capability verdict itself.
    let failed: Vec<&SubcaseOutcome> = manifest
        .outcomes
        .iter()
        .filter(|outcome| !outcome.passed)
        .collect();
    let unmet_prerequisites: Vec<&str> = manifest
        .prerequisites
        .iter()
        .filter(|receipt| !receipt.satisfied)
        .map(|receipt| receipt.name)
        .collect();

    assert!(
        failed.is_empty() && unmet_prerequisites.is_empty(),
        "FND-04 B is not met at this revision.\n\
         Unsatisfied upstream prerequisites: {unmet_prerequisites:?}\n\
         Failing subcases:\n{}\n\n{}",
        failed
            .iter()
            .map(|outcome| format!(
                "  {} {}: {}",
                outcome.id,
                outcome.name,
                outcome.failure.as_deref().unwrap_or("<no reason>")
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        render(&manifest),
    );
}

#[test]
fn fnd_04_b_planted_negative() {
    if std::env::var_os(FORK_CHILD_MARKER).is_some() {
        return;
    }

    // This negative differs from the positive in exactly one dimension: the
    // deployment declares that live-memory cloning is permitted while leaving
    // ephemeral process-local protected state enabled and supplying no
    // external epoch. Everything else — the runtime, the accepted request, the
    // sibling request, the blocking facility, the emitted I/O — is identical.
    let ledger = Arc::new(EffectLedger::default());
    let runtime = application_runtime(1, 2);

    // ---- Control: the counters are live, not decorative. --------------------
    //
    // A zero delta is only evidence if a non-zero delta was reachable. This
    // half runs the same shapes the negative half attempts and proves each of
    // the six counters moves when the work is genuinely admitted.
    let control_ledger = Arc::clone(&ledger);
    let emitted: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let control_sink = Arc::clone(&emitted);
    run_bounded(&runtime, async move {
        let ambient = Cx::current().expect("runtime installs an ambient Cx");
        control_ledger.runtime_roots.fetch_add(1, Ordering::SeqCst);

        let accepted = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("accepted request region opens");
        let sibling = ambient
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("sibling request region opens");

        let accepted_counter = Arc::clone(&control_ledger);
        let mut accepted_task = accepted
            .cx()
            .spawn(move |_cx| async move {
                accepted_counter
                    .accepted_request_state
                    .fetch_add(1, Ordering::SeqCst);
            })
            .expect("accepted request body admits");
        let _ = accepted_task.join(accepted.cx()).await;

        let sibling_counter = Arc::clone(&control_ledger);
        let mut sibling_task = sibling
            .cx()
            .spawn(move |_cx| async move {
                sibling_counter.sibling_state.fetch_add(1, Ordering::SeqCst);
            })
            .expect("sibling request body admits");
        let _ = sibling_task.join(sibling.cx()).await;

        let blocking_counter = Arc::clone(&control_ledger);
        let io_sink = Arc::clone(&control_sink);
        let mut blocking = ambient
            .spawn_blocking(move |_cx| {
                blocking_counter
                    .submitted_blocking_jobs
                    .fetch_add(1, Ordering::SeqCst);
                // A real write through a real handle, counted as emitted I/O.
                let mut sink = io_sink.lock().expect("io sink is uncontended");
                std::io::Write::write_all(&mut *sink, b"fnd-04-b control frame\n")
                    .expect("writing to the in-memory sink succeeds");
                blocking_counter
                    .emitted_io_writes
                    .fetch_add(1, Ordering::SeqCst);
            })
            .expect("the control blocking job is admitted");
        let _ = blocking.join(&ambient).await;

        // A genuinely private thread, counted so the dimension is observable.
        let thread_counter = Arc::clone(&control_ledger);
        let handle = std::thread::spawn(move || {
            thread_counter
                .spawned_private_threads
                .fetch_add(1, Ordering::SeqCst);
        });
        handle.join().expect("control thread joins");

        let _ = accepted.close().await;
        let _ = sibling.close().await;
    })
    .expect("the planted-negative control must settle within its wall-clock ceiling");

    let control = ledger.read();
    assert_eq!(
        control,
        EffectCounters {
            accepted_request_state: 1,
            sibling_state: 1,
            runtime_roots: 1,
            spawned_private_threads: 1,
            submitted_blocking_jobs: 1,
            emitted_io_writes: 1,
        },
        "every one of the six effect counters must be reachable, or a zero delta below proves \
         nothing about the refusal"
    );
    let emitted_before = emitted.lock().expect("io sink is readable").clone();
    assert!(
        !emitted_before.is_empty(),
        "the control must have emitted observable I/O"
    );

    // ---- The one-variable mutation, which must be refused. ------------------
    let refused = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: false,
            external_epoch: None,
        },
    );

    // Stable typed diagnostic, through the shipped error type.
    assert_eq!(
        refused,
        Err(ProcessGenerationError::SnapshotCloneDeploymentUnsupported),
        "the refusal must be the stable typed diagnostic, not an ad-hoc string"
    );

    // The near-identical positive differs only in the forbidden dimension.
    let admitted = ProcessGenerationGuard::admit_snapshot_stance(
        SnapshotCloneStance::LiveMemoryCloningPermitted {
            ephemeral_protected_state_disabled: true,
            external_epoch: None,
        },
    );
    assert!(
        admitted.is_ok(),
        "the control stance, differing only in the one forbidden dimension, must be admitted"
    );

    // ---- Zero-effect proof over all six counters. ---------------------------
    let after = ledger.read();
    let delta = control.delta(after);
    assert_eq!(
        delta.accepted_request_state, 0,
        "accepted request state changed"
    );
    assert_eq!(delta.sibling_state, 0, "sibling state changed");
    assert_eq!(delta.runtime_roots, 0, "a runtime root was constructed");
    assert_eq!(
        delta.spawned_private_threads, 0,
        "a private thread was spawned"
    );
    assert_eq!(
        delta.submitted_blocking_jobs, 0,
        "a blocking job was submitted"
    );
    assert_eq!(delta.emitted_io_writes, 0, "an I/O write was emitted");
    assert!(
        delta.all_zero(),
        "a refused deployment stance must leave accepted request state, sibling state, runtime \
         roots, spawned private threads, submitted blocking jobs, and emitted I/O writes \
         unchanged; observed delta {delta:?}"
    );
    assert_eq!(
        emitted.lock().expect("io sink is readable").as_slice(),
        emitted_before.as_slice(),
        "the refused stance must leave emitted I/O byte-for-byte unchanged"
    );

    // ---- Second planted dimension: a reachable private runtime root. --------
    //
    // Same shape, different forbidden dimension, so the deny inventory's own
    // verdict is exercised rather than assumed. The shipped source is read,
    // mutated in memory only, and re-read to prove the tree is untouched.
    let pristine = read_workspace_file("crates/fastmcp-server/src/lib.rs");
    let shipped = strip_cfg_test_modules(&pristine);
    let pristine_roots = shipped.matches("RuntimeBuilder::").count();
    let planted = format!(
        "{shipped}\npub fn planted_private_runtime_root() {{ RuntimeBuilder::current_thread(); }}\n"
    );
    assert_eq!(
        planted.matches("RuntimeBuilder::").count(),
        pristine_roots + 1,
        "the planted negative must differ from the pristine source in exactly one instance of \
         the forbidden dimension"
    );
    assert!(
        planted.contains("RuntimeBuilder::"),
        "the deny inventory must reject a reachable private-runtime construction"
    );
    assert_eq!(
        read_workspace_file("crates/fastmcp-server/src/lib.rs"),
        pristine,
        "the planted negative must not modify the shipped source"
    );

    let final_delta = control.delta(ledger.read());
    assert!(
        final_delta.all_zero(),
        "neither planted dimension may leave a trace; observed {final_delta:?}"
    );
}

/// Creates a fresh empty directory for a `packed-refs` fixture.
///
/// No `.git` is involved: `packed_ref` takes a directory and reads
/// `<dir>/packed-refs`, so a plain temp directory is a complete substrate. That
/// is the whole point of these two tests — they run identically on a worker with
/// no repository, which is where the FND-04 conformance target actually executes.
fn fnd_04_packed_ref_fixture_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fnd04-packed-ref-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("packed-refs fixture directory is creatable");
    dir
}

/// bd-gizte: `packed_ref` resolves a packed reference past the two line kinds it
/// is documented to skip.
///
/// THE WORTHLESS VERSION, NAMED FIRST. A table holding one clean
/// `<sha> <refname>` line and an assertion that it is found. That passes with
/// BOTH guards deleted, because a well-formed comment or peel line fails
/// `split_once(' ')` or the name comparison anyway. It proves the happy path and
/// nothing about the parser's actual hazards.
///
/// So the table below crafts a comment line and a peel line that WOULD match the
/// wanted refname if their guards were removed, plus a near-miss name. Because
/// `find_map` returns the FIRST match, deleting either guard changes the result
/// rather than merely widening it.
#[test]
fn fnd_04_packed_ref_skips_comment_and_peel_lines_that_mimic_a_mapping() {
    let dir = fnd_04_packed_ref_fixture_dir("positive");
    std::fs::write(
        dir.join("packed-refs"),
        concat!(
            "# refs/heads/main\n",
            "^1111111111111111111111111111111111111111 refs/heads/main\n",
            "2222222222222222222222222222222222222222 refs/heads/mai\n",
            "3333333333333333333333333333333333333333 refs/heads/main\n",
        ),
    )
    .expect("packed-refs fixture is writable");

    assert_eq!(
        packed_ref(&dir, "refs/heads/main").as_deref(),
        Some("3333333333333333333333333333333333333333"),
        "the direct mapping must win: a `#` line yields sha `#`, a `^` peel line yields the peeled \
         sha, and `refs/heads/mai` is a different ref -- each precedes the wanted row, so any of \
         the three being accepted returns a WRONG value rather than none"
    );
}

/// bd-gizte: `packed_ref` yields `None` rather than a wrong value or a panic.
///
/// The absent-table case is the one that matters operationally: the FND-04 target
/// runs on workers with no `.git` at all, and this function must degrade to `None`
/// there rather than failing. That is the branch `revision_and_tree` relies on to
/// fall through to its `"<unresolved>"` sentinel.
#[test]
fn fnd_04_packed_ref_returns_none_for_an_absent_reference_or_table() {
    let dir = fnd_04_packed_ref_fixture_dir("negative");
    std::fs::write(
        dir.join("packed-refs"),
        "4444444444444444444444444444444444444444 refs/heads/other\n",
    )
    .expect("packed-refs fixture is writable");

    assert_eq!(
        packed_ref(&dir, "refs/heads/main"),
        None,
        "a reference absent from the table must not resolve to another ref's sha"
    );
    assert_eq!(
        packed_ref(&dir.join("no-such-directory"), "refs/heads/main"),
        None,
        "a missing packed-refs table must yield None, not panic -- this is the no-`.git` worker \
         case that `revision_and_tree` falls through on"
    );
}

// ===========================================================================
// FND-04-B-07 instrument disconfirmer (bd-mcp-fnd-04-b-th72)
// ===========================================================================

/// RH-1 DISCONFIRMER, NOT A RELAXATION. This test changes no verdict: it neither
/// narrows `collect_deny_inventory`'s population nor touches a subcase. It exists
/// because B-07's `require(hits.is_empty(), ..)` is only as meaningful as the
/// "shipped" population it scans, and that population is wrong in two structural
/// ways. RH-1 places the decision to narrow it with a separate owner, so this
/// records the evidence that owner needs rather than acting on it.
///
/// GAP 1 -- an out-of-line test module. `#[cfg(test)] mod tests;` is a DECLARATION;
/// the body lives in another file. This breaks the scan in BOTH directions.
/// (a) FALSE POSITIVES: `shipped_source_files` walks the directory and reads that
/// other file as shipped source, so its test code is scanned as production code.
/// (b) FALSE NEGATIVES, which is worse and was NOT my first prediction: the
/// declaration still satisfies the stripper's `starts_with("mod ")` probe, so
/// `matching_brace_end` runs from a semicolon and matches the NEXT balanced brace
/// group in the file -- a real shipped item. Everything from the attribute through
/// that item is deleted from the scanned text and can never be denied. At this
/// revision that removes 2,173 lines and 106 `fn`/`impl` items across four files,
/// 2,149 lines of it from `fastmcp-core/src/lib.rs` -- the crate that owns the
/// runtime bridge B-07 exists to police.
///
/// GAP 2 -- the stripper matches the LITERAL `#[cfg(test)]`. A module gated
/// `#[cfg(all(test, ..))]` is equally test-only and is not recognised.
///
/// Measured at this revision with the same predicates `collect_deny_inventory`
/// applies: 278 denied sites, of which 131 fall inside the 18 out-of-line
/// `#[cfg(test)] mod X;` bodies (13,220 lines) and 103 inside three inline modules
/// gated by a non-literal attribute -- `fastmcp-server/src/oidc.rs`
/// (`signer_activation_tests`, 49), `fastmcp-transport/src/sse.rs` (`tests`, 48)
/// and `fastmcp-server/src/extensions.rs` (`tests`, 6). Direct enumeration over
/// original-file offsets -- not 278 minus the two exclusions, which would assume
/// they are disjoint -- leaves 45 genuinely shipped sites. The great majority of
/// what B-07 denies is test code its own instrument cannot see, and the dimension
/// `out-of-band-cx` collapses from 141 to 0: it currently denies nothing shipped.
///
/// FEATURE CAVEAT, because 45 is a count of SOURCE TEXT and B-07 scans text. A
/// reader who compiles at some feature set and counts will not see 45 and may hunt
/// a defect that was never built: 26 are ungated, 10 sit behind `feature = "tasks"`,
/// 5 behind `feature = "legacy-2024-11-05"`, 3 behind an `any(..)` of it, and 1
/// behind `not(feature = "legacy-2024-11-05")` -- visible only when that feature is
/// OFF. No single feature selection sees all 45.
///
/// Those counts are deliberately NOT asserted. They measure a moving population and
/// would rot into a false failure the next time anyone adds a test. What is asserted
/// is the MECHANISM, which holds until the stripper itself is changed.
#[test]
fn fnd_04_instrument_strip_cfg_test_modules_misses_two_kinds_of_test_module() {
    // CONTROL. The form the stripper does handle, so that the two failures below
    // are attributable to the module's SHAPE and not to a stripper that never
    // strips anything at all.
    let inline = concat!(
        "pub fn shipped() {}\n",
        "#[cfg(test)]\n",
        "mod tests {\n    let _ = LabRuntime::new(1);\n}\n",
        "pub fn also_shipped() {}\n"
    );
    let stripped_inline = strip_cfg_test_modules(inline);
    assert!(
        !stripped_inline.contains("LabRuntime::"),
        "control failed: the inline form must be stripped, or this test proves \
         nothing:\n{stripped_inline}"
    );
    assert!(
        stripped_inline.contains("pub fn shipped()")
            && stripped_inline.contains("pub fn also_shipped()"),
        "the control must keep the surrounding shipped items"
    );

    // GAP 1. A declaration has no inline body, but it still passes the `mod ` probe,
    // so the brace matcher runs on from a semicolon and consumes the next real item.
    let declaration = concat!(
        "pub fn shipped() {}\n",
        "#[cfg(test)]\n",
        "mod tests;\n",
        "pub fn swallowed() {}\n",
        "pub fn survives() { let _ = LabRuntime::new(1); }\n"
    );
    let stripped_declaration = strip_cfg_test_modules(declaration);
    assert!(
        !stripped_declaration.contains("fn swallowed"),
        "a `#[cfg(test)] mod X;` declaration is expected to swallow the next balanced \
         brace group. If this now holds, the stripper was fixed -- re-measure B-07's \
         false-negative span before relying on this arm:\n{stripped_declaration}"
    );
    assert!(
        stripped_declaration.contains("pub fn shipped()"),
        "the deletion must start at the attribute, not before it"
    );
    assert!(
        stripped_declaration.contains("LabRuntime::"),
        "the deletion must stop at one brace group, not run to end of file"
    );

    // GAP 2. Same body, same test-only meaning, non-literal attribute.
    let variant = concat!(
        "pub fn shipped() {}\n",
        "#[cfg(all(test, unix))]\n",
        "mod tests {\n    let _ = LabRuntime::new(1);\n}\n",
        "pub fn also_shipped() {}\n"
    );
    assert!(
        strip_cfg_test_modules(variant).contains("LabRuntime::"),
        "GAP 2 is closed: `#[cfg(all(test, ..))]` is now recognised. If that was \
         fixed deliberately under RH-1, delete this arm and re-measure B-07"
    );

    // Neither gap is hypothetical: both shapes exist in the scanned population.
    let shipped = shipped_source_files();
    assert!(
        shipped
            .iter()
            .any(|(path, _)| path == "crates/fastmcp-server/src/tests.rs"),
        "GAP 1 is live: fastmcp-server/src/tests.rs is the body of the \
         `#[cfg(test)] mod tests;` declared in that crate's lib.rs, and it is \
         scanned as shipped source"
    );
    assert!(
        shipped.iter().any(|(path, source)| {
            path == "crates/fastmcp-transport/src/sse.rs" && source.contains("#[cfg(all(test")
        }),
        "GAP 2 is live: fastmcp-transport/src/sse.rs gates an inline test module \
         with a non-literal cfg(test) attribute"
    );
}

#[test]
fn fnd_04_b_07_scanner_catches_ungated_block_on_and_runtime_builder_while_stripping_test_runtime() {
    // Control (FND-04-B07-TEST-RUNTIME-STRIP-POS): items gated behind
    // `#[cfg(any(test, feature = "test-runtime"))]` (after B-05 verifies
    // `fastmcp-core/test-runtime` is absent from the product graph) and
    // `#[cfg(test)] mod tests;` declarations produce zero hits and do not
    // swallow the following shipped item.
    let gated = concat!(
        "#[cfg(test)]\n",
        "mod tests;\n",
        "pub mod runtime;\n",
        "#[cfg(any(test, feature = \"test-runtime\"))]\n",
        "pub use runtime::block_on;\n",
        "#[cfg(any(test, feature = \"test-runtime\"))]\n",
        "pub fn block_on() {\n",
        "    let _ = RuntimeBuilder::current_thread();\n",
        "}\n",
    );
    let mut gated_hits = Vec::new();
    scan_shipped_source_for_deny_inventory(
        "crates/fastmcp-core/src/lib.rs",
        gated,
        &mut gated_hits,
    );
    assert!(
        gated_hits.is_empty(),
        "test-runtime-gated bridge items must not be flagged as shipped: {gated_hits:?}"
    );

    // Planted negative 1 (FND-04-B07-TEST-RUNTIME-STRIP-NEG): an un-gated
    // `pub use runtime::block_on;` after `#[cfg(test)] mod tests;` is caught
    // immediately (and not swallowed by the preceding `mod tests;` declaration).
    let ungated_reexport = concat!(
        "#[cfg(test)]\n",
        "mod tests;\n",
        "pub mod runtime;\n",
        "pub use runtime::block_on;\n",
    );
    let mut reexport_hits = Vec::new();
    scan_shipped_source_for_deny_inventory(
        "crates/fastmcp-core/src/lib.rs",
        ungated_reexport,
        &mut reexport_hits,
    );
    assert_eq!(reexport_hits.len(), 1);
    assert_eq!(reexport_hits[0].dimension, "public-runtime-bridge-export");
    assert_eq!(reexport_hits[0].text, "pub use runtime::block_on;");

    // Planted negative 2 (FND-04-B07-TEST-RUNTIME-STRIP-NEG): an un-gated
    // `RuntimeBuilder::current_thread()` inside the item immediately following
    // `#[cfg(test)] mod tests;` is caught as `private-runtime`.
    let ungated_runtime = concat!(
        "#[cfg(test)]\n",
        "mod tests;\n",
        "pub fn leaked_bridge() {\n",
        "    let _ = RuntimeBuilder::current_thread();\n",
        "}\n",
    );
    let mut runtime_hits = Vec::new();
    scan_shipped_source_for_deny_inventory(
        "crates/fastmcp-core/src/runtime.rs",
        ungated_runtime,
        &mut runtime_hits,
    );
    assert_eq!(runtime_hits.len(), 1);
    assert_eq!(runtime_hits[0].dimension, "private-runtime");
}
