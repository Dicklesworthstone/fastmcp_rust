//! `cargo xtask plan-tracker-check <mode>`.
//!
//! The alias in `.cargo/config.toml` resolves this binary by package, so the
//! command never depends on an ambient `cargo-xtask` executable or on PATH.
//!
//! Every mode is read-only. The binary never edits the plan, the tracker, a
//! reservation, the worktree, or Git state; the reservation snapshot is
//! supplied by the execution layer on a path or on stdin, because the checker
//! has no network and no mutation authority.

#![forbid(unsafe_code)]

use std::env;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use fastmcp_xtask::plan_tracker::{
    self, Mode,
    b_eval::{self, ReservationInputs},
    integration::{self, ManifestInput},
    reservations,
};

fn usage() -> String {
    "usage: cargo xtask plan-tracker-check <all|snapshot|preclaim <issue-id>|preclose <issue-id>> \
     [--reservations-json <path|->] [--declaration-json <path|->] \
     [--claimed-at <unix-seconds>]\nAll three inputs are required for a verdict. \
     The snapshot mode emits manifests without a verdict."
        .to_owned()
}

/// Read a reservation input from a path, or from stdin for `-`.
///
/// Serves BOTH `--reservations-json` and `--declaration-json`; named for what
/// it does rather than for the first caller that needed it.
///
/// One parser serves both routes, so a snapshot cannot mean one thing through
/// a file and another through a pipe.
fn read_source(source: &str) -> Result<String, String> {
    if source == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| format!("stdin: {error}"))?;
        return Ok(buffer);
    }
    std::fs::read_to_string(source).map_err(|error| format!("{source}: {error}"))
}

fn main() -> ExitCode {
    let argv: Vec<String> = env::args().collect();

    let Some(command) = argv.get(1) else {
        eprintln!("{}", usage());
        return ExitCode::FAILURE;
    };
    if command != "plan-tracker-check" {
        eprintln!("unknown command {command:?}\n{}", usage());
        return ExitCode::FAILURE;
    }

    let positional: Vec<&str> = argv[2..]
        .iter()
        .map(String::as_str)
        .take_while(|argument| !argument.starts_with("--"))
        .collect();
    let Some(mode) = positional
        .first()
        .and_then(|word| Mode::parse(word, positional.get(1).copied()))
    else {
        eprintln!("{}", usage());
        return ExitCode::FAILURE;
    };
    if positional.len() != 1 + usize::from(mode.issue_id().is_some()) {
        eprintln!("{}", usage());
        return ExitCode::FAILURE;
    }

    // Consume every argument exactly once, before opening any input.
    let mut snapshot_source = None;
    let mut declaration_source = None;
    let mut claimed_at = None;
    let mut options = argv[2 + positional.len()..].iter().map(String::as_str);
    while let Some(flag) = options.next() {
        let Some(value) = options
            .next()
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
        else {
            eprintln!("missing option value for {flag:?}\n{}", usage());
            return ExitCode::FAILURE;
        };
        match flag {
            "--reservations-json" if snapshot_source.is_none() => snapshot_source = Some(value),
            "--declaration-json" if declaration_source.is_none() => {
                declaration_source = Some(value);
            }
            "--claimed-at" if claimed_at.is_none() => match value.parse::<i64>() {
                Ok(seconds) => claimed_at = Some(seconds),
                Err(error) => {
                    eprintln!("--claimed-at {value:?}: {error}");
                    return ExitCode::FAILURE;
                }
            },
            _ => {
                eprintln!("unknown or repeated option {flag:?}\n{}", usage());
                return ExitCode::FAILURE;
            }
        }
    }
    // All verdicts include the close pass. Defaulting to the epoch or
    // inferring the claim from the lease itself can conceal an initial gap.
    // With no reservation inputs the evaluator already reports missing
    // evidence. Preserve its other diagnostics for a bare `all` invocation.
    if mode != Mode::Snapshot
        && snapshot_source.is_some()
        && declaration_source.is_some()
        && claimed_at.is_none()
    {
        eprintln!("--claimed-at is required to verify claim-to-close coverage");
        return ExitCode::FAILURE;
    }

    // Both routes may read stdin, and stdin can only be consumed once. Two
    // `-` arguments would silently give the second reader an empty string,
    // which parses as a schema error and reads like a malformed file.
    if snapshot_source == Some("-") && declaration_source == Some("-") {
        eprintln!("--reservations-json and --declaration-json cannot both read stdin");
        return ExitCode::FAILURE;
    }

    let start = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Some(root) = plan_tracker::find_root(&start) else {
        eprintln!(
            "could not locate {} above {}",
            plan_tracker::SOURCES_PATH,
            start.display()
        );
        return ExitCode::FAILURE;
    };

    let mut inputs = ReservationInputs {
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or_default(),
        claimed_at: claimed_at.unwrap_or_default(),
        ..ReservationInputs::default()
    };
    if let Some(source) = declaration_source {
        let text = match read_source(source) {
            Ok(text) => text,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
        };
        match reservations::parse_declaration(&text, source) {
            Ok(declaration) => inputs.declaration = Some(declaration),
            Err(diagnostic) => {
                eprintln!("{}", diagnostic.render());
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(source) = snapshot_source {
        let text = match read_source(source) {
            Ok(text) => text,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
        };
        match reservations::parse_snapshot(&text, source) {
            Ok(snapshot) => inputs.snapshot = Some(snapshot),
            Err(diagnostic) => {
                eprintln!("{}", diagnostic.render());
                return ExitCode::FAILURE;
            }
        }
    }

    // The A evaluator: trace rows and authoritative sources.
    let a_run = match plan_tracker::run_all(&root) {
        Ok(run) => run,
        Err(diagnostic) => {
            eprintln!("{}", diagnostic.render());
            return ExitCode::FAILURE;
        }
    };

    // The B evaluator: plan corpus, fingerprints, policy, and projection.
    let b_run = match b_eval::run(&root, &inputs) {
        Ok(run) => run,
        Err(diagnostic) => {
            eprintln!("{}", diagnostic.render());
            return ExitCode::FAILURE;
        }
    };

    if mode == Mode::Snapshot {
        println!("{}", a_run.manifest.to_canonical_json());
        println!("{}", b_run.manifest.to_canonical_json());
        return ExitCode::SUCCESS;
    }

    println!("mode={}", mode.name());
    let mut requested_issue_matches = true;
    if let Some(issue) = mode.issue_id() {
        println!("issue={issue}");
        if !b_run.projection.contains_issue(issue) {
            eprintln!("requested issue is absent from the tracker export");
            requested_issue_matches = false;
        }
        if inputs
            .declaration
            .as_ref()
            .is_none_or(|d| d.issue_id != issue)
        {
            eprintln!("ownership declaration does not match the requested issue");
            requested_issue_matches = false;
        }
    }
    let a = ManifestInput::from_a(&a_run.manifest);
    let b = ManifestInput::from_b(&b_run.manifest);
    let joined = integration::join(&a, &b, &a_run.manifest, &b_run.manifest);
    for subcase in a_run
        .manifest
        .subcases
        .iter()
        .chain(b_run.manifest.subcases.iter())
        .chain(joined.manifest.subcases.iter())
    {
        println!(
            "{} {} {:?} diagnostics={}",
            subcase.id, subcase.name, subcase.outcome, subcase.diagnostic_count
        );
    }
    if !a_run.report.is_clean() {
        eprintln!("{}", a_run.report.render());
    }
    if !b_run.report.is_clean() {
        eprintln!("{}", b_run.report.render());
    }
    if !joined.report.is_clean() {
        eprintln!("{}", joined.report.render());
    }
    println!("a_manifest_sha256={}", a.declared_digest);
    println!("b_manifest_sha256={}", b.declared_digest);
    println!("integration_manifest_sha256={}", joined.manifest.digest());

    if requested_issue_matches && a_run.passed() && b_run.passed() && joined.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
