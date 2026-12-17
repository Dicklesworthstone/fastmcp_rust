//! FND-02 integration: join capability slices through public entrypoints.
//!
//! The join consumes the A and B manifests produced by the shipped
//! evaluators, by their bytes. Nothing here re-derives a slice's result or
//! substitutes a private evaluator: both inputs come from the same public
//! functions the binary calls.
//!
//! Frozen IDs: `fnd_02_i_positive`, `fnd_02_i_planted_negative`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use fastmcp_xtask::plan_tracker::{
    self,
    b_eval::{self, BEADS_EXPORT_PATH, PLAN_PATH, ReservationInputs},
    diagnostics::Code,
    digest::git_blob_hex,
    integration::{self, I_CONSUMER, I_SUBCASES, ManifestInput},
    manifest::Outcome,
    reservations::{
        DECLARATION_SCHEMA, Declaration, Lease, Renewal, ReservationSnapshot, SNAPSHOT_SCHEMA,
    },
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("tools/xtask sits two levels below the repository root")
        .to_path_buf()
}

const FIXTURE_PLAN: &str = "\
### FND-01 \u{2014} Freeze authoritative inputs

Outcome: freeze the inputs.

Dependencies:

- None.

---

### FND-02 \u{2014} Build normative traceability

Outcome: map requirements to tests.

Dependencies:

- FND-01.

## 24. Dependency graph and critical path
";

const FIXTURE_EXPORT: &str = concat!(
    r#"{"id":"bd-a","status":"open","labels":["wp-parent-fnd-01"]}"#,
    "\n",
    r#"{"id":"bd-b","status":"open","labels":["wp-parent-fnd-02"]}"#,
    "\n",
);

const NOW: i64 = 1_700_000_000;
const CLAIMED_AT: i64 = NOW - 3_600;

static SCRATCH_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fixture carrying everything both evaluators read.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        Self::with_plan(label, FIXTURE_PLAN)
    }

    fn with_plan(label: &str, plan: &str) -> Self {
        let unique = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("fnd-02-i-{label}-{}-{unique}", std::process::id()));
        let source = repo_root();

        fs::create_dir_all(root.join(".beads")).expect("scratch is creatable");
        fs::write(root.join(PLAN_PATH), plan).expect("plan is writable");
        fs::write(root.join(BEADS_EXPORT_PATH), FIXTURE_EXPORT).expect("export is writable");

        fs::create_dir_all(root.join(".cargo")).expect("scratch is creatable");
        for relative in [".cargo/config.toml", "Cargo.toml"] {
            fs::copy(source.join(relative), root.join(relative)).expect("file is copyable");
        }
        fs::create_dir_all(root.join("tools/xtask/src/plan_tracker")).expect("scratch");
        fs::copy(
            source.join("tools/xtask/Cargo.toml"),
            root.join("tools/xtask/Cargo.toml"),
        )
        .expect("crate manifest is copyable");
        for stem in ["lib", "main"] {
            fs::copy(
                source.join(format!("tools/xtask/src/{stem}.rs")),
                root.join(format!("tools/xtask/src/{stem}.rs")),
            )
            .expect("crate root is copyable");
        }
        for entry in fs::read_dir(source.join("tools/xtask/src/plan_tracker"))
            .expect("module directory is readable")
            .flatten()
        {
            let path = entry.path();
            if path.extension().is_some_and(|extension| extension == "rs") {
                let name = path.file_name().expect("module has a name");
                fs::copy(&path, root.join("tools/xtask/src/plan_tracker").join(name))
                    .expect("module is copyable");
            }
        }

        // Use the real trace table and authorities. Only the miniature
        // campaign plan has a different identity in this isolated fixture.
        for relative in [
            plan_tracker::TRACE_TABLE_PATH,
            "evidence/fnd-01/vendor/core/mcp-changelog-2026-07-28-5f5440bb.mdx",
            "evidence/fnd-01/core-conformance.toml",
            "evidence/fnd-01/auth-standards.toml",
        ] {
            let target = root.join(relative);
            fs::create_dir_all(target.parent().expect("has a parent")).expect("scratch");
            fs::copy(source.join(relative), &target).expect("evidence is copyable");
        }
        let registry = fs::read_to_string(source.join(plan_tracker::SOURCES_PATH)).unwrap();
        let original = git_blob_hex(&fs::read(source.join(PLAN_PATH)).unwrap());
        assert_eq!(registry.matches(original.as_str()).count(), 1);
        let bound = registry.replacen(&original, &git_blob_hex(plan.as_bytes()), 1);
        fs::write(root.join(plan_tracker::SOURCES_PATH), bound).unwrap();

        // Every declared workspace member's manifest, because the unsafe-code
        // policy check reads each one. Only the manifests are needed; the
        // crate sources are irrelevant to the policy subcase.
        for member in fastmcp_xtask::plan_tracker::policy::workspace_members(&source)
            .expect("the live workspace declares members")
        {
            let target = root.join(&member).join("Cargo.toml");
            fs::create_dir_all(target.parent().expect("has a parent"))
                .expect("scratch member directory");
            fs::copy(source.join(&member).join("Cargo.toml"), &target)
                .expect("member manifest is copyable");
        }

        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.root.starts_with(std::env::temp_dir()) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

fn reservation_inputs() -> ReservationInputs {
    ReservationInputs {
        declaration: Some(Declaration {
            schema: DECLARATION_SCHEMA.to_owned(),
            project_key: "/repo".to_owned(),
            agent_name: "MagentaOsprey".to_owned(),
            issue_id: "bd-mcp-fnd-02-integration-8s4k".to_owned(),
            paths: vec!["tools/xtask/**".to_owned()],
        }),
        snapshot: Some(ReservationSnapshot {
            schema: SNAPSHOT_SCHEMA.to_owned(),
            project_key: "/repo".to_owned(),
            agent_name: "MagentaOsprey".to_owned(),
            generated_at: NOW - 5,
            leases: vec![Lease {
                lease_id: "L1".to_owned(),
                path: "tools/xtask/**".to_owned(),
                exclusive: true,
                issue_id: "bd-mcp-fnd-02-integration-8s4k".to_owned(),
                expires_at: NOW + 7_200,
                history: vec![Renewal {
                    at: CLAIMED_AT - 60,
                    until: NOW + 7_200,
                }],
            }],
        }),
        now: NOW,
        claimed_at: CLAIMED_AT,
    }
}

/// Produce both slice manifests from the shipped evaluators.
///
/// Both must consume the same plan in the same checkout.
fn slices(fixture: &Fixture) -> (plan_tracker::manifest::AManifest, b_eval::BManifest) {
    let a = plan_tracker::run_all(&fixture.root).expect("the A evaluator loads");
    let b = b_eval::run(&fixture.root, &reservation_inputs()).expect("the B evaluator loads");
    (a.manifest, b.manifest)
}

const GATE: &str = "GATE-ALL-MCP-READY";
const CI: &str = "CI-ALL-MCP-01";
const GATE_DRAFT: &str = "GATE-OAUTH-CLIENT-CREDENTIALS-DRAFT-READY";
const CI_DRAFT: &str = "CI-OAUTH-CLIENT-CREDENTIALS-DRAFT-01";
const RETIRED_GATE: &str = "GATE-EXPERIMENTAL-AUTH-BUILD";
const RETIRED_CI: &str = "CI-EXPERIMENTAL-AUTH-01";

fn aggregate_fixture(name: &str) -> (Fixture, Vec<serde_json::Value>) {
    let mut plan = String::new();
    let mut rows = Vec::new();
    for (package, prerequisite) in [
        ("FND-01", "None"),
        (GATE_DRAFT, "FND-01"),
        (CI_DRAFT, GATE_DRAFT),
        (GATE, GATE_DRAFT),
        (CI, CI_DRAFT),
    ] {
        let section = format!("Dependencies:\n\n- {prerequisite}.\n");
        plan.push_str(&format!("### {package} — Qualification\n\n{section}\n"));
        for (role, suffix) in [
            ("parent", ""),
            ("A", " implementation A"),
            ("B", " implementation B"),
            ("I", " integration"),
            ("V", " verification"),
        ] {
            let key = package.to_ascii_lowercase();
            let mut labels = if role == "parent" {
                vec!["work-package".to_owned(), format!("wp-{key}")]
            } else {
                let label = if package == GATE_DRAFT {
                    "wp-parent-gate-oauth-cc-draft-ready".to_owned()
                } else {
                    format!("wp-parent-{key}")
                };
                vec!["work-package-child".to_owned(), label]
            };
            if !matches!(package, GATE | CI) {
                labels.push("profile-oauth-client-credentials-draft".to_owned());
            }
            let targets = match role {
                "I" | "V" => vec![format!("{package}-A"), format!("{package}-B")],
                _ if prerequisite == "None" => vec![],
                _ => vec![format!("{prerequisite}-parent")],
            };
            let edges: Vec<_> = targets
                .into_iter()
                .map(|id| serde_json::json!({"type": "blocks", "depends_on_id": id}))
                .collect();
            rows.push(serde_json::json!({
                "id": format!("{package}-{role}"),
                "title": format!("{package}{suffix}: qualification"),
                "labels": labels,
                "status": "open",
                "description": section,
                "dependencies": edges,
            }));
        }
    }
    plan.push_str("## 24. Dependency graph and critical path\n");
    (Fixture::with_plan(name, &plan), rows)
}

fn run_aggregate(
    fixture: &Fixture,
    rows: &[serde_json::Value],
) -> (b_eval::BRun, integration::IntegrationRun) {
    let path = fixture.root.join(BEADS_EXPORT_PATH);
    let export = rows
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&path, &export).unwrap();
    let plan = fs::read(fixture.root.join(PLAN_PATH)).unwrap();
    let a = plan_tracker::run_all(&fixture.root).unwrap();
    let b = b_eval::run(&fixture.root, &reservation_inputs()).unwrap();
    let joined = integration::join(
        &ManifestInput::from_a(&a.manifest),
        &ManifestInput::from_b(&b.manifest),
        &a.manifest,
        &b.manifest,
    );
    assert_eq!(fs::read_to_string(path).unwrap(), export);
    assert_eq!(fs::read(fixture.root.join(PLAN_PATH)).unwrap(), plan);
    assert!(b.ledger.is_read_only());
    (b, joined)
}

#[test]
fn active_aggregate_prerequisites_resolve() {
    let (fixture, mut rows) = aggregate_fixture("active");
    let issue = format!("{GATE}-I");
    let row = rows.iter_mut().find(|r| r["id"] == issue).unwrap();
    row["description"] = serde_json::json!(format!(
        "> Dependencies:\n> - {RETIRED_GATE}.\n\n~~~\nDependencies:\n\n- {RETIRED_GATE}.\n~~~\n\n\
         Dependencies:\n\n- {GATE_DRAFT}.\n\n- Formal prerequisite IDs: {GATE_DRAFT}"
    ));
    let issue = format!("{CI}-V");
    let closed = rows.iter_mut().find(|r| r["id"] == issue).unwrap();
    closed["status"] = serde_json::json!("closed");
    closed["description"] = serde_json::json!(format!("Dependencies:\n\n- {RETIRED_CI}."));
    rows.push(serde_json::json!({
        "id": "unrelated",
        "title": "Historical notes",
        "description": format!("Dependencies:\n\n- {RETIRED_GATE}."),
    }));
    let (b, joined) = run_aggregate(&fixture, &rows);
    assert!(b.passed(), "{}", b.report.render());
    assert!(joined.passed(), "{}", joined.report.render());
}

#[test]
fn retired_aggregate_prerequisite_refused() {
    for (package, retired, expected) in
        [(GATE, RETIRED_GATE, GATE_DRAFT), (CI, RETIRED_CI, CI_DRAFT)]
    {
        let (fixture, mut rows) = aggregate_fixture("retired");
        let issue = format!("{package}-A");
        let row = rows.iter_mut().find(|r| r["id"] == issue).unwrap();
        row["description"] = serde_json::json!(format!("Dependencies:\n\n- {retired}."));
        let (b, joined) = run_aggregate(&fixture, &rows);
        assert!(!b.passed() && !joined.passed());
        assert_eq!(b.report.diagnostics().len(), 1);
        let error = &b.report.diagnostics()[0];
        assert_eq!(error.code, Code::DependencyUnresolved);
        assert_eq!(error.subject, issue);
        assert_eq!(error.field, "description.Dependencies");
        assert!(error.detail.contains(expected));
        assert!(error.detail.contains(retired));
    }
}

#[test]
fn aggregate_reports_profile_and_instruction_drift_together() {
    let (fixture, mut rows) = aggregate_fixture("combined");
    let issue = format!("{GATE}-I");
    let row = rows.iter_mut().find(|r| r["id"] == issue).unwrap();
    row["labels"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("profile-apps"));
    row["description"] = serde_json::json!(format!(
        "Dependencies:\n\n- {GATE_DRAFT}.\n\n- Formal prerequisite IDs: {RETIRED_GATE}"
    ));
    let (b, joined) = run_aggregate(&fixture, &rows);
    assert!(!b.passed() && !joined.passed());
    for field in ["description.prerequisites", "profiles"] {
        assert!(
            b.report
                .diagnostics()
                .iter()
                .any(|error| { error.field == field && error.subject == issue })
        );
    }
}

#[test]
fn misdirected_aggregate_edge_refused() {
    for (role, target) in [("parent", CI_DRAFT), ("B", CI_DRAFT), ("V", CI)] {
        let (fixture, mut rows) = aggregate_fixture("misdirected");
        let issue = format!("{CI}-{role}");
        let row = rows.iter_mut().find(|r| r["id"] == issue).unwrap();
        row["dependencies"][0]["depends_on_id"] = serde_json::json!("FND-01-parent");
        let (b, joined) = run_aggregate(&fixture, &rows);
        assert!(!b.passed() && !joined.passed());
        assert_eq!(b.report.diagnostics().len(), 1);
        let error = &b.report.diagnostics()[0];
        assert_eq!(error.subject, issue);
        assert_eq!(error.field, "dependencies.blocks");
        assert!(error.detail.contains(&format!("expected={target} ")));
    }
}

#[test]
fn ambiguous_issue_ids_cannot_satisfy_roles() {
    let (fixture, mut rows) = aggregate_fixture("ambiguous-ids");
    let (baseline, joined) = run_aggregate(&fixture, &rows);
    assert!(baseline.passed() && joined.passed());
    let export = fixture.root.join(BEADS_EXPORT_PATH);
    let parent = rows[0]["id"].clone();
    for invalid in [parent, serde_json::json!(""), serde_json::json!("  ")] {
        rows[1]["id"] = invalid;
        let body = rows
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&export, &body).unwrap();
        let error = b_eval::run(&fixture.root, &reservation_inputs()).unwrap_err();
        assert_eq!(error.code, Code::SchemaInvalid);
        assert_eq!(error.field, "id");
        assert_eq!(fs::read_to_string(&export).unwrap(), body);
    }
}

#[test]
fn joined_receipts_require_identical_subjects_and_exact_results() {
    let fixture = Fixture::new("identical-subjects");
    let (a, b) = slices(&fixture);
    let original_a = ManifestInput::from_a(&a);
    let original_b = ManifestInput::from_b(&b);
    let mut baseline = integration::join(&original_a, &original_b, &a, &b);
    assert!(baseline.passed(), "{}", baseline.report.render());
    baseline.manifest.subcases.swap(0, 1);
    assert!(!baseline.passed());

    // The supplied bytes and digest agree with one another. They describe a
    // failed run while the separate typed argument still reports success.
    let mut failed = b.clone();
    failed.subcases[0].outcome = Outcome::Fail;
    let substituted = ManifestInput::from_b(&failed);
    assert_eq!(substituted.declared_digest, substituted.observed_digest());
    let run = integration::join(&original_a, &substituted, &a, &b);
    assert!(!run.passed());
    assert_eq!(run.subcase("FND-02-I-02").unwrap().outcome, Outcome::Fail);
    let mut repeated = a.clone();
    repeated.subcases[1] = a.subcases[0].clone();
    assert!(!repeated.all_subcases_passed());
    let run = integration::join(&ManifestInput::from_a(&repeated), &original_b, &a, &b);
    assert_eq!(run.subcase("FND-02-I-01").unwrap().outcome, Outcome::Fail);
    let mut inconsistent = b.clone();
    inconsistent.subcases[0].diagnostic_count = 1;
    assert!(!inconsistent.all_subcases_passed());
    let mut renamed = b.clone();
    renamed.subcases[1].name = b.subcases[0].name.clone();
    assert!(!renamed.all_subcases_passed());

    let other = Fixture::with_plan("different-plan", &format!("{FIXTURE_PLAN}\n"));
    let (other_a, other_b) = slices(&other);
    assert_ne!(b.plan_blob_sha1, other_b.plan_blob_sha1);
    let other_input = ManifestInput::from_b(&other_b);
    assert!(
        integration::join(
            &ManifestInput::from_a(&other_a),
            &other_input,
            &other_a,
            &other_b,
        )
        .passed()
    );
    let mixed = integration::join(&original_a, &other_input, &a, &other_b);
    assert!(!mixed.passed());
    assert_eq!(mixed.subcase("FND-02-I-03").unwrap().outcome, Outcome::Fail);
    let mut stale = a.clone();
    stale.source_tree_sha256 = "0".repeat(64);
    let run = integration::join(&ManifestInput::from_a(&stale), &original_b, &stale, &b);
    assert_eq!(run.subcase("FND-02-I-04").unwrap().outcome, Outcome::Fail);
}

#[test]
fn checker_binary_requires_the_claimed_issue_and_a_joined_plan() {
    let fixture = Fixture::new("binary");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lease = fixture.root.join("lease.toml");
    let declaration = fixture.root.join("claim.toml");
    let run = |mode: &str, issue: &str, declared: &str, claim: Option<u64>, extra: &[&str]| {
        fs::write(
            &declaration,
            format!(
                "schema = '{DECLARATION_SCHEMA}'\nproject_key = '/repo'\nagent_name = 'Agent'\n\
             issue_id = '{declared}'\npaths = ['tools/xtask/src/main.rs']\n"
            ),
        )
        .unwrap();
        let until = now + 7200;
        fs::write(
            &lease,
            format!(
                "schema = '{SNAPSHOT_SCHEMA}'\nproject_key = '/repo'\nagent_name = 'Agent'\n\
             generated_at = {now}\n[[lease]]\nlease_id = 'L1'\npath = 'tools/xtask/src/main.rs'\n\
             exclusive = true\nissue_id = '{declared}'\nexpires_at = {until}\n\
             history = [{{ at = {now}, until = {until} }}]\n"
            ),
        )
        .unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_fastmcp-xtask"));
        command
            .current_dir(&fixture.root)
            .args(["plan-tracker-check", mode]);
        if !issue.is_empty() {
            command.arg(issue);
        }
        command
            .arg("--declaration-json")
            .arg(&declaration)
            .arg("--reservations-json")
            .arg(&lease);
        if let Some(seconds) = claim {
            command.arg("--claimed-at").arg(seconds.to_string());
        }
        command.args(extra).output().unwrap()
    };
    let export = fs::read(fixture.root.join(BEADS_EXPORT_PATH)).unwrap();
    for mode in ["all", "preclaim", "preclose"] {
        let issue = if mode == "all" { "" } else { "bd-a" };
        let pass = run(mode, issue, "bd-a", Some(now), &[]);
        assert!(
            pass.status.success(),
            "{}",
            String::from_utf8_lossy(&pass.stderr)
        );
        let stdout = String::from_utf8(pass.stdout).unwrap();
        for (id, name) in I_SUBCASES {
            assert!(stdout.contains(&format!("{id} {name} Pass diagnostics=0")));
        }
        if mode != "all" {
            let wrong = run(mode, "bd-b", "bd-a", Some(now), &[]);
            assert!(!wrong.status.success());
            assert!(String::from_utf8_lossy(&wrong.stderr).contains("does not match"));
            let missing = run(mode, "bd-absent", "bd-absent", Some(now), &[]);
            assert!(!missing.status.success());
            assert!(String::from_utf8_lossy(&missing.stderr).contains("absent from the tracker"));
        }
    }
    for extra in [
        &["--claimed-at", "0"][..],
        &["--declaration-json", "missing.toml"],
        &["--reservations-json", "missing.toml"],
        &["--unknown", "anything"],
        &["--claimed-at"],
        &["bd-b"],
    ] {
        let bad = run("preclose", "bd-a", "bd-a", Some(now), extra);
        assert!(!bad.status.success(), "{extra:?}");
        assert!(bad.stdout.is_empty());
        assert!(String::from_utf8_lossy(&bad.stderr).contains("usage:"));
    }
    let absent = run("preclose", "bd-a", "bd-a", None, &[]);
    assert!(!absent.status.success());
    assert!(String::from_utf8_lossy(&absent.stderr).contains("--claimed-at is required"));
    let future = run("preclose", "bd-a", "bd-a", Some(now + 1), &[]);
    assert!(!future.status.success());
    assert!(
        String::from_utf8_lossy(&future.stdout)
            .contains("FND-02-B-03 mode-golden-mutation-preclose Fail")
    );
    // A still reads its exact, recorded bytes at a different location.
    // B alone sees a second plan. Neither independent slice detects the split.
    let registry = fixture.root.join(plan_tracker::SOURCES_PATH);
    let text = fs::read_to_string(&registry).unwrap();
    fs::write(fixture.root.join("first.md"), FIXTURE_PLAN).unwrap();
    fs::write(&registry, text.replacen(PLAN_PATH, "first.md", 1)).unwrap();
    fs::write(fixture.root.join(PLAN_PATH), format!("{FIXTURE_PLAN}\n")).unwrap();
    let mixed = run("all", "", "bd-a", Some(now), &[]);
    assert!(!mixed.status.success());
    assert!(
        String::from_utf8_lossy(&mixed.stdout)
            .contains("FND-02-I-03 all-mode-joined-projection Fail")
    );
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("plan_blob_sha1"));
    assert_eq!(
        fs::read(fixture.root.join(BEADS_EXPORT_PATH)).unwrap(),
        export
    );
}

// ----------------------------------------------------------------- positive

#[test]
fn fnd_02_i_positive() {
    let fixture = Fixture::new("positive");
    let (a, b) = slices(&fixture);

    let a_input = ManifestInput::from_a(&a);
    let b_input = ManifestInput::from_b(&b);
    let run = integration::join(&a_input, &b_input, &a, &b);

    assert!(
        run.report.is_clean(),
        "expected a clean join, got:\n{}",
        run.report.render()
    );
    assert!(run.passed());

    // Exactly the four declared subcases, in order, all passing.
    let observed: Vec<(&str, &str)> = run
        .manifest
        .subcases
        .iter()
        .map(|s| (s.id.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(observed, I_SUBCASES.to_vec());
    assert!(
        run.manifest
            .subcases
            .iter()
            .all(|s| s.outcome == Outcome::Pass && s.diagnostic_count == 0)
    );

    // Minimum input cardinality: two manifests and four subcases.
    assert_eq!(run.manifest.input_manifest_count, 2);
    assert_eq!(run.manifest.subcases.len(), 4);

    // The receipt carries both input digests and the joined digests.
    assert_eq!(run.manifest.schema, "fnd-02-integration-manifest-v1");
    assert_eq!(run.manifest.a_manifest_sha256, a.digest());
    assert_eq!(run.manifest.b_manifest_sha256, b.digest());
    assert_eq!(run.manifest.joined_graph_sha256, b.canonical_graph_sha256);
    assert_eq!(run.manifest.joined_corpus_sha256, b.canonical_corpus_sha256);
    assert_eq!(
        run.manifest.joined_trace_table_sha256,
        a.canonical_trace_table_sha256
    );
    assert!(run.manifest.digests_are_canonical());
    assert_eq!(run.manifest.consumer_id, I_CONSUMER);
    assert_eq!(run.manifest.write_counters, [0; 5]);

    // The two inputs are genuinely distinct receipts.
    assert_ne!(
        run.manifest.a_manifest_sha256,
        run.manifest.b_manifest_sha256
    );
}

// ---------------------------------------------------------------- negative

/// The one-variable planted negative: only the B manifest's graph digest
/// changes, which breaks its byte binding.
#[test]
fn fnd_02_i_planted_negative() {
    let fixture = Fixture::new("negative");
    let (a, mut b) = slices(&fixture);

    let a_input = ManifestInput::from_a(&a);
    let honest_b = ManifestInput::from_b(&b);

    // Baseline: the unmutated join passes, so the rejection below is
    // attributable to the mutation alone.
    let baseline = integration::join(&a_input, &honest_b, &a, &b);
    assert!(baseline.passed(), "the unmutated join must pass");

    // Change exactly one field: the B manifest's graph digest. The declared
    // digest still describes the original bytes, so the binding must break.
    let original_graph_digest = b.canonical_graph_sha256.clone();
    b.canonical_graph_sha256 = "f".repeat(64);
    let tampered = ManifestInput {
        schema: honest_b.schema.clone(),
        canonical_json: b.to_canonical_json(),
        declared_digest: honest_b.declared_digest.clone(),
    };

    let run = integration::join(&a_input, &tampered, &a, &b);

    assert!(!run.passed(), "a broken manifest binding must not pass");
    assert_eq!(
        run.report.codes(),
        vec![Code::ManifestBindingMismatch],
        "exactly the manifest-binding diagnostic:\n{}",
        run.report.render()
    );
    assert_eq!(
        run.subcase("FND-02-I-02").expect("I-02").outcome,
        Outcome::Fail
    );
    // Only the B-consuming subcase fails; the A binding is untouched.
    assert_eq!(
        run.subcase("FND-02-I-01").expect("I-01").outcome,
        Outcome::Pass
    );

    // The A manifest and the honest B receipt are unchanged.
    assert_eq!(a_input.declared_digest, a.digest());
    assert_eq!(honest_b.declared_digest, run.manifest.b_manifest_sha256);
    assert_ne!(original_graph_digest, b.canonical_graph_sha256);
    assert_eq!(run.manifest.write_counters, [0; 5]);
}

// --------------------------------------------------------- ordered subcases

/// FND-02-I-01: the A manifest is consumed by its bytes.
#[test]
fn fnd_02_i_01_consume_a_manifest() {
    let fixture = Fixture::new("consume-a");
    let (a, b) = slices(&fixture);

    let honest = ManifestInput::from_a(&a);
    assert_eq!(honest.observed_digest(), honest.declared_digest);
    assert!(integration::join(&honest, &ManifestInput::from_b(&b), &a, &b).passed());

    let tampered = ManifestInput {
        declared_digest: "0".repeat(64),
        ..honest
    };
    let run = integration::join(&tampered, &ManifestInput::from_b(&b), &a, &b);
    assert_eq!(
        run.subcase("FND-02-I-01").expect("I-01").outcome,
        Outcome::Fail
    );
    assert!(run.report.has(Code::ManifestBindingMismatch));
}

/// FND-02-I-02: the B manifest is consumed by its bytes.
#[test]
fn fnd_02_i_02_consume_b_manifest() {
    let fixture = Fixture::new("consume-b");
    let (a, b) = slices(&fixture);

    let honest = ManifestInput::from_b(&b);
    assert_eq!(honest.observed_digest(), honest.declared_digest);

    // A single flipped character in the bytes breaks the binding.
    let flipped = ManifestInput {
        canonical_json: honest.canonical_json.replacen("fnd-02-b", "fnd-02-B", 1),
        ..honest.clone()
    };
    assert_ne!(flipped.observed_digest(), flipped.declared_digest);
    let run = integration::join(&ManifestInput::from_a(&a), &flipped, &a, &b);
    assert_eq!(
        run.subcase("FND-02-I-02").expect("I-02").outcome,
        Outcome::Fail
    );
}

/// FND-02-I-03: the join refuses slices produced under different
/// configurations, and refuses a slice that did not pass.
#[test]
fn fnd_02_i_03_all_mode_joined_projection() {
    let fixture = Fixture::new("joined");
    let (a, mut b) = slices(&fixture);

    // A configuration conflict.
    b.target = "aarch64-apple-darwin".to_owned();
    let run = integration::join(
        &ManifestInput::from_a(&a),
        &ManifestInput::from_b(&b),
        &a,
        &b,
    );
    assert!(run.report.has(Code::ManifestJoinConflict));
    assert_eq!(
        run.subcase("FND-02-I-03").expect("I-03").outcome,
        Outcome::Fail
    );

    // A failed slice cannot be joined into a passing receipt.
    let (a, mut b) = slices(&fixture);
    b.subcases[0].outcome = Outcome::Fail;
    let run = integration::join(
        &ManifestInput::from_a(&a),
        &ManifestInput::from_b(&b),
        &a,
        &b,
    );
    assert!(run.report.has(Code::ManifestJoinConflict));
    assert!(
        run.report
            .diagnostics()
            .iter()
            .any(|d| d.field == "b_subcases")
    );
}

/// FND-02-I-04: every carried digest is an exact canonical rendering.
#[test]
fn fnd_02_i_04_exact_receipt_binding() {
    let fixture = Fixture::new("binding");
    let (a, mut b) = slices(&fixture);
    assert!(
        integration::join(
            &ManifestInput::from_a(&a),
            &ManifestInput::from_b(&b),
            &a,
            &b
        )
        .passed()
    );

    // An uppercase digest is a different rendering and is rejected.
    b.canonical_corpus_sha256 = b.canonical_corpus_sha256.to_uppercase();
    let input = ManifestInput::from_b(&b);
    let run = integration::join(&ManifestInput::from_a(&a), &input, &a, &b);
    assert_eq!(
        run.subcase("FND-02-I-04").expect("I-04").outcome,
        Outcome::Fail
    );
    assert!(
        run.report
            .diagnostics()
            .iter()
            .any(|d| d.field == "joined_corpus_sha256")
    );

    // A truncated digest is rejected too.
    let (a, mut b) = slices(&fixture);
    b.canonical_graph_sha256.truncate(63);
    let input = ManifestInput::from_b(&b);
    let run = integration::join(&ManifestInput::from_a(&a), &input, &a, &b);
    assert_eq!(
        run.subcase("FND-02-I-04").expect("I-04").outcome,
        Outcome::Fail
    );
}
