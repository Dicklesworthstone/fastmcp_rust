//! Mechanical detector for `bd-s888g`: every `optional = true` dependency
//! declared in a workspace member's `[dependencies]` must be referenced by
//! non-test production source in that member (or explicitly baselined as a
//! pure feature-forwarding / test-fixture edge).
//!
//! WHY THIS DETECTOR EXISTS:
//! Before `bd-s888g`, `argon2 = "=0.6.0"` (in `fastmcp-server`) and
//! `html5ever = "=0.40.1"` (in `fastmcp-server` and `fastmcp-client`) compiled
//! into optional feature graphs (`builtin-auth-server`, `apps`) with ZERO call
//! sites anywhere in `src/`, silently creating dead dependency bloat and
//! giving readers a false impression that Argon2id KDF and HTML5 parsing were
//! wired.
//!
//! Lives in `tools/xtask/tests/` (outside FND-01's `closed_scan_roots = ["crates", ".github"]`)
//! so it runs unconditionally under `cargo test --workspace` with zero
//! `required-features`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("tools/xtask sits two levels below the repository root")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{} must be readable: {e}", path.display()))
}

fn workspace_members(root: &Path) -> Vec<String> {
    let parsed: toml::Value =
        toml::from_str(&read(&root.join("Cargo.toml"))).expect("root Cargo.toml must parse");
    parsed
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .expect("root Cargo.toml must declare workspace.members")
        .iter()
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn rust_sources(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Strip `#[cfg(...test...)]` blocks so a test-only reference cannot mask a
/// dead production optional dependency.
fn strip_cfg_test_blocks(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = chars;
    let mut index = 0usize;
    while let Some(found) = text[index..].find("#[cfg(") {
        let start = index + found;
        let Some(close) = text[start..].find(")]") else {
            break;
        };
        let attribute = &text[start..start + close + 2];
        index = start + close + 2;
        if !attribute
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|token| token == "test")
        {
            continue;
        }
        let tail = &text[index..];
        let Some(brace) = tail.find('{') else {
            continue;
        };
        if brace > 400 || tail[..brace].contains(';') {
            continue;
        }
        let open = index + brace;
        let mut depth = 0i32;
        let mut cursor = open;
        for (offset, character) in text[open..].char_indices() {
            if character == '{' {
                depth += 1;
            } else if character == '}' {
                depth -= 1;
                if depth == 0 {
                    cursor = open + offset;
                    break;
                }
            }
        }
        let from = text[..start].chars().count();
        let to = text[..=cursor.min(text.len() - 1)].chars().count();
        for slot in out.iter_mut().take(to).skip(from) {
            if *slot != '\n' {
                *slot = ' ';
            }
        }
        index = cursor + 1;
    }
    out.into_iter().collect()
}

/// Optional dependencies declared in a member's `[dependencies]` table,
/// returned as `(manifest_key, rust_crate_ident)`.
fn optional_dependencies(manifest_toml: &str) -> Vec<(String, String)> {
    let parsed: toml::Value = toml::from_str(manifest_toml).expect("member manifest parses");
    let Some(deps) = parsed.get("dependencies").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, value) in deps {
        let is_optional = value
            .as_table()
            .and_then(|table| table.get("optional"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        if is_optional {
            let ident = key.replace('-', "_");
            out.push((key.clone(), ident));
        }
    }
    out.sort();
    out
}

/// Whether non-test Rust source contains a crate-path reference to `ident`
/// (`ident::`, `use ident`, `extern crate ident`, or `ident!`).
fn source_references_crate(production_source: &str, ident: &str) -> bool {
    let needles = [
        format!("{ident}::"),
        format!("use {ident};"),
        format!("use {ident} as "),
        format!("extern crate {ident}"),
        format!("{ident}!"),
    ];
    for needle in &needles {
        let bytes = production_source.as_bytes();
        let mut from = 0usize;
        while let Some(pos) = production_source[from..].find(needle.as_str()) {
            let start = from + pos;
            let before_ok = start == 0 || {
                let c = bytes[start - 1];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            if before_ok {
                return true;
            }
            from = start + needle.len();
        }
    }
    false
}

/// Pure evaluator for a single member manifest + production `src/` texts.
fn unused_optional_deps_for_member(manifest_toml: &str, src_files: &[&str]) -> BTreeSet<String> {
    let stripped: Vec<String> = src_files
        .iter()
        .map(|src| strip_cfg_test_blocks(src))
        .collect();
    let mut unused = BTreeSet::new();
    for (dep_key, ident) in optional_dependencies(manifest_toml) {
        let used = stripped
            .iter()
            .any(|src| source_references_crate(src, &ident));
        if !used {
            unused.insert(dep_key);
        }
    }
    unused
}

/// The ONLY optional dependencies allowed to have zero `src/` references:
/// - `crates/fastmcp/fastmcp-console`: facade feature-equation forwarding edge
///   (`fastmcp-console/*` in `crates/fastmcp/Cargo.toml` + `trybuild_tests.rs`).
/// - `crates/fastmcp-cli/fastmcp-rust`: `e2e-fixture` test-target fixture edge.
/// - `crates/fastmcp-cli/fastmcp-server`: documented `jwt-resource-auth`
///   feature-forwarding edge tracked in `README.md`.
///
/// Checked two-way: if an exempted dependency gains a `src/` consumer or is
/// removed from `Cargo.toml`, the test fails loudly so this list cannot rot.
const EXEMPT_OPTIONAL_DEPS: &[(&str, &str)] = &[
    ("crates/fastmcp", "fastmcp-console"),
    ("crates/fastmcp-cli", "fastmcp-rust"),
    ("crates/fastmcp-cli", "fastmcp-server"),
];

#[test]
fn every_optional_dependency_is_consumed_by_production_source_or_explicitly_exempted() {
    let root = repo_root();
    let exempt: BTreeSet<(String, String)> = EXEMPT_OPTIONAL_DEPS
        .iter()
        .map(|(member, dep)| ((*member).to_owned(), (*dep).to_owned()))
        .collect();

    let mut total_optional_seen = 0usize;
    let mut unconsumed = BTreeSet::new();

    for member in workspace_members(&root) {
        let manifest_path = root.join(&member).join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let manifest = read(&manifest_path);
        let declared = optional_dependencies(&manifest);
        total_optional_seen += declared.len();

        let src_texts: Vec<String> = rust_sources(&root.join(&member).join("src"))
            .into_iter()
            .map(|path| read(&path))
            .collect();
        let src_refs: Vec<&str> = src_texts.iter().map(String::as_str).collect();

        for dep in unused_optional_deps_for_member(&manifest, &src_refs) {
            unconsumed.insert((member.clone(), dep));
        }
    }

    // Positive control: the workspace declares optional dependencies (argon2,
    // html5ever, ring, zeroize, etc.), so 0 means the parser broke.
    assert!(
        total_optional_seen >= 8,
        "expected >= 8 workspace optional dependencies, saw only {total_optional_seen}"
    );

    let unexpected: Vec<String> = unconsumed
        .difference(&exempt)
        .map(|(member, dep)| {
            format!("{member}: optional dependency `{dep}` has zero production src/ references")
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "dead optional dependencies detected (wire them into production src/ or remove them):\n  {}",
        unexpected.join("\n  ")
    );

    let stale_exemptions: Vec<String> = exempt
        .difference(&unconsumed)
        .map(|(member, dep)| format!("{member}/{dep}"))
        .collect();
    assert!(
        stale_exemptions.is_empty(),
        "EXEMPT_OPTIONAL_DEPS is stale (these entries are now used in src/ or removed from Cargo.toml):\n  {}",
        stale_exemptions.join("\n  ")
    );
}

#[test]
fn planted_dead_optional_dependency_is_detected_and_wired_dependency_passes() {
    let manifest = r#"
[package]
name = "synthetic-crate"
version = "0.1.0"

[dependencies]
phantom-crypto = { version = "=1.0.0", optional = true }
wired-parser = { version = "=2.0.0", optional = true }
"#;

    // Planted negative (RH-5): `phantom-crypto` is only referenced inside
    // `#[cfg(test)]` while `wired-parser` is called in production code.
    let src_with_dead_dep = r#"
pub fn parse(input: &str) -> usize {
    wired_parser::count(input)
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_in_tests() {
        let _ = phantom_crypto::hash(b"x");
    }
}
"#;
    assert_eq!(
        unused_optional_deps_for_member(manifest, &[src_with_dead_dep]),
        BTreeSet::from(["phantom-crypto".to_owned()]),
        "a test-only reference must NOT satisfy the production optional-dep gate"
    );

    // Near-identical positive: wiring `phantom_crypto` into production clears it.
    let src_both_wired = "
pub fn parse(input: &str) -> usize {
    let _ = phantom_crypto::hash(input.as_bytes());
    wired_parser::count(input)
}
";
    assert!(
        unused_optional_deps_for_member(manifest, &[src_both_wired]).is_empty(),
        "wiring both optional dependencies in production src/ must clear the finding"
    );
}

// ---------------------------------------------------------------------------
// bd-fbnoc: Single-feature cfg satisfiability & inert-target forwarding checks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CfgExpr {
    Feature(String),
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

impl CfgExpr {
    fn mentions_feature(&self, target: &str) -> bool {
        match self {
            Self::Feature(name) => name == target,
            Self::All(items) | Self::Any(items) => items.iter().any(|e| e.mentions_feature(target)),
            Self::Not(inner) => inner.mentions_feature(target),
            Self::Other => false,
        }
    }

    fn eval(&self, active_features: &BTreeSet<String>) -> Tri {
        match self {
            Self::Feature(name) => {
                if active_features.contains(name) {
                    Tri::True
                } else {
                    Tri::False
                }
            }
            Self::All(items) => {
                let mut saw_unknown = false;
                for item in items {
                    match item.eval(active_features) {
                        Tri::False => return Tri::False,
                        Tri::Unknown => saw_unknown = true,
                        Tri::True => {}
                    }
                }
                if saw_unknown { Tri::Unknown } else { Tri::True }
            }
            Self::Any(items) => {
                let mut saw_unknown = false;
                for item in items {
                    match item.eval(active_features) {
                        Tri::True => return Tri::True,
                        Tri::Unknown => saw_unknown = true,
                        Tri::False => {}
                    }
                }
                if saw_unknown {
                    Tri::Unknown
                } else {
                    Tri::False
                }
            }
            Self::Not(inner) => match inner.eval(active_features) {
                Tri::True => Tri::False,
                Tri::False => Tri::True,
                Tri::Unknown => Tri::Unknown,
            },
            Self::Other => Tri::Unknown,
        }
    }

    fn may_be_true(&self, active_features: &BTreeSet<String>) -> bool {
        self.eval(active_features) != Tri::False
    }
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = input[start..idx].trim();
                if !part.is_empty() {
                    parts.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_cfg_expr(raw: &str) -> CfgExpr {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("all(").and_then(|r| r.strip_suffix(')')) {
        return CfgExpr::All(
            split_top_level_commas(inner)
                .into_iter()
                .map(parse_cfg_expr)
                .collect(),
        );
    }
    if let Some(inner) = s.strip_prefix("any(").and_then(|r| r.strip_suffix(')')) {
        return CfgExpr::Any(
            split_top_level_commas(inner)
                .into_iter()
                .map(parse_cfg_expr)
                .collect(),
        );
    }
    if let Some(inner) = s.strip_prefix("not(").and_then(|r| r.strip_suffix(')')) {
        return CfgExpr::Not(Box::new(parse_cfg_expr(inner)));
    }
    if let Some(rest) = s.strip_prefix("feature") {
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix('=') {
            let val = rest.trim();
            if let Some(name) = val.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                return CfgExpr::Feature(name.to_owned());
            }
        }
    }
    CfgExpr::Other
}

fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Extract `(predicate, enclosing_predicates)` for every `#[cfg(...)]` and
/// `cfg!(...)` site in `src`, ignoring comments and string literals.
fn collect_cfg_sites_with_enclosing(src: &str) -> Vec<(CfgExpr, Vec<CfgExpr>)> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut results = Vec::new();
    let mut pending_item_cfgs: Vec<CfgExpr> = Vec::new();
    // Each `{` pushes the `#[cfg(...)]` attributes attached to that block/item.
    let mut block_stack: Vec<Vec<CfgExpr>> = Vec::new();

    while i < bytes.len() {
        // Line comment
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment (nested)
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r#"..."# or br#"..."#
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r'))
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        // Normal string literal
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Char literal (avoid lifetimes like `'a`)
        if bytes[i] == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && j - i < 12 {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        // `#[cfg(...)]` or `#![cfg(...)]`
        if bytes[i] == b'#' {
            let inner_attr = i + 1 < bytes.len() && bytes[i + 1] == b'!';
            let bracket = if inner_attr { i + 2 } else { i + 1 };
            if bracket < bytes.len() && bytes[bracket] == b'[' {
                let after = src[bracket + 1..].trim_start();
                let offset = (bracket + 1) + (src[bracket + 1..].len() - after.len());
                if src[offset..].starts_with("cfg(") {
                    let open_paren = offset + 3;
                    if let Some(close_paren) = find_matching_paren(bytes, open_paren) {
                        let expr = parse_cfg_expr(&src[open_paren + 1..close_paren]);
                        let mut enclosing: Vec<CfgExpr> = block_stack
                            .iter()
                            .flat_map(|level| level.iter().cloned())
                            .collect();
                        enclosing.extend(pending_item_cfgs.iter().cloned());
                        results.push((expr.clone(), enclosing));
                        if inner_attr {
                            if let Some(top) = block_stack.last_mut() {
                                top.push(expr);
                            } else {
                                block_stack.push(vec![expr]);
                            }
                        } else {
                            pending_item_cfgs.push(expr);
                        }
                        if let Some(close_bracket) = src[close_paren..].find(']') {
                            i = close_paren + close_bracket + 1;
                            continue;
                        }
                    }
                }
            }
        }
        // `cfg!(...)` macro
        if bytes[i..].starts_with(b"cfg!(")
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let open_paren = i + 4;
            if let Some(close_paren) = find_matching_paren(bytes, open_paren) {
                let expr = parse_cfg_expr(&src[open_paren + 1..close_paren]);
                let mut enclosing: Vec<CfgExpr> = block_stack
                    .iter()
                    .flat_map(|level| level.iter().cloned())
                    .collect();
                enclosing.extend(pending_item_cfgs.iter().cloned());
                results.push((expr, enclosing));
                i = close_paren + 1;
                continue;
            }
        }

        match bytes[i] {
            b'{' => {
                block_stack.push(std::mem::take(&mut pending_item_cfgs));
            }
            b'}' => {
                pending_item_cfgs.clear();
                block_stack.pop();
            }
            b';' | b',' => {
                pending_item_cfgs.clear();
            }
            _ => {}
        }
        i += 1;
    }

    results
}

fn feature_table(manifest_toml: &str) -> BTreeMap<String, Vec<String>> {
    let parsed: toml::Value = toml::from_str(manifest_toml).expect("member manifest parses");
    let Some(features) = parsed.get("features").and_then(toml::Value::as_table) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (name, val) in features {
        let entries = val
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .map(str::to_owned)
            .collect();
        out.insert(name.clone(), entries);
    }
    out
}

fn local_feature_closure(features: &BTreeMap<String, Vec<String>>, seed: &str) -> BTreeSet<String> {
    let mut active = BTreeSet::new();
    let mut stack = vec![seed.to_owned()];
    while let Some(current) = stack.pop() {
        if !active.insert(current.clone()) {
            continue;
        }
        if let Some(entries) = features.get(&current) {
            for entry in entries {
                if !entry.contains('/')
                    && !entry.starts_with("dep:")
                    && features.contains_key(entry)
                {
                    stack.push(entry.clone());
                }
            }
        }
    }
    active
}

/// Pure evaluator for `bd-fbnoc`: returns every declared feature (other than
/// `default`) that IS mentioned in production `#[cfg(...)]` / `cfg!(...)` sites
/// in `src/`, yet has ZERO satisfiable production sites when enabled alone via
/// `--no-default-features --features <F>` (taking its transitive local feature
/// implications in `[features]` into account).
fn unsatisfiable_single_features_for_member(
    manifest_toml: &str,
    src_files: &[&str],
) -> BTreeSet<String> {
    let features = feature_table(manifest_toml);
    let stripped: Vec<String> = src_files
        .iter()
        .map(|src| strip_cfg_test_blocks(src))
        .collect();
    let sites: Vec<(CfgExpr, Vec<CfgExpr>)> = stripped
        .iter()
        .flat_map(|src| collect_cfg_sites_with_enclosing(src))
        .collect();

    let mut bad = BTreeSet::new();
    for feature in features.keys() {
        if feature == "default" {
            continue;
        }
        let matching: Vec<&(CfgExpr, Vec<CfgExpr>)> = sites
            .iter()
            .filter(|(expr, _)| expr.mentions_feature(feature))
            .collect();
        if matching.is_empty() {
            continue;
        }
        let active = local_feature_closure(&features, feature);
        let any_reachable = matching.iter().any(|(expr, enclosing)| {
            expr.may_be_true(&active) && enclosing.iter().all(|outer| outer.may_be_true(&active))
        });
        if !any_reachable {
            bad.insert(feature.clone());
        }
    }
    bad
}

/// Pure evaluator for `bd-fbnoc`: returns any feature-forwarding entry targeting
/// `fastmcp-server`'s inert `websocket-experimental` marker instead of its
/// active `websocket` feature.
fn inert_server_websocket_forwardings(manifest_toml: &str) -> BTreeSet<(String, String)> {
    let mut bad = BTreeSet::new();
    for (feature, entries) in feature_table(manifest_toml) {
        for entry in entries {
            if entry == "fastmcp-server/websocket-experimental"
                || entry == "fastmcp-server?/websocket-experimental"
            {
                bad.insert((feature.clone(), entry));
            }
        }
    }
    bad
}

#[test]
fn every_src_gated_feature_is_satisfiable_under_single_feature_activation() {
    let root = repo_root();
    let mut checked_features = 0usize;
    let mut violations = Vec::new();

    for member in workspace_members(&root) {
        let manifest_path = root.join(&member).join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let manifest = read(&manifest_path);
        checked_features += feature_table(&manifest).len();

        let src_texts: Vec<String> = rust_sources(&root.join(&member).join("src"))
            .into_iter()
            .map(|path| read(&path))
            .collect();
        let src_refs: Vec<&str> = src_texts.iter().map(String::as_str).collect();

        for feat in unsatisfiable_single_features_for_member(&manifest, &src_refs) {
            violations.push(format!(
                "{member}: feature `{feat}` appears in production cfg sites but activates ZERO reachable sites under `--no-default-features --features {feat}`"
            ));
        }

        for (feat, target) in inert_server_websocket_forwardings(&manifest) {
            violations.push(format!(
                "{member}: feature `{feat}` forwards `{target}` (inert); forward `fastmcp-server?/websocket` or `fastmcp-server/websocket` instead"
            ));
        }
    }

    assert!(
        checked_features >= 30,
        "expected >= 30 declared workspace features, saw {checked_features}"
    );
    assert!(
        violations.is_empty(),
        "Cargo feature contradictions detected (bd-fbnoc):\n  {}",
        violations.join("\n  ")
    );

    // Positive witness: fastmcp-cli's websocket-experimental forwards the active server feature.
    let cli_features = feature_table(&read(&root.join("crates/fastmcp-cli/Cargo.toml")));
    let cli_ws = cli_features
        .get("websocket-experimental")
        .expect("fastmcp-cli declares websocket-experimental");
    assert!(
        cli_ws
            .iter()
            .any(|entry| entry == "fastmcp-server?/websocket"),
        "fastmcp-cli/websocket-experimental must forward fastmcp-server?/websocket; got {cli_ws:?}"
    );
}

#[test]
fn planted_unsatisfiable_single_feature_and_inert_forwarding_are_detected() {
    // Planted negative 1 (RH-5): mirrors the pre-bd-fbnoc fastmcp-server bug
    // where `oauth-client-credentials = ["fastmcp-protocol/jose"]` pulled jose
    // while every production cfg site also required `builtin-auth-server`
    // (either directly via `all(...)` or nested inside an outer cfg block).
    let broken_server_manifest = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
builtin-auth-server = ["fastmcp-protocol/jose"]
oauth-client-credentials = ["fastmcp-protocol/jose"]
"#;
    let server_src = r#"
#[cfg(all(feature = "builtin-auth-server", feature = "oauth-client-credentials"))]
pub fn machine_grant() {}

#[cfg(feature = "builtin-auth-server")]
pub fn dispatch_token() {
    #[cfg(feature = "oauth-client-credentials")]
    {
        machine_grant();
    }
}
"#;
    assert_eq!(
        unsatisfiable_single_features_for_member(broken_server_manifest, &[server_src]),
        BTreeSet::from(["oauth-client-credentials".to_owned()]),
        "a feature whose every production cfg requires an unimplied sibling must be flagged"
    );

    // Near-identical positive: implying `builtin-auth-server` makes it satisfiable.
    let fixed_server_manifest = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
builtin-auth-server = ["fastmcp-protocol/jose"]
oauth-client-credentials = ["builtin-auth-server"]
"#;
    assert!(
        unsatisfiable_single_features_for_member(fixed_server_manifest, &[server_src]).is_empty(),
        "implying `builtin-auth-server` must satisfy `oauth-client-credentials` under single-feature activation"
    );

    // Planted negative 2 (RH-5): mirrors the pre-bd-fbnoc fastmcp-cli bug.
    let broken_cli_manifest = r#"
[package]
name = "synthetic-cli"
version = "0.1.0"

[features]
websocket-experimental = ["fastmcp-server?/websocket-experimental"]
"#;
    assert_eq!(
        inert_server_websocket_forwardings(broken_cli_manifest),
        BTreeSet::from([(
            "websocket-experimental".to_owned(),
            "fastmcp-server?/websocket-experimental".to_owned()
        )]),
        "forwarding inert fastmcp-server?/websocket-experimental must be flagged"
    );

    let fixed_cli_manifest = r#"
[package]
name = "synthetic-cli"
version = "0.1.0"

[features]
websocket-experimental = ["fastmcp-server?/websocket"]
"#;
    assert!(
        inert_server_websocket_forwardings(fixed_cli_manifest).is_empty(),
        "forwarding active fastmcp-server?/websocket must pass"
    );
}

// ---------------------------------------------------------------------------
// Weak dependency features, and fastmcp-server's proxy-client lockstep.
//
// Cargo writes the dependency named by a weak `dep?/feature` reference into the
// consumer's Cargo.lock even when nothing enables it (rust-lang/cargo#10801).
// fastmcp-server's `fastmcp-client?/` and `fastmcp-console?/` references put
// both crates, and the client's rustls/ring/cc stack, into the lockfile of a
// TLS-free headless `legacy-2024-11-05` consumer that compiles none of them.
// The server now pairs the client's features with `proxy` through explicit
// `proxy-*` features. These checks keep the weak references out and keep each
// pairing complete.
// ---------------------------------------------------------------------------

/// Pure evaluator: every weak dependency-feature reference in a member's
/// `[features]` table, as `(feature, entry)`.
fn weak_dependency_feature_references(manifest_toml: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (feature, entries) in feature_table(manifest_toml) {
        for entry in entries {
            if entry
                .split_once('/')
                .is_some_and(|(dep, _)| dep.ends_with('?'))
            {
                out.insert((feature.clone(), entry));
            }
        }
    }
    out
}

/// Members allowed to keep weak references, by `(member, dependency)`.
/// - `crates/fastmcp-cli` (`fastmcp-server`, `fastmcp-rust`): the CLI has no
///   library target, so no crate can depend on it and its weak references reach
///   no consumer's Cargo.lock.
///
/// Checked two-way, so an entry must go once its references do.
const WEAK_REFERENCE_ALLOWANCE: &[(&str, &str)] = &[
    ("crates/fastmcp-cli", "fastmcp-rust"),
    ("crates/fastmcp-cli", "fastmcp-server"),
];

/// fastmcp-server's measured client pairings, as
/// `(composite, server base feature, client feature)`. Without the client's
/// feature, `proxy` plus the base feature fails to compile: E0432/E0599 in the
/// server's proxy for legacy, E0004 inside fastmcp-client for tasks,
/// E0425/E0432 for websocket, and the server's `fastmcp_client::NATIVE_TLS_ROOTS`
/// const assertion for native roots (root selection is internal to the client,
/// so nothing else would fail).
const SERVER_PROXY_LOCKSTEP: &[(&str, &str, &str)] = &[
    (
        "proxy-legacy",
        "legacy-2024-11-05",
        "fastmcp-client/legacy-2024-11-05",
    ),
    ("proxy-tasks", "tasks", "fastmcp-client/tasks"),
    (
        "proxy-native-tls-roots",
        "native-tls-roots",
        "fastmcp-client/native-tls-roots",
    ),
    (
        "proxy-websocket",
        "websocket",
        "fastmcp-client/websocket-experimental",
    ),
];

/// Pure evaluator for fastmcp-server's proxy lockstep. Reports a feature that
/// names `fastmcp-client/` outside a `proxy` closure (it would add the client
/// to a non-proxy graph), a `proxy-*` feature that is not a declared pairing,
/// and a declared pairing that is missing or does not enable `proxy`, its base
/// feature, and the client's feature.
fn server_proxy_lockstep_violations(
    manifest_toml: &str,
    pairings: &[(&str, &str, &str)],
) -> Vec<String> {
    let features = feature_table(manifest_toml);
    let mut violations = Vec::new();
    for (feature, entries) in &features {
        let names_client = entries.iter().any(|e| e.starts_with("fastmcp-client/"));
        if names_client && !local_feature_closure(&features, feature).contains("proxy") {
            violations.push(format!(
                "`{feature}` names fastmcp-client without implying `proxy`"
            ));
        }
        if feature.starts_with("proxy-") && !pairings.iter().any(|(c, _, _)| c == feature) {
            violations.push(format!(
                "`{feature}` is not a declared proxy pairing; add it to SERVER_PROXY_LOCKSTEP"
            ));
        }
    }
    for (composite, base, client) in pairings {
        if !features.contains_key(*composite) {
            violations.push(format!("declared pairing `{composite}` is missing"));
            continue;
        }
        let closure = local_feature_closure(&features, composite);
        let enabled: BTreeSet<&str> = closure
            .iter()
            .filter_map(|f| features.get(f))
            .flatten()
            .map(String::as_str)
            .collect();
        for needed in ["proxy", *base] {
            if !closure.contains(needed) {
                violations.push(format!("`{composite}` does not imply `{needed}`"));
            }
        }
        if !enabled.contains(client) {
            violations.push(format!("`{composite}` does not enable `{client}`"));
        }
    }
    violations
}

#[test]
fn no_member_uses_weak_dependency_features_and_server_proxy_pairings_are_complete() {
    let root = repo_root();
    let mut seen_allowed: BTreeSet<(String, String)> = BTreeSet::new();
    let mut violations = Vec::new();
    let mut members_checked = 0usize;

    for member in workspace_members(&root) {
        let manifest_path = root.join(&member).join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        members_checked += 1;
        for (feature, entry) in weak_dependency_feature_references(&read(&manifest_path)) {
            let dep = entry.split_once('?').map_or("", |(dep, _)| dep);
            if WEAK_REFERENCE_ALLOWANCE.contains(&(member.as_str(), dep)) {
                seen_allowed.insert((member.clone(), dep.to_owned()));
            } else {
                violations.push(format!("{member}: `{feature}` uses weak `{entry}`"));
            }
        }
    }
    for (member, dep) in WEAK_REFERENCE_ALLOWANCE {
        if !seen_allowed.contains(&((*member).to_owned(), (*dep).to_owned())) {
            violations.push(format!(
                "stale WEAK_REFERENCE_ALLOWANCE entry: {member} no longer weakly references {dep}"
            ));
        }
    }

    let server = read(&root.join("crates/fastmcp-server/Cargo.toml"));
    for violation in server_proxy_lockstep_violations(&server, SERVER_PROXY_LOCKSTEP) {
        violations.push(format!("crates/fastmcp-server: {violation}"));
    }
    // Only this assertion stops `proxy` + `native-tls-roots` from building with
    // an upstream client on WebPKI roots; nothing else would fail without it.
    // src/proxy.rs is compiled only under `proxy`, so its own cfg names the
    // other half of the pairing.
    let proxy_src = read(&root.join("crates/fastmcp-server/src/proxy.rs"));
    let guard_cfg = "#[cfg(feature = \"native-tls-roots\")]";
    let guarded = proxy_src.match_indices(guard_cfg).any(|(at, _)| {
        proxy_src[at + guard_cfg.len()..]
            .trim_start()
            .starts_with("const _: () = assert!(\n    fastmcp_client::NATIVE_TLS_ROOTS,")
    });
    if !guarded {
        violations.push(
            "crates/fastmcp-server/src/proxy.rs: the `fastmcp_client::NATIVE_TLS_ROOTS` \
             const assertion for proxy + native-tls-roots is missing"
                .to_owned(),
        );
    }

    assert!(
        members_checked >= 9,
        "expected >= 9 workspace member manifests, read {members_checked}"
    );
    assert!(
        violations.is_empty(),
        "weak dependency features / proxy lockstep:\n  {}",
        violations.join("\n  ")
    );
}

#[test]
fn planted_weak_reference_and_broken_proxy_pairings_are_detected() {
    // Planted negative 1: the pre-change fastmcp-server shape.
    let weak = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
tasks = ["fastmcp-protocol/tasks", "fastmcp-client?/tasks"]
"#;
    assert_eq!(
        weak_dependency_feature_references(weak),
        BTreeSet::from([("tasks".to_owned(), "fastmcp-client?/tasks".to_owned())]),
        "a weak `fastmcp-client?/` reference must be flagged"
    );

    let pairings: &[(&str, &str, &str)] = &[("proxy-tasks", "tasks", "fastmcp-client/tasks")];

    // Planted negative 2: replacing the weak reference with a strong one in the
    // base feature would add the client to every Tasks server.
    let strong_in_base = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
proxy = ["dep:fastmcp-client"]
tasks = ["fastmcp-protocol/tasks", "fastmcp-client/tasks"]
proxy-tasks = ["proxy", "tasks"]
"#;
    assert_eq!(
        server_proxy_lockstep_violations(strong_in_base, pairings),
        vec!["`tasks` names fastmcp-client without implying `proxy`".to_owned()],
        "a base feature naming the client must be flagged"
    );

    // Planted negative 3: the composite drops the client's feature, and an
    // undeclared composite appears.
    let incomplete = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
proxy = ["dep:fastmcp-client"]
tasks = ["fastmcp-protocol/tasks"]
proxy-tasks = ["proxy", "tasks"]
proxy-apps = ["proxy", "fastmcp-client/apps"]
"#;
    assert_eq!(
        server_proxy_lockstep_violations(incomplete, pairings),
        vec![
            "`proxy-apps` is not a declared proxy pairing; add it to SERVER_PROXY_LOCKSTEP"
                .to_owned(),
            "`proxy-tasks` does not enable `fastmcp-client/tasks`".to_owned(),
        ],
        "an incomplete or undeclared pairing must be flagged"
    );

    // Near-identical positive: the shape fastmcp-server now has.
    let fixed = r#"
[package]
name = "synthetic-server"
version = "0.1.0"

[features]
proxy = ["dep:fastmcp-client"]
tasks = ["fastmcp-protocol/tasks"]
proxy-tasks = ["proxy", "tasks", "fastmcp-client/tasks"]
"#;
    assert!(weak_dependency_feature_references(fixed).is_empty());
    assert!(
        server_proxy_lockstep_violations(fixed, pairings).is_empty(),
        "a complete explicit pairing must pass"
    );
}
