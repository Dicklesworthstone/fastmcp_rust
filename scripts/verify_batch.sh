#!/usr/bin/env bash
# Repository qualification entrypoint: installed DSR owns every gate; RCH owns
# heavy execution. No gate reporting, Bead closure, or capability promotion.
# Consumer: batch verifier. Observed defects: empty DSR registrations returned
# success, aliases disagreed, and the previous runner bypassed RCH with SSH.
# Retire this adapter when installed DSR enforces the same inventory/source
# contract; keep the executable negative cases in its replacement.
set -euo pipefail
exec python3 - "$0" "$@" <<'PY'
import argparse
import collections
import contextlib
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

SCRIPT = Path(sys.argv[1]).resolve()
ROOT = SCRIPT.parent.parent
ALIASES = ("fastmcp", "fastmcp_rust")
LIB_KINDS = {"lib", "rlib", "proc-macro", "dylib", "cdylib", "staticlib"}
FND01_POLICY_TARGET = "fastmcp-rust::--test::fnd_01_a_evidence_binding"
SDK_BATCH_EXAMPLE = "fnd_01_sdk_batch"
CHECKOUT_CARGO_MODE = "--_capture-checkout-cargo"
CARGO_LOCK_WAIT_EXIT = 75
COMPILE_PROFILES = {
    "default": [],
    "modern-only": ["--no-default-features"],
    "all-features": ["--all-features"],
}

# THE LANE PARTITION (bd-green-rch-batch-unsatisfiable-qkr6e).
#
# A handful of test targets cannot be evaluated on an RCH worker no matter how
# healthy the fleet is, because `.rchignore` excludes `.git/` and a worker has
# no git repository at all. Every remote batch containing them is permanently
# red, so no batch can ever be centrally closed -- which is the arithmetic
# behind 167 closes in September, 1 in October and 0 in November against 1,018
# commits.
#
# THIS IS A SCOPE SPLIT OF THE INSTRUMENT, NOT A RELAXATION OF ANY ASSERTION
# (RH-1). Every row still runs, exactly once, with its full predicate, on a
# host where its inputs exist. Nothing is skipped, ignored or made
# conditional: `#[ignore]`-on-absence would be gate self-weakening and would
# also let PL-1 count an unexecuted row as executed, turning a visible
# structural failure into an invisible one.
#
# MEMBERSHIP IS MEASURED PER TARGET, by reading what each file actually does at
# RUNTIME rather than by counting how often it mentions a path. That
# distinction removed three targets the filing census had listed and added two
# it had missed:
#
#   NOT HERE, though the filing census listed them. Their only AGENTS.md
#   mentions are inside assertion MESSAGE strings or a module comment, and
#   their filesystem reads are all synced paths:
#     banned_dependency_fence      reads POLICY_PATH and LOCK_PATH only
#     provenance_user_agent_fence  sweeps SWEPT_TREES = ["evidence", "spec"]
#     limit_01_rows_do_not_drift   include_str! of two synced sources
#
#   NOT HERE, measured 2026-11-07: fnd_01_dependency_evidence. It validates a
#   RECORDED `.git` probe (it requires probe_result == "absent-not-found"),
#   never stats `.git` itself, and the eight repository-surface documents it
#   does read -- AGENTS.md, README.md, FEATURE_PARITY.md, CHANGELOG.md,
#   rust-toolchain.toml, crates/fastmcp/src/lib.rs and both workflow files --
#   are NONE of them in `.rchignore`, so a `--clean-overlay --no-overlay`
#   baseline carries all eight. If a remote run of it proves otherwise, add it
#   here WITH the observed failure, not on the strength of this reasoning.
LOCAL_LANE = {
    FND01_POLICY_TARGET:
        "shells out to git (std::process::Command::new(\"git\"), :397) and reads "
        "AGENTS.md from the repository root (:767); the file's own comment at :408 "
        "already records that this check cannot evaluate on a worker",
    "fastmcp-rust::--test::fnd_04_runtime_conformance":
        "reads .git/HEAD and .git/packed-refs directly (:2434). It DEGRADES rather "
        "than fails -- revision_and_tree() returns \"<unresolved>\" when .git is "
        "absent -- which is worse than a red: a remote green here would bind a "
        "receipt with no revision identity at all, defeating PL-5",
    "fastmcp-xtask::--test::fnd_02_a":
        "stats root/.git/index (:44)",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def git(*args, root=ROOT):
    return subprocess.check_output(["git", "-C", str(root), *args]).decode().strip()


def workspace_source_paths(manifest):
    # readme_examples.rs compiles the root README through include_str!.
    paths = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "README.md", "spec", ".cargo", "evidence"}
    members = manifest.get("workspace", {}).get("members", [])
    if not members:
        raise Rejected("workspace member inventory is empty")
    for member in members:
        path = Path(member)
        if path.is_absolute() or ".." in path.parts:
            raise Rejected(f"workspace member is outside the clean-revision source boundary: {member}")
        # Guard each member's top-level directory, including new source files
        # and siblings selected by member globs. A top-level glob needs the
        # whole repository boundary rather than a guessed subset of matches.
        first = path.parts[0] if path.parts else "."
        paths.add("." if any(char in first for char in "*?[") else first)
    return sorted(paths)


def admit_source_inputs(root, paths):
    changed = git("diff", "HEAD", "--name-only", "--", *paths, root=root)
    untracked = git("ls-files", "--others", "--exclude-standard", "--", *paths, root=root)
    if changed or untracked:
        raise Rejected("commit compilation inputs before qualification; clean RCH baseline would omit:\n"
                       + changed + "\n" + untracked)


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Rejected("duplicate JSON field in verification evidence")
    return fields


def reject_constant(_):
    raise Rejected("non-finite JSON constant in verification evidence")


def finite_float(raw, reject=reject_constant):
    # JSON's exponent syntax can overflow float() without calling parse_constant.
    value = float(raw)
    return value if math.isfinite(value) else reject(raw)


def json_objects(text, discriminator):
    # Product stderr can precede a libtest object without a newline. Decode
    # complete objects, advancing past each one so nested objects count once.
    # Only apply the duplicate-field rule to evidence. A test may legitimately
    # print a malformed fixture alongside libtest's own JSON.
    def fields(pairs):
        nonlocal ambiguous
        value = dict(pairs)
        ambiguous |= len(value) != len(pairs)
        return value

    def constant(_):
        nonlocal nonfinite
        nonfinite = True
        return None

    # Consume arrays as whole values too. An array printed by the program
    # under test cannot supply a sequence of top-level libtest or Cargo events.
    decoder = json.JSONDecoder(object_pairs_hook=fields, parse_constant=constant,
                               parse_float=lambda raw: finite_float(raw, constant))
    container = re.compile(r"[\[{]")
    structured = re.compile(r'\{\s*"|\[\s*(?:[\[{"\]]|(?:true|false|null|[-+0-9.eE]+)\s*,)')
    flat_fixture = re.compile(r'\{[^{}\[\]\\\r\n]*\}')
    position = 0
    while match := container.search(text, position):
        start = match.start()
        ambiguous = nonfinite = False
        try:
            value, end = decoder.raw_decode(text, start)
        except (ValueError, RecursionError) as error:
            # Tests may print an invalid input as a diagnostic. Skip a flat,
            # closed sample only when it cannot hide a child or escaped key.
            sample = flat_fixture.match(text, start)
            if sample and f'"{discriminator}"' not in sample.group():
                position = sample.end()
                continue
            # A truncated wrapper must not promote its children to top-level
            # events. Ordinary prefixes such as [worker] still pass through.
            if structured.match(text, start):
                raise Rejected("malformed JSON container in verification log") from error
            position = start + 1
            continue
        position = end
        if isinstance(value, dict) and discriminator in value:
            if ambiguous:
                raise Rejected("duplicate JSON field in verification evidence")
            if nonfinite:
                raise Rejected("non-finite JSON constant in verification evidence")
            yield value


def remote_completed(envelopes):
    if len(envelopes) != 1:
        return False
    event = envelopes[0]
    return (event.get("location") == "remote" and event.get("outcome") == "completed"
            and type(event.get("remote_exit_code")) is int and event["remote_exit_code"] == 0)


def sdk_batch_executable(target_directory, target):
    if not re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+", target):
        raise Rejected(f"invalid SDK batch target triple: {target}")
    name = SDK_BATCH_EXAMPLE + (".exe" if os.name == "nt" else "")
    path = target_directory / target / "debug" / "examples" / name
    if not path.resolve().is_relative_to(target_directory) or not path.is_file() or not os.access(path, os.X_OK):
        raise Rejected(f"RCH did not deliver the {SDK_BATCH_EXAMPLE} executable to {path}")
    return path


class Rejected(Exception):
    pass


class Gates:
    def __init__(self, output, alias):
        self.output = output
        self.alias = alias
        self.dsr = shutil.which("dsr")
        if not self.dsr:
            raise Rejected("installed dsr is unavailable")
        self.runs = []
        self.sequence = 0

    def run(self, label, checks, targets=(), planted=None, env_overrides=None):
        """Run actual installed DSR, then validate its exact nonempty contract."""
        self.sequence += 1
        directory = self.output / f"{self.sequence:03d}-{label}"
        directory.mkdir()
        commands = [command for _, command in checks]
        required = {"checks": commands, "targets": list(targets)}
        write_json(directory / "required.json", required)
        required_digest = digest((directory / "required.json").read_bytes())
        registrations = {name: json.loads(json.dumps(required)) for name in ALIASES}
        if planted is not None:
            planted(registrations[self.alias])
        config = directory / "repos.yaml"
        # JSON is a YAML subset; this avoids shell/YAML interpolation of paths.
        write_json(config, {"tools": registrations})
        config_digest = digest(config.read_bytes())
        env = dict(os.environ, DSR_REPOS_FILE=str(config), LC_ALL="C")
        if env_overrides:
            env.update(env_overrides)
        with (directory / "dsr.json").open("w") as stdout, (directory / "dsr.log").open("w") as stderr:
            process = subprocess.run(
                [self.dsr, "-j", "quality", "--tool", self.alias, "--work-dir", str(ROOT)],
                env=env, stdout=stdout, stderr=stderr, check=False,
            )
        record = {"label": label, "directory": str(directory), "exit_code": process.returncode,
                  "required_sha256": required_digest, "configuration_sha256": config_digest,
                  "required_targets": list(targets), "commands": commands}
        self.runs.append(record)
        reasons = []
        if not commands:
            reasons.append("required checks are empty")
        if any(value != required for value in registrations.values()):
            reasons.append("alias registrations differ from the frozen required inventory")
        try:
            response = json.loads((directory / "dsr.json").read_text(),
                                  object_pairs_hook=unique_fields, parse_constant=reject_constant,
                                  parse_float=finite_float)
            details = response["details"]
            observed = details["checks"]
            if not isinstance(observed, list) or not all(isinstance(item, dict) for item in observed):
                raise Rejected("invalid DSR check inventory")
            if details.get("tool") != self.alias:
                reasons.append("DSR result names another alias")
            if [item["command"] for item in observed] != commands:
                reasons.append("DSR command inventory differs from required commands")
            if any(type(details.get(key)) is not int or details[key] != len(commands)
                   for key in ("total", "passed")):
                reasons.append("DSR did not execute and pass every required check")
            if (type(details.get("failed")) is not int or details["failed"] != 0
                    or details.get("skipped") is not False or details.get("dry_run") is not False):
                reasons.append("DSR failed, skipped, or only dry-ran checks")
            if (response.get("status") != "success" or type(response.get("exit_code")) is not int
                    or response["exit_code"] != 0 or any(
                        type(item.get("exit_code")) is not int or item["exit_code"] != 0
                        or item.get("passed") is not True for item in observed)):
                reasons.append("DSR retained a failed check")
            if any(
                item.get("exit_code") == CARGO_LOCK_WAIT_EXIT
                and CHECKOUT_CARGO_MODE in shlex.split(item["command"])
                for item in observed
            ):
                reasons.append("checkout Cargo hit a startup file lock (see the retained command log)")
        except (Rejected, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
            reasons.append(f"invalid DSR result: {error}")
        if process.returncode:
            reasons.append(f"DSR exited {process.returncode}")
        if digest((directory / "required.json").read_bytes()) != required_digest:
            reasons.append("required inventory changed during execution")
        if digest(config.read_bytes()) != config_digest:
            reasons.append("DSR registration changed during execution")
        record["reasons"] = reasons
        write_json(directory / "contract.json", record)
        if reasons:
            raise Rejected(f"{label}: " + "; ".join(reasons))
        return directory


def redirected(argv, output, stderr=None):
    command = shlex.join([str(value) for value in argv])
    if stderr is None:
        return command + " > " + shlex.quote(str(output)) + " 2>&1"
    return command + " > " + shlex.quote(str(output)) + " 2> " + shlex.quote(str(stderr))


def checkout_cargo_command(argv, stdout, stderr):
    return "CARGO_TERM_COLOR=never " + redirected([SCRIPT, CHECKOUT_CARGO_MODE, *argv], stdout, stderr)


def capture_checkout_cargo(argv):
    """Pass Cargo output through, failing fast if checkout startup blocks on a lock."""
    try:
        process = subprocess.Popen(argv, stderr=subprocess.PIPE)
    except OSError as error:
        print(f"Cannot start checkout Cargo: {error}", file=sys.stderr, flush=True)
        return 127
    startup = True
    with process.stderr as cargo_log:
        for line in cargo_log:
            sys.stderr.buffer.write(line)
            sys.stderr.buffer.flush()
            if not startup:
                continue
            message = line.strip()
            if message.startswith((b"Checking ", b"Compiling ", b"Finished ", b"Running ")):
                startup = False
            elif message.startswith(b"Blocking waiting for file lock on "):
                # Cargo has not started compiling or running tests. Stop the
                # child we started and leave the process holding the lock alone.
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        print("Checkout Cargo did not settle after termination.", file=sys.stderr, flush=True)
                        return CARGO_LOCK_WAIT_EXIT
                print("Checkout Cargo stopped at a startup lock wait.", file=sys.stderr, flush=True)
                return CARGO_LOCK_WAIT_EXIT
    status = process.wait()
    return status if status >= 0 else 128 - status


def self_test(gates):
    results = []
    checks = [("target-a", "printf '%s\\n' target-a"),
              ("target-b", 'printf "%s\\n" target-b; exit "${FASTMCP_DSR_CONTRACT_EXIT:-0}"')]
    targets = ["target-a", "target-b"]
    for alias in ALIASES:
        gates.alias = alias
        gates.run("dsr_alias_nonempty_positive-" + alias, checks, targets,
                  env_overrides={"FASTMCP_DSR_CONTRACT_EXIT": "0"})
    results.append("dsr_alias_nonempty_positive")
    for label, mutate, exit_code, expected_reason in (
        ("dsr_alias_empty_negative", lambda entry: entry.update(checks=[]), "0", "DSR command inventory"),
        ("dsr_failed_gate_negative", None, "7", "DSR retained a failed check"),
        ("dsr_required_target_omission_negative", lambda entry: (
            entry["checks"].pop(), entry["targets"].pop()
        ), "0", "DSR command inventory"),
    ):
        try:
            gates.run(label, checks, targets, planted=mutate,
                      env_overrides={"FASTMCP_DSR_CONTRACT_EXIT": exit_code})
        except Rejected as error:
            if expected_reason not in str(error):
                raise Rejected(f"negative failed for the wrong reason: {label}: {error}") from error
            results.append(label)
        else:
            raise Rejected(f"planted negative was accepted: {label}")
    write_json(gates.output / "contract-tests.json", {"passed": results, "proof_class": "installed-DSR configuration"})
    for name in results:
        print(f"PASS {name}")
    # These are parser controls, separate from the installed-DSR cases above.
    standalone = ["--self-test-dsr-contract", "--distribution-v015"]
    scope = ["--scope", "-p fastmcp-protocol --lib"]
    for mode in standalone:
        parsed = parse_options([mode, "--alias", gates.alias, "--out", str(gates.output)])
        if not (parsed.self_test_dsr_contract ^ parsed.distribution_v015) or parsed.scope is not None:
            raise Rejected(f"wrong standalone selection for {mode}")
    for mode in ("--check-only", "--clippy"):
        parsed = parse_options([*scope, mode])
        if not (parsed.check_only ^ parsed.clippy) or parsed.scope != scope[1]:
            raise Rejected(f"wrong compiler selection for {mode}")
    print("PASS verification_mode_positive")
    conflicts = [[*scope, "--check-only", "--clippy"]]
    for mode in standalone:
        for extra in ([*scope, "--check-only"], ["--clippy"], ["--all-profiles"],
                      ["--features", "tasks"], ["--target", "a-b-c"], ["--jobs", "1"],
                      ["--test-threads", "1"], ["--beads", "bd-example"], ["--filter", "probe"]):
            conflicts.append([mode, *extra])
    for argv in conflicts:
        errors = io.StringIO()
        try:
            with contextlib.redirect_stderr(errors):
                parse_options(argv)
        except SystemExit as error:
            if error.code != 2 or "conflicting verification modes" not in errors.getvalue():
                raise Rejected(f"wrong selection failure for {argv}: {errors.getvalue()}") from error
        else:
            raise Rejected(f"accepted conflicting verification modes: {argv}")
    print("PASS verification_mode_conflict_negative")
    library = {"package": "probe", "name": "probe", "kind": ["lib"], "test": True,
               "required_features": [], "enabled_features": [], "eligible": True}
    if len(select_targets([library], ["probe"], False, [("--lib", None)])) != 1:
        raise Rejected("parser did not select the positive library target")
    for name, target in (
        ("required_example_omission_negative", dict(library, name="example", kind=["example"])),
        ("required_bench_omission_negative", dict(library, name="bench", kind=["bench"])),
        ("required_test_false_omission_negative", dict(library, name="binary", kind=["bin"], test=False)),
        ("required_custom_harness_omission_negative", dict(library, name="custom", kind=["test"], harness=False)),
    ):
        try:
            select_targets([library, target], ["probe"], False, [("--all-targets", None)])
        except Rejected as error:
            if "unsupported test target" not in str(error):
                raise
        else:
            raise Rejected(f"parser silently omitted a required target: {name}")
        if len(select_targets([library, target], ["probe"], False,
                              [("--all-targets", None)], compile_only=True)) != 2:
            raise Rejected("compile-only parser omitted a target from --all-targets")
        print(f"PASS {name}")
    listed = "alpha: test\nbeta: test\n"
    positive_events = [{"type": "suite", "event": "started", "test_count": 2}] + [
        {"type": "test", "event": event, "name": name}
        for name in ("alpha", "beta") for event in ("started", "ok")
    ] + [{"type": "suite", "event": "ok", "passed": 2, "failed": 0,
          "ignored": 0, "filtered_out": 0}]
    positive_log = "\n".join(json.dumps(event) for event in positive_events)
    if observe_tests(listed, positive_log, [])["reasons"]:
        raise Rejected("libtest parser refused exact positive inventories")
    for name, omitted in (("required_started_missing_negative", 3),
                          ("required_passed_missing_negative", 4)):
        negative_log = "\n".join(json.dumps(event) for index, event in enumerate(positive_events)
                                 if index != omitted)
        if not observe_tests(listed, negative_log, [])["reasons"]:
            raise Rejected(f"libtest parser accepted an incomplete inventory: {name}")
        print(f"PASS {name}")
    try:
        parse_scope("-p probe --release")
    except Rejected as error:
        if "unsupported scope argument" not in str(error):
            raise
    else:
        raise Rejected("scope parser silently dropped an unsupported option")
    print("PASS unsupported_scope_negative")
    target = dict(library, name="integration", kind=["test"])
    positive = {"test": [{"name": "integration", "harness": True}]}
    negative = {"test": [{"name": "integration", "harness": False}]}
    if not uses_libtest(positive, target) or uses_libtest(negative, target):
        raise Rejected("manifest harness declaration was ignored")
    print("PASS custom_harness_manifest_negative")
    test_identity_self_test()
    source_admission_self_test(gates.output)
    sdk_batch_handoff_self_test(gates.output)
    distribution_handoff_self_test(gates.output)
    compile_profiles_self_test(gates)
    compiler_evidence_self_test(gates)
    checkout_cargo_lock_self_test(gates)


def checkout_cargo_lock_self_test(gates):
    message = "Blocking waiting for file lock on build directory"
    stdout = gates.output / "checkout-cargo-positive.out"
    stderr = gates.output / "checkout-cargo-positive.log"
    code = (
        "import sys; print(sys.argv[1]); "
        "print('    Running unit tests', file=sys.stderr); print(sys.argv[1], file=sys.stderr)"
    )
    command = checkout_cargo_command([sys.executable, "-c", code, message], stdout, stderr)
    gates.run("checkout-cargo-positive", [("checkout-cargo-positive", command)])
    if stdout.read_text().strip() != message or stderr.read_text().splitlines() != [
        "    Running unit tests", message
    ]:
        raise Rejected("checkout Cargo wrapper changed ordinary output")
    print("PASS checkout_cargo_preserves_streams_positive")

    stdout = gates.output / "checkout-cargo-lock.out"
    stderr = gates.output / "checkout-cargo-lock.log"
    code = (
        "import sys, time; print('    ' + sys.argv[1], file=sys.stderr, flush=True); "
        "time.sleep(12); print('unexpected continuation')"
    )
    label = "checkout-cargo-lock"
    command = checkout_cargo_command([sys.executable, "-c", code, message], stdout, stderr)
    start = time.monotonic()
    try:
        gates.run(label, [(label, command)])
    except Rejected as error:
        directory = Path(gates.runs[-1]["directory"])
        checks = json.loads((directory / "dsr.json").read_text())["details"]["checks"]
        log = stderr.read_text()
        if ([check["exit_code"] for check in checks] != [CARGO_LOCK_WAIT_EXIT]
                or "checkout Cargo hit a startup file lock" not in str(error)
                or message not in log or "Checkout Cargo stopped at a startup lock wait." not in log
                or stdout.read_bytes() or time.monotonic() - start >= 8):
            raise Rejected("checkout Cargo lock control did not stop promptly with the retained diagnostic")
    else:
        raise Rejected("DSR accepted a checkout Cargo startup lock wait")
    print("PASS checkout_cargo_startup_lock_negative")


def compile_profiles_self_test(gates):
    expected_flags = [("default", []), ("modern-only", ["--no-default-features"]),
                      ("all-features", ["--all-features"])]
    if list(COMPILE_PROFILES.items()) != expected_flags:
        raise Rejected("workspace compile profiles differ from the required profiles")
    expected = [name for name, _ in expected_flags]
    attempted = []

    def run(profile):
        attempted.append(profile)
        gates.run(f"compile-profile-control-{profile}", [(profile, "true")], [profile])

    run_compile_profiles(expected, run)
    if attempted != expected:
        raise Rejected("compile matrix omitted a required profile")
    print("PASS compile_profiles_positive")
    attempted.clear()

    def planted_failure(profile):
        if profile == "modern-only":
            attempted.append(profile)
            gates.run(f"compile-profile-negative-{profile}", [(profile, "false")], [profile])
        else:
            run(profile)

    try:
        run_compile_profiles(expected, planted_failure)
    except Rejected as error:
        if "modern-only" not in str(error) or attempted != expected:
            raise
    else:
        raise Rejected("compile matrix accepted a failed profile")
    print("PASS compile_profiles_failed_arm_negative")


def compiler_evidence_self_test(gates):
    cli_id = "fastmcp-cli::--bin::fastmcp"
    suite_id = "fastmcp-cli::--test::smoke"
    targets = [
        {"name": "fastmcp", "flag": "--bin", "id": cli_id, "test": True, "bench": False,
         "manifest": "crates/fastmcp-cli/Cargo.toml", "package_id_fragment": "0.14.0"},
        {"name": "smoke", "flag": "--test", "id": suite_id, "test": True, "bench": False,
         "manifest": "crates/fastmcp-cli/Cargo.toml", "package_id_fragment": "0.14.0"},
    ]
    manifest = "/data/projects/probe/crates/fastmcp-cli/Cargo.toml"
    package = "path+file:///data/projects/probe/crates/fastmcp-cli#0.14.0"

    def artifact(name, kind, test_mode, fresh):
        return {"reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
                "manifest_path": manifest, "package_id": package, "profile": {"test": test_mode},
                "features": ["probe"], "fresh": fresh}

    cli = artifact("fastmcp", "bin", False, False)
    cli_test = artifact("fastmcp", "bin", True, True)
    integration = artifact("smoke", "test", True, False)
    complete = {"reason": "build-finished", "success": True}
    error = {"reason": "compiler-message", "package_id": package, "manifest_path": manifest,
             "target": cli["target"], "message": {"level": "error"}}

    def read_case(label, events, exit_code=0):
        fixture = gates.output / f"{label}.fixture"
        stream = gates.output / f"{label}.log"
        fixture.write_text("Cargo is checking the probe\n" + "".join(json.dumps(row) + "\n" for row in events))
        command = redirected(["cat", fixture], stream) + f" && exit {exit_code}"
        try:
            gates.run(label, [(label, command)], [cli_id, suite_id])
        except Rejected as failure:
            if exit_code == 0 or "DSR retained a failed check" not in str(failure):
                raise
        else:
            if exit_code:
                raise Rejected("DSR accepted the partial compiler failure")
        with stream.open() as log:
            observed = observe_compile(targets, log)
        write_json(gates.output / f"{label}-targets.json", observed)
        return observed

    label = "compile_target_evidence_positive"
    positive = read_case(label, [cli, cli_test, integration, complete])
    if positive["reasons"] or [row["cached"] for row in positive["targets"][cli_id]["artifacts"]] != [False, True]:
        raise Rejected("did not retain both fresh and cached target evidence")
    print(f"PASS {label}")

    warning = dict(error, message={"level": "warning"})
    rows = [json.dumps(row) for row in (cli, cli_test, integration, complete)]
    if observe_compile(targets, [json.dumps(warning), *rows]) != observe_compile(targets, ["log", *rows]):
        raise Rejected("a warning changed the compiler evidence")
    print("PASS compile_warning_positive")
    dependency = dict(error, package_id="registry+https://example.invalid/probe#0.14.0")
    for label, events, expected in (
        ("compile_sequence_negative", [rows[-1], *rows[:-1]], "invalid Cargo compiler records"),
        ("compile_truncated_negative", [*rows, '{"reason":"build-finished","success":fals'],
         "invalid Cargo compiler records"),
        ("compile_indented_failure_negative", [*rows, '  {"reason":"build-finished","success":false}'],
         "one successful completion"),
        ("compile_dependency_error_negative", [json.dumps(dependency), *rows], "compiler errors"),
        ("compile_exponent_negative", [*rows[:-1], rows[-1][:-1] + ',"elapsed":1e9999}'],
         "invalid Cargo compiler records"),
    ):
        result = observe_compile(targets, events)
        if not any(expected in reason for reason in result["reasons"]):
            raise Rejected(f"{label}: did not retain the contradictory compiler evidence")
        print(f"PASS {label}")

    label = "compile_target_evidence_wrong_member_negative"
    wrong_member = dict(cli_test, manifest_path=manifest.replace("/fastmcp-cli/", "/unrelated/"))
    negative = read_case(label, [cli, wrong_member, integration, complete])
    if not negative["reasons"] or negative["targets"][cli_id]["missing_modes"] != ["test"]:
        raise Rejected("a green exit without the CLI test-mode artifact satisfied the matrix")
    print(f"PASS {label}")

    label = "compile_target_evidence_partial_failure_negative"
    failed = read_case(label, [cli, error, dict(complete, success=False)], exit_code=101)
    if (not failed["reasons"] or failed["targets"][cli_id]["outcome"] != "compiler-error"
            or failed["targets"][suite_id]["outcome"] != "not-observed"):
        raise Rejected("partial compile did not distinguish failures from unobserved targets")
    print(f"PASS {label}")


def sdk_batch_handoff_self_test(output):
    build_dir = output / "sdk target fixture"
    target = "aarch64-apple-darwin"
    name = SDK_BATCH_EXAMPLE + (".exe" if os.name == "nt" else "")
    fixture = build_dir / target / "debug" / "examples" / name
    fixture.parent.mkdir(parents=True)
    fixture.write_text("#!/bin/sh\nexit 0\n")
    fixture.chmod(0o700)
    if sdk_batch_executable(build_dir, target) != fixture:
        raise Rejected("SDK batch handoff did not select the build's executable")
    print("PASS sdk_batch_handoff_positive")
    try:
        sdk_batch_executable(build_dir, "x86_64-apple-darwin")
    except Rejected as error:
        if "did not deliver" not in str(error):
            raise
    else:
        raise Rejected("SDK batch handoff accepted only an executable for another target")
    print("PASS sdk_batch_handoff_wrong_target_negative")


def source_admission_self_test(output):
    # Real Git admission over isolated files; this is source-guard proof only.
    # All fixture repositories and diagnostics are retained, never cleaned up.
    fixture = output / "tooling-source-fixture"
    source = fixture / "tools" / "xtask" / "src" / "main.rs"
    source.parent.mkdir(parents=True)
    (fixture / "Cargo.toml").write_text('[workspace]\nmembers = ["tools/xtask"]\n')
    (fixture / "README.md").write_text("# Source admission fixture\n")
    (fixture / "tools" / "xtask" / "Cargo.toml").write_text(
        '[package]\nname = "qualification-source-probe"\nversion = "0.0.0"\n'
    )
    source.write_text("fn main() {}\n")
    commands = [
        ["git", "-C", str(fixture), "init", "--initial-branch", "main"],
        ["git", "-C", str(fixture), "add", "Cargo.toml", "README.md", "tools/xtask"],
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=FastMCP source admission probe",
         "-c", "user.email=source-probe@example.invalid", "-C", str(fixture), "commit",
         "--no-gpg-sign", "-m", "Source admission fixture"],
    ]
    with (output / "tooling-source-fixture.log").open("w") as log:
        for command in commands:
            subprocess.run(command, stdout=log, stderr=log, check=True)
        untracked_fixture = output / "untracked-tooling-source-fixture"
        subprocess.run(["git", "clone", "--local", str(fixture), str(untracked_fixture)],
                       stdout=log, stderr=log, check=True)
        readme_fixture = output / "readme-source-fixture"
        subprocess.run(["git", "clone", "--local", str(fixture), str(readme_fixture)],
                       stdout=log, stderr=log, check=True)
    manifest = tomllib.loads(git("show", "HEAD:Cargo.toml", root=fixture))
    paths = workspace_source_paths(manifest)
    admit_source_inputs(fixture, paths)
    print("PASS clean_tooling_source_positive")
    admit_source_inputs(readme_fixture, paths)
    print("PASS clean_root_readme_positive")
    source.write_text("fn main() {}\n// changed tooling source\n")
    untracked = untracked_fixture / "tools" / "xtask" / "src" / "new.rs"
    untracked.write_text("// new tooling input\n")
    (readme_fixture / "README.md").write_text("# Source admission fixture\nChanged compiled README.\n")
    observed = {"guarded_paths": paths, "clean": "accepted", "negative_reasons": {}}
    for name, root, expected in (
        ("dirty_tooling_source_negative", fixture, "tools/xtask/src/main.rs"),
        ("untracked_tooling_source_negative", untracked_fixture, "tools/xtask/src/new.rs"),
        ("dirty_root_readme_negative", readme_fixture, "README.md"),
    ):
        try:
            admit_source_inputs(root, paths)
        except Rejected as error:
            if expected not in str(error):
                raise Rejected(f"source admission refused for the wrong reason: {error}") from error
            observed["negative_reasons"][name] = str(error)
        else:
            raise Rejected(f"source admission silently omitted a compiled input: {name}")
        print(f"PASS {name}")
    write_json(output / "tooling-source-admission.json", observed)


def parse_scope(text):
    tokens = shlex.split(text)
    packages, selectors, features = [], [], []
    workspace = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("-p", "--package", "--test", "--bin", "--features"):
            if index + 1 == len(tokens):
                raise Rejected(f"missing value after {token}")
            value = tokens[index + 1]
            index += 2
            if token in ("-p", "--package"):
                packages.append(value)
            elif token == "--features":
                features.extend([token, value])
            else:
                selectors.append((token, value))
        else:
            index += 1
            if token == "--workspace":
                workspace = True
            elif token in ("--all-features", "--no-default-features"):
                features.append(token)
            elif token in ("--lib", "--tests", "--bins", "--all-targets"):
                selectors.append((token, None))
            else:
                raise Rejected(f"unsupported scope argument {token!r}; select packages and lib/bin/test targets explicitly")
    if workspace == bool(packages):
        raise Rejected("scope must select either --workspace or one or more -p packages")
    if not selectors:
        selectors = [("--lib", None), ("--tests", None), ("--bins", None)]
    return packages, workspace, selectors, features


def manifest_target_entry(manifest, target):
    if LIB_KINDS.intersection(target["kind"]):
        return manifest.get("lib", {})
    for kind in ("bin", "test", "example", "bench"):
        if kind in target["kind"]:
            for entry in manifest.get(kind, []):
                if entry.get("name") == target["name"]:
                    return entry
                if "name" not in entry and entry.get("harness") is False:
                    # Require an explicit name before crediting libtest when a
                    # custom harness could belong to the inferred target.
                    return {"harness": False}
    return {}


def uses_libtest(manifest, target):
    # Cargo metadata exposes `test` but not the manifest's `harness` flag.
    return manifest_target_entry(manifest, target).get("harness", True)


def target_inventory(metadata):
    enabled = {node["id"]: set(node["features"]) for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])
    inventory = []
    for package in metadata["packages"]:
        if package["source"] is None:
            try:
                Path(package["manifest_path"]).resolve().relative_to(ROOT)
            except ValueError as error:
                raise Rejected("external path dependency is outside the clean-revision source proof") from error
        if package["id"] not in members:
            continue
        manifest_path = Path(package["manifest_path"]).resolve()
        manifest = tomllib.loads(manifest_path.read_text())
        for target in package["targets"]:
            required = target.get("required-features", [])
            flag = target_flag(target["kind"])
            entry = manifest_target_entry(manifest, target)
            inventory.append({"package": package["name"], "name": target["name"], "kind": target["kind"],
                              "manifest": manifest_path.relative_to(ROOT).as_posix(),
                              "package_id_fragment": package["id"].split("#", 1)[-1],
                              "test": target["test"], "required_features": required,
                              "bench": entry.get("bench", flag in ("--lib", "--bin", "--bench")),
                              "harness": entry.get("harness", True),
                              "enabled_features": sorted(enabled[package["id"]]),
                              "eligible": set(required) <= enabled[package["id"]]})
    return inventory


def target_flag(kind):
    """The cargo selector for a metadata target kind, or None if unsupported.

    Extracted so the lane partition can compute the SAME target ids that
    select_targets produces. A second copy of this mapping would let the two
    disagree, and a lane key that silently matches nothing is precisely the
    permanently-red condition the split exists to remove.
    """
    if LIB_KINDS.intersection(kind):
        return "--lib"
    for name, flag in (("test", "--test"), ("bin", "--bin"),
                       ("example", "--example"), ("bench", "--bench")):
        if name in kind:
            return flag
    return None


def target_id(package, flag, name):
    return f"{package}::{flag}::{name}"


def inventory_ids(inventory):
    return {target_id(target["package"], flag, target["name"])
            for target in inventory
            if (flag := target_flag(target["kind"])) is not None}


def select_targets(inventory, packages, workspace, selectors, compile_only=False):
    names = {target["package"] for target in inventory}
    if set(packages) - names:
        raise Rejected(f"unknown packages: {sorted(set(packages) - names)}; facade package is fastmcp-rust")
    selected = []
    matched = set()
    for target in inventory:
        if not workspace and target["package"] not in packages:
            continue
        kind = target["kind"]
        flag = target_flag(kind)
        if flag is None:
            continue
        for index, (selector, name) in enumerate(selectors):
            matches = selector == "--all-targets" or selector == flag and (name is None or name == target["name"])
            matches |= selector == "--tests" and flag == "--test" or selector == "--bins" and flag == "--bin"
            if matches:
                matched.add(index)
                if not compile_only and (flag in ("--example", "--bench") or not target["test"]
                                         or not target.get("harness", True)):
                    raise Rejected(f"unsupported test target {target['package']}::{target['name']} "
                                   f"({kind}, test={target['test']}, harness={target.get('harness', True)}); "
                                   "select libtest --lib/--test/--bin targets explicitly")
                if not target["eligible"]:
                    if compile_only and name is None:
                        # Cargo skips feature-gated targets for broad compile
                        # selectors. The full inventory retains them as ineligible.
                        continue
                    raise Rejected(f"selected target {target['package']}::{target['name']} requires {target['required_features']}; enable its features")
                if (compile_only and selector == "--all-targets" and flag in ("--test", "--bench")
                        and not (target["test"] or target.get("bench"))):
                    continue
                item = dict(target, flag=flag, id=target_id(target["package"], flag, target["name"]))
                if item not in selected:
                    selected.append(item)
    for index, (selector, name) in enumerate(selectors):
        if name is not None and index not in matched:
            raise Rejected(f"required target was not found: {selector} {name}")
    if not selected:
        raise Rejected("selected test target inventory is empty")
    return sorted(selected, key=lambda target: target["id"])


def test_obligations(rows, beads):
    """Freeze the caller's full identities before Cargo discovery (bd-6mqfp).

    A filter matched a different module and a suffixed test. The batch owner
    supplies the approved names independently. Retire this check only when
    installed DSR itself enforces the same target, feature and name binding.
    """
    obligations = {}
    for bead, target, enabled, name in rows:
        features = sorted(enabled.split(",")) if enabled else []
        if (not bead.strip() or bead.strip() != bead or not target.strip()
                or not name.strip() or name.startswith("-")
                or any(c in name for c in "\r\n") or len(set(features)) != len(features)
                or any(not feature or feature.strip() != feature for feature in features)):
            raise Rejected("invalid --require-test identity or feature list")
        entry = obligations.setdefault(target, {"features": features, "tests": {}})
        if features != entry["features"]:
            raise Rejected(f"{target}: conflicting feature requirements")
        owners = entry["tests"].setdefault(name, [])
        if bead in owners:
            raise Rejected(f"{target}: duplicate obligation for {bead} and {name}")
        owners.append(bead)
    if sorted(beads) != sorted({row[0] for row in rows}):
        raise Rejected("test evidence for --beads requires an exact --require-test mapping for every Bead")
    return obligations


def compiler_error(event):
    diagnostic = event.get("message")
    level = diagnostic.get("level") if isinstance(diagnostic, dict) else None
    if not isinstance(level, str) or not level:
        raise Rejected("malformed compiler diagnostic")
    return level in ("error", "fatal", "ice")


def test_artifact(log, target, features, triple):
    """Cargo metadata can unify unrelated workspace features. Inspect the test build itself."""
    matches = []
    finished = []
    for event in json_objects(log, "reason"):
        reason = event["reason"]
        if reason == "build-finished":
            finished.append(event.get("success"))
            continue
        if finished and reason in ("compiler-artifact", "compiler-message", "build-script-executed"):
            raise Rejected(f"{target['id']}: Cargo event after build-finished")
        if reason == "compiler-message" and compiler_error(event):
            raise Rejected(f"{target['id']}: compiler error in test build")
        if reason != "compiler-artifact" or not event.get("executable"):
            continue
        item = event.get("target")
        if (not isinstance(item, dict) or not isinstance(item.get("kind"), list)
                or not all(isinstance(kind, str) for kind in item["kind"])
                or not isinstance(item.get("name"), str) or not isinstance(event.get("profile"), dict)
                or not all(isinstance(event.get(key), str) for key in ("package_id", "manifest_path", "executable"))
                or not isinstance(event.get("features"), list)
                or not all(isinstance(feature, str) for feature in event["features"])):
            raise Rejected(f"{target['id']}: malformed compiler artifact")
        if (item["name"] == target["name"] and target_flag(item["kind"]) == target["flag"]
                and event["package_id"].startswith(("path+file://", "file://"))
                and event["package_id"].rpartition("#")[2] == target["package_id_fragment"]
                and event["manifest_path"].endswith("/" + target["manifest"])
                and event["profile"].get("test") is True):
            matches.append(event)
    if len(finished) != 1 or finished[0] is not True or len(matches) != 1:
        raise Rejected(f"{target['id']}: expected one completed test build and one matching executable")
    artifact = matches[0]
    executable = Path(artifact["executable"])
    if not executable.is_absolute() or executable.parts[-4:-1] != (triple, "debug", "deps"):
        raise Rejected(f"{target['id']}: test executable does not match --target {triple} and test profile")
    actual = sorted(artifact["features"])
    if actual != features:
        raise Rejected(f"{target['id']}: expected features {features}, compiled {actual}")
    return {"executable": executable.name, "features": actual, "profile": artifact["profile"],
            "target": triple, "id": target["id"]}


def listed_tests(list_log, filters, exact=None):
    listed = re.findall(r"^(.+): test$", list_log, re.MULTILINE)
    if exact is not None:
        missing = sorted(set(exact) - set(listed))
        duplicates = sorted(name for name, count in collections.Counter(listed).items() if count > 1)
        if not exact or missing or duplicates:
            raise Rejected(f"exact discovery mismatch: missing={missing}, duplicate={duplicates}")
        return listed, sorted(exact)
    required = [name for name in listed if not filters or any(value in name for value in filters)]
    return listed, required


def observe_tests(list_log, run_log, filters, exact=None):
    listed, required = listed_tests(list_log, filters, exact)
    events = [event for event in json_objects(run_log, "type") if event["type"] in ("suite", "test")]
    suites = [event for event in events if event["type"] == "suite"]
    expected = collections.Counter(required)
    reasons = []
    if (len(suites) != 2 or events[0] is not suites[0] or events[-1] is not suites[1]
            or suites[0].get("event") != "started" or type(suites[0].get("test_count")) is not int
            or suites[0]["test_count"] != len(required)):
        reasons.append("missing, misplaced, or inconsistent suite boundaries")

    # Parallel tests may finish in any order, but each must have started first.
    active = set()
    started, passed, failed = [], [], []
    for event in events:
        if event["type"] != "test":
            continue
        name, action = event.get("name"), event.get("event")
        if not isinstance(name, str) or not name:
            reasons.append("malformed test identity")
        elif action == "started":
            started.append(name)
            active.add(name)
        elif action == "ok":
            if name not in active:
                reasons.append(f"test passed without a matching start: {name}")
            active.discard(name)
            passed.append(name)
        elif action in ("failed", "ignored"):
            failed.append(name)
        elif action != "timeout" or name not in active:
            reasons.append("unexpected test event")
    if not required or len(required) != len(set(required)):
        reasons.append("required test inventory is empty or contains duplicate IDs")
    if collections.Counter(started) != expected or collections.Counter(passed) != expected:
        reasons.append("required, started, and passed test inventories differ")
    totals = {"passed": len(required), "failed": 0, "ignored": 0,
              "filtered_out": len(listed) - len(required)}
    if suites and "measured" in suites[-1]:
        totals["measured"] = 0
    if (failed or not suites or suites[-1].get("event") != "ok"
            or any(type(suites[-1].get(key)) is not int or suites[-1][key] != count
                   for key, count in totals.items())):
        reasons.append("missing suite completion, failed/ignored test, or inconsistent suite totals")
    return {"discovered": sorted(listed), "required": sorted(required),
            "nonselected": sorted((collections.Counter(listed) - expected).elements()),
            "started": sorted(started),
            "passed": sorted(passed), "failed_or_ignored": failed,
            "suites": [suite for suite in suites if suite.get("event") != "started"], "reasons": reasons}


def test_identity_self_test():
    """Keep cardinality fixed when planting the same-leaf and suffixed substitutions."""
    bead, triple = "bd-example", "x86_64-unknown-linux-gnu"
    target = {"id": "probe::--test::smoke", "flag": "--test", "name": "smoke",
              "manifest": "crates/probe/Cargo.toml", "package_id_fragment": "probe@1.0.0"}
    positive, negative = "nested::positive", "planted_negative"
    rows = [(bead, target["id"], "tasks,fixture", name) for name in (positive, negative)]
    obligation = test_obligations(rows, [bead])[target["id"]]
    exact = obligation["tests"]
    artifact = {"reason": "compiler-artifact", "profile": {"test": True},
                "target": {"kind": ["test"], "name": "smoke"}, "features": ["tasks", "fixture"],
                "package_id": "path+file:///worker/crates/probe#probe@1.0.0",
                "manifest_path": "/worker/crates/probe/Cargo.toml",
                "executable": f"/worker/target/{triple}/debug/deps/smoke-123"}

    def compiler_log(**changes):
        return json.dumps(artifact | changes) + '\n{"reason":"build-finished","success":true}'

    def listing(*names):
        return "".join(f"{name}: test\n" for name in names)

    def execution(*names):
        events = [{"type": "suite", "event": "started", "test_count": len(names)}]
        events.extend({"type": "test", "event": "started", "name": name} for name in names)
        events.extend({"type": "test", "event": "ok", "name": name} for name in reversed(names))
        events.append({"type": "suite", "event": "ok", "passed": len(names),
                       "failed": 0, "ignored": 0, "filtered_out": 1})
        return "\n".join(map(json.dumps, events))

    required = json.dumps(obligation, sort_keys=True)
    listed = listing(positive, negative, "unrelated")
    test_artifact(compiler_log(), target, obligation["features"], triple)
    observed = observe_tests(listed, execution(positive, negative), [], exact)
    if observed["reasons"] or observed["nonselected"] != ["unrelated"]:
        raise Rejected("exact identity baseline did not isolate the required pair")
    print("PASS batch_exact_identity_positive")

    begin, first, second, second_ok, first_ok, end = map(json.loads, execution(positive, negative).splitlines())
    middle = [first, second, second_ok, first_ok]
    for label, planted in (
        ("batch_event_order_negative", [begin, first_ok, second, second_ok, first, end]),
        ("batch_early_finish_negative", [begin, first, second, second_ok, end, first_ok]),
        ("batch_missing_start_negative", [*middle, end]),
        ("batch_suite_size_negative", [begin | {"test_count": 1}, *middle, end]),
        ("batch_invalid_counts_negative", [begin, *middle, end | {"failed": False}]),
        ("batch_float_count_negative", [begin, *middle, end | {"passed": 2.0}]),
        ("batch_measured_negative", [begin, *middle, end | {"measured": 1}]),
        ("batch_malformed_name_negative", [begin, first | {"name": []}, second, second_ok, first_ok, end]),
    ):
        if not observe_tests(listed, "\n".join(map(json.dumps, planted)), [], exact)["reasons"]:
            raise Rejected(f"{label}: malformed execution received credit")
        print(f"PASS {label}")

    def refuses(label, reason, operation):
        try:
            operation()
        except Rejected as error:
            if reason not in str(error) or json.dumps(obligation, sort_keys=True) != required:
                raise Rejected(f"{label}: wrong refusal or modified requirement: {error}") from error
            print(f"PASS {label}")
        else:
            raise Rejected(f"{label}: accepted planted substitution")

    noisy = '[worker] {"sample":bad}\ninput: {"sample":1,"sample":2}' + execution(positive, negative)
    if observe_tests(listed, noisy, [], exact) != observed:
        raise Rejected("an unrelated fixture changed the observed test results")
    print("PASS batch_noisy_prefix_positive")
    wrapped = json.dumps([begin, *middle, end])
    if not observe_tests(listed, wrapped, [], exact)["reasons"]:
        raise Rejected("an array supplied top-level test events")
    print("PASS batch_array_events_negative")
    truncated = '{"type":"suite","event":"failed","sample":' + execution(positive, negative)
    refuses("batch_nested_failure_negative", "malformed JSON container",
            lambda: observe_tests(listed, truncated, [], exact))
    refuses("batch_truncated_array_negative", "malformed JSON container",
            lambda: observe_tests(listed, "[0," + wrapped[1:-1], [], exact))
    nonfinite = execution(positive, negative).replace('"passed":', '"exec_time":NaN,"passed":', 1)
    refuses("batch_nonfinite_negative", "non-finite JSON constant",
            lambda: observe_tests(listed, nonfinite, [], exact))
    refuses("batch_exponent_negative", "non-finite JSON constant",
            lambda: observe_tests(listed, nonfinite.replace("NaN", "1e9999"), [], exact))
    remote = {"location": "remote", "outcome": "completed", "remote_exit_code": 0}
    if not remote_completed([remote]) or any(
            remote_completed([remote | {"remote_exit_code": code}]) for code in (False, 0.0, "0", 1)):
        raise Rejected("remote completion must carry an integer zero exit code")
    print("PASS batch_remote_exit_negative")
    print("PASS batch_interleaved_fixture_positive")

    for label, field, duplicate in (
        ("batch_duplicate_event_negative", '"event": "ok"', r'"event":"failed","ev\u0065nt": "ok"'),
        ("batch_duplicate_count_negative", '"failed": 0', '"failed":1,"failed": 0'),
        ("batch_duplicate_name_negative", '"name": "nested::positive"',
         '"name":"other","name": "nested::positive"'),
    ):
        planted = execution(positive, negative).replace(field, duplicate, 1)
        refuses(label, "duplicate JSON field", lambda: observe_tests(listed, planted, [], exact))
    malformed = compiler_log().replace('"test": true', '"test":false,"test":true', 1)
    refuses("batch_duplicate_artifact_negative", "duplicate JSON field",
            lambda: test_artifact(malformed, target, obligation["features"], triple))
    reversed_build = "\n".join(reversed(compiler_log().splitlines()))
    refuses("batch_artifact_order_negative", "after build-finished",
            lambda: test_artifact(reversed_build, target, obligation["features"], triple))
    error = '{"reason":"compiler-message","message":{"level":"error"}}\n'
    refuses("batch_compiler_error_negative", "compiler error in test build",
            lambda: test_artifact(error + compiler_log(), target, obligation["features"], triple))
    if test_artifact(error.replace("error", "warning") + compiler_log(), target, obligation["features"],
                     triple) != test_artifact(compiler_log(), target, obligation["features"], triple):
        raise Rejected("a warning changed the identified test build")
    print("PASS batch_compiler_warning_positive")

    for label, replacement in (("batch_wrong_module_negative", "other::positive"),
                               ("batch_suffix_negative", positive + "_other")):
        refuses(label, "missing=", lambda: listed_tests(listing(replacement, negative, "unrelated"), [], exact))
        if not observe_tests(listed, execution(replacement, negative), [], exact)["reasons"]:
            raise Rejected(f"{label}: run substituted a name after correct discovery")
    refuses("batch_target_swap_negative", "matching executable", lambda: test_artifact(
        compiler_log(target={"kind": ["bin"], "name": "smoke"}), target, obligation["features"], triple))
    refuses("batch_missing_feature_negative", "expected features", lambda: test_artifact(
        compiler_log(features=["tasks"]), target, obligation["features"], triple))
    refuses("batch_wrong_triple_negative", "does not match", lambda: test_artifact(
        compiler_log(), target, obligation["features"], "aarch64-apple-darwin"))
    refuses("batch_missing_pair_negative", "missing=", lambda: listed_tests(listing(negative), [], exact))
    refuses("batch_zero_discovery_negative", "missing=", lambda: listed_tests("", [], exact))
    refuses("batch_duplicate_id_negative", "duplicate=", lambda: listed_tests(
        listing(positive, negative, negative), [], exact))
    refuses("batch_unmapped_bead_negative", "every Bead", lambda: test_obligations(rows, [bead, "bd-other"]))
    refuses("batch_duplicate_obligation_negative", "duplicate obligation",
            lambda: test_obligations(rows + rows, [bead]))
    if not observe_tests(listed, execution(positive, positive), [], exact)["reasons"]:
        raise Rejected("duplicate passing event replaced a required ID")
    print("PASS batch_duplicate_pass_negative")


def run_compile_profiles(profiles, run):
    failures = []
    for profile in profiles:
        try:
            run(profile)
        except Rejected as error:
            failures.append(f"{profile}: {error}")
    if failures:
        raise Rejected("compile matrix failed:\n" + "\n".join(failures))


def observe_compile(targets, log):
    # Cargo artifact events distinguish an ordinary target from its test-mode
    # compilation. A library artifact alone cannot prove its unit-test build.
    required = {}
    by_name = collections.defaultdict(list)
    for target in targets:
        modes = []
        if target["flag"] in ("--lib", "--bin", "--example"):
            modes.append("normal")
        if target["test"] or target["bench"]:
            modes.append("test")
        required[target["id"]] = {"required_modes": modes, "artifacts": [], "compiler_error_lines": []}
        by_name[(target["name"], target["flag"], target["package_id_fragment"])].append(target)
    finished = []
    malformed = []
    errors = []
    for line_number, line in enumerate(log, 1):
        # RCH keeps its envelope on stdout and interleaves worker Cargo stdout
        # and diagnostics on stderr. Only newline-framed Cargo objects count.
        if not line.lstrip().startswith("{"):
            continue
        try:
            message = json.loads(line, object_pairs_hook=unique_fields, parse_constant=reject_constant,
                                 parse_float=finite_float)
            reason = message.get("reason")
            is_error = reason == "compiler-message" and compiler_error(message)
            if is_error:
                # Even an error in a dependency outside the selected workspace
                # contradicts a successful completion of this compilation.
                errors.append(line_number)
        except (Rejected, ValueError, RecursionError):
            malformed.append(line_number)
            continue
        if reason == "build-finished":
            finished.append(message.get("success"))
            continue
        if finished and reason in ("compiler-artifact", "compiler-message", "build-script-executed"):
            malformed.append(line_number)
            continue
        if reason not in ("compiler-artifact", "compiler-message"):
            continue
        package_id = message.get("package_id", "")
        manifest = message.get("manifest_path", "")
        # Match the workspace member independently of the worker's root path.
        if not isinstance(package_id, str) or not isinstance(manifest, str):
            malformed.append(line_number)
            continue
        if not package_id.startswith(("path+file://", "file://")) or not manifest.startswith("/"):
            continue
        cargo_target = message.get("target")
        if (not isinstance(cargo_target, dict) or not isinstance(cargo_target.get("name"), str)
                or not isinstance(cargo_target.get("kind"), list)
                or not all(isinstance(kind, str) for kind in cargo_target["kind"])):
            malformed.append(line_number)
            continue
        key = (cargo_target["name"], target_flag(cargo_target["kind"]), package_id.rpartition("#")[2])
        matches = [target for target in by_name.get(key, ()) if manifest.endswith("/" + target["manifest"])]
        if len(matches) != 1:
            continue
        record = required[matches[0]["id"]]
        if reason == "compiler-artifact":
            profile = message.get("profile")
            fresh = message.get("fresh")
            features = message.get("features")
            test_mode = profile.get("test") if isinstance(profile, dict) else None
            if (type(test_mode) is bool and type(fresh) is bool and isinstance(features, list)
                    and all(isinstance(feature, str) for feature in features)):
                record["artifacts"].append({"mode": "test" if test_mode else "normal",
                                            "cached": fresh, "line": line_number,
                                            "features": features})
            else:
                malformed.append(line_number)
        elif is_error:
            record["compiler_error_lines"].append(line_number)

    for record in required.values():
        observed = {artifact["mode"] for artifact in record["artifacts"]}
        record["missing_modes"] = sorted(set(record["required_modes"]) - observed)
        if record["compiler_error_lines"]:
            record["outcome"] = "compiler-error"
        elif not record["missing_modes"]:
            record["outcome"] = "checked"
        else:
            record["outcome"] = "incomplete" if observed else "not-observed"

    reasons = []
    if len(finished) != 1 or finished[0] is not True:
        reasons.append("Cargo did not report one successful completion")
    if malformed:
        reasons.append(f"invalid Cargo compiler records at log lines {malformed}")
    if errors:
        reasons.append(f"compiler errors at log lines {errors}")
    incomplete = [name for name, record in required.items() if record["outcome"] != "checked"]
    if incomplete:
        reasons.append(f"missing or failed compile evidence for {len(incomplete)} target(s)")
    return {"build_finished": finished, "targets": required, "reasons": reasons}


def qualify(args, gates, receipt):
    packages, workspace, selectors, scope_features = parse_scope(args.scope)
    obligations = {}
    if not (args.check_only or args.clippy):
        obligations = test_obligations(args.require_test, receipt["beads"])
        receipt["test_obligations"] = obligations
        receipt["test_selection"] = ("exact" if obligations else
                                     "diagnostic filter" if args.filter else "full target")
    feature_args = scope_features + (["--features", args.features] if args.features else [])
    if args.all_features:
        feature_args.append("--all-features")
    if args.no_default_features:
        feature_args.append("--no-default-features")
    if args.all_profiles and (not args.check_only or args.clippy or feature_args):
        raise Rejected("--all-profiles requires --check-only without explicit feature flags")
    if args.all_profiles and (not workspace or selectors != [("--all-targets", None)]):
        raise Rejected("--all-profiles requires --scope '--workspace --all-targets'")
    head = git("rev-parse", "HEAD")
    source_paths = workspace_source_paths(tomllib.loads(git("show", f"{head}:Cargo.toml")))
    admit_source_inputs(ROOT, source_paths)
    receipt["subject"] = {"head": head, "tree": git("rev-parse", "HEAD^{tree}"),
                          "dirty_inventory": git("status", "--porcelain", "--untracked-files=no"),
                          "lockfile_sha256": digest((ROOT / "Cargo.lock").read_bytes()),
                          "toolchain_sha256": digest((ROOT / "rust-toolchain.toml").read_bytes()),
                          "source_paths": source_paths,
                          "source_mode": "RCH clean-overlay --no-overlay"}
    pin = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if args.toolchain and args.toolchain != pin:
        raise Rejected("--toolchain must equal rust-toolchain.toml")
    receipt["configuration"] = {"toolchain": pin, "profile": "dev" if args.check_only or args.clippy else "test",
                                "features": feature_args, "scope": args.scope, "target": args.target,
                                "filters": args.filter, "worker_requested": args.worker,
                                "test_threads": args.test_threads, "jobs": args.jobs,
                                "build_environment": {key: os.environ[key] for key in (
                                    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                                    "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET"
                                ) if key in os.environ}}
    # Metadata is read-only and does not compile. All three profiles are frozen;
    # successful execution of one never earns evidence for another.
    inventories = {}
    metadata = {}
    metadata_checks = []
    for name, flags in (COMPILE_PROFILES if args.all_profiles else
                        {**COMPILE_PROFILES, "selected": feature_args}).items():
        path = gates.output / f"metadata-{name}.json"
        argv = ["cargo", f"+{pin}", "metadata", "--locked", "--format-version", "1", *flags]
        metadata_checks.append((name, checkout_cargo_command(argv, path, gates.output / f"metadata-{name}.log")))
        metadata[name] = path
    gates.run("cargo-metadata", metadata_checks)
    for name, path in metadata.items():
        inventories[name] = target_inventory(json.loads(
            path.read_text(), object_pairs_hook=unique_fields, parse_constant=reject_constant,
            parse_float=finite_float))
    write_json(gates.output / "target-inventories.json", inventories)
    if git("rev-parse", "HEAD") != head:
        raise Rejected("compilation inputs moved while freezing metadata")
    admit_source_inputs(ROOT, source_paths)
    if args.all_profiles:
        selected_profiles = {name: select_targets(inventories[name], packages, workspace, selectors,
                                                  compile_only=True) for name in COMPILE_PROFILES}
        required_by_profile = {name: [target["id"] for target in targets]
                               for name, targets in selected_profiles.items()}
        receipt["required_targets_by_profile"] = required_by_profile
        receipt["required_targets"] = sorted(set().union(*required_by_profile.values()))
        write_json(gates.output / "required-targets.json", selected_profiles)
    else:
        selected = select_targets(inventories["selected"], packages, workspace, selectors,
                                  compile_only=args.check_only or args.clippy)
        receipt["required_targets"] = [target["id"] for target in selected]
        if obligations and sorted(obligations) != sorted(receipt["required_targets"]):
            raise Rejected(f"required test targets {sorted(obligations)} differ from selected "
                           f"{receipt['required_targets']}")
        write_json(gates.output / "required-targets.json", selected)
    receipt["metadata_scope"] = (
        "Cargo metadata resolves workspace feature unification. Eligibility describes the planned "
        "targets, while the command logs report what Cargo actually checked or ran."
    )
    rch = shutil.which("rch")
    if not rch:
        raise Rejected("installed rch is unavailable")
    prefix = [rch, "--json", "exec", "--base", head, "--clean-overlay", "--no-overlay"]
    if args.worker:
        prefix += ["--worker", args.worker]
    prefix += ["--"]
    cargo_base = ["cargo", f"+{pin}"]
    common = ["--locked", "-j", str(args.jobs), *feature_args]
    if args.target:
        common += ["--target", args.target]

    def remote(label, argv, target_ids, compile_targets=None):
        stdout = gates.output / f"{label}.rch.json"
        stderr = gates.output / f"{label}.log"
        # A source receipt limits a compile stream to one worker and one
        # attempt, so artifacts from a partial retry cannot fill a green arm.
        remote_prefix = prefix if compile_targets is None else [*prefix[:-1], "--source-content-receipt", "--"]
        command = "RCH_REQUIRE_REMOTE=1 RCH_VISIBILITY=summary CARGO_TERM_COLOR=never " + redirected(remote_prefix + argv, stdout, stderr)
        gate_error = None
        try:
            gates.run(label, [(label, command)], target_ids)
        except Rejected as error:
            if compile_targets is None:
                raise
            gate_error = error
        envelopes = list(json_objects(stdout.read_text(), "outcome")) if stdout.is_file() else []
        if compile_targets is not None:
            if stderr.is_file():
                with stderr.open(errors="replace") as log:
                    observed = observe_compile(compile_targets, log)
                with stderr.open("rb") as log:
                    observed["log_sha256"] = hashlib.file_digest(log, "sha256").hexdigest()
                observed["log"] = str(stderr)
            else:
                observed = observe_compile(compile_targets, [])
            observed["rch_envelopes"] = envelopes
            receipt.setdefault("compile_checks", {})[label] = observed
            write_json(gates.output / f"{label}-targets.json", observed)
        if gate_error is not None:
            raise gate_error
        if not remote_completed(envelopes):
            raise Rejected(f"{label}: RCH did not confirm completed remote execution")
        receipt.setdefault("remote_runs", []).append(envelopes[0])
        if compile_targets is not None:
            if observed["reasons"]:
                raise Rejected(f"{label}: " + "; ".join(observed["reasons"]))
            return
        return stderr.read_text(errors="replace")

    def local(label, argv, target_ids):
        """Run one declared policy/git target on THIS host.

        Same DSR gate, same argv, same toolchain pin, same features and the
        same libtest JSON observation as the remote lane. The only difference
        is the absence of the rch prefix, because the inputs these rows read
        -- a real `.git` -- exist only here. It deliberately does NOT set
        RCH_REQUIRE_REMOTE, and it is reachable only for an id listed in
        LOCAL_LANE, so it cannot become a general escape hatch from the
        build-first doctrine.
        """
        # stdout and stderr go to SEPARATE files, and the libtest stream is read
        # from stdout. The remote lane reads its output from stderr only because
        # RCH merges the worker's stdout into the local process's stderr; doing
        # the same here would interleave cargo's own progress lines into the
        # libtest `--format json` event stream and corrupt the parse. A single
        # merged file would be worse still: `> f 2> f` opens two descriptors on
        # one path in truncate mode and they overwrite each other.
        #
        # RCH_SHIM_LOCAL_IDE=1 is the cargo shim's OWN documented operator escape
        # hatch ("force this one build local"), and it is required rather than
        # optional here: `cargo` on this host is intercepted three ways --
        # ~/.rch/shims/cargo sits ahead of ~/.cargo/bin on PATH, the active
        # toolchain's bin/cargo is an "rch toolchain cargo wrapper" whose real
        # binary was renamed to cargo-rch-real, and Claude Code's PreToolUse hook
        # matches the literal word. Without this, a lane that calls itself local
        # would be offloaded to a worker that has no `.git`, and the receipt
        # would be false in the one way this split exists to prevent.
        #
        # The shim's exec_local path also caps CARGO_BUILD_JOBS at
        # RCH_LOCAL_MAX_JOBS (default 8), which is what keeps a local lane from
        # becoming the compilation storm RCH exists to avoid. RCH_REQUIRE_REMOTE
        # is deliberately NOT set: the shim refuses a caller-set bypass while it
        # is enabled.
        stdout = gates.output / f"{label}.out"
        stderr = gates.output / f"{label}.log"
        if argv[0] == "cargo":
            command = "RCH_SHIM_LOCAL_IDE=1 " + checkout_cargo_command(argv, stdout, stderr)
        else:
            command = "RCH_SHIM_LOCAL_IDE=1 CARGO_TERM_COLOR=never " + redirected(argv, stdout, stderr)
        gates.run(label, [(label, command)], target_ids)
        # REFUSE A LANE THAT SILENTLY WENT REMOTE. Without this the receipt would
        # claim "lane": "local-policy" with this host's name even if the shim
        # escape hatch stopped working -- a shim rewrite, DSR dropping leading
        # env assignments, an operator setting force_local off -- and the rows
        # this lane exists for would have run somewhere with no `.git`, reporting
        # a green for inputs that were never read. That is the exact false
        # receipt the split exists to prevent, so it must fail loudly rather
        # than be assumed.
        #
        # The predicate is ONE-SIDED on purpose. A remote build reports paths
        # under the worker roots below; a local one never does. Their ABSENCE is
        # therefore not proof of locality -- a fully cached run prints no paths
        # at all -- but their PRESENCE is proof of the opposite, which is the
        # direction that can produce a false claim.
        observed = stdout.read_text(errors="replace") + stderr.read_text(errors="replace")
        offloaded = [marker for marker in ("/data/tmp/", "/data/projects/") if marker in observed]
        if offloaded:
            raise Rejected(
                f"{label}: the local lane was OFFLOADED -- worker path marker(s) "
                f"{offloaded} appear in its output. RCH_SHIM_LOCAL_IDE=1 did not take "
                f"effect, so this receipt would have claimed a local run that read no "
                f"local .git. Logs: {stdout} , {stderr}"
            )
        machine = os.uname()
        receipt.setdefault("local_runs", []).append({
            "label": label,
            "host": machine.nodename,
            "platform": f"{machine.sysname} {machine.release} {machine.machine}",
            "command": command,
            "stdout_log": str(stdout),
            "stderr_log": str(stderr),
            "lane": "local-policy",
            "locality_check": (
                "refused on worker path markers /data/tmp/ or /data/projects/ in the "
                "captured output; one-sided, so absence is not proof of locality"
            ),
        })
        return stdout.read_text(errors="replace")

    if args.check_only or args.clippy:
        scope = ["--workspace"] if workspace else [value for name in packages for value in ("-p", name)]
        for flag, name in selectors:
            scope.append(flag)
            if name is not None:
                scope.append(name)
        command = "clippy" if args.clippy else "check"
        if args.all_profiles:
            receipt["mode"] = "compile matrix; no tests executed"

            def check_profile(profile):
                remote(f"check-{profile}", cargo_base + [command, *common, "--keep-going",
                                                        "--message-format=json",
                                                        *COMPILE_PROFILES[profile], *scope],
                       required_by_profile[profile], compile_targets=selected_profiles[profile])

            run_compile_profiles(COMPILE_PROFILES, check_profile)
            return
        argv = cargo_base + [command, *common, *scope]
        if args.clippy:
            argv += ["--", "-D", "warnings"]
        remote(command, argv, receipt["required_targets"])
        receipt["mode"] = "compile-only; no tests executed"
        return

    # Check the lane declarations against the full inventory so a stale key
    # cannot send a checkout-dependent test to the wrong runner.
    unknown_lane_keys = sorted(set(LOCAL_LANE) - inventory_ids(inventories["selected"]))
    if unknown_lane_keys:
        raise Rejected("LOCAL_LANE names targets that do not exist in the inventory; "
                       f"the declaration is stale: {unknown_lane_keys}")
    receipt["lane_partition"] = {
        "rule": ("Run each required test target once. Targets in LOCAL_LANE read checkout "
                 "inputs on this host. Other test targets use RCH."),
        "local": LOCAL_LANE,
        "selected_local": sorted(set(LOCAL_LANE) & set(receipt["required_targets"])),
        "selected_remote": sorted(set(receipt["required_targets"]) - set(LOCAL_LANE)),
        "receipt_scope": "Each lane records its host, profile and exact executed test IDs.",
    }
    receipt["mode"] = "selected test targets"
    receipt["doctests"] = "not selected; only explicitly inventoried libtest targets are covered"
    for index, target in enumerate(selected):
        flags = ["-p", target["package"], target["flag"]]
        if target["flag"] != "--lib":
            flags.append(target["name"])
        argv = cargo_base + ["test", *common, *flags]
        label = f"target-{index:03d}"
        obligation = obligations.get(target["id"])
        exact = obligation["tests"] if obligation else None
        if exact:
            argv.append("--message-format=json")
        # One runner per target, chosen by the declared partition. Compile,
        # discovery and execution all go to the SAME lane: compiling remotely
        # and running locally would bind a receipt to a binary this host never
        # produced.
        run = local if target["id"] in LOCAL_LANE else remote
        compilation = run(label + "-compile", argv + ["--no-run"], [target["id"]])
        if exact:
            build = test_artifact(compilation, target, obligation["features"], args.target)
        listing = run(label + "-list", argv + ["--", "--list"], [target["id"]])
        if exact and test_artifact(listing, target, obligation["features"], args.target) != build:
            raise Rejected(f"{target['id']}: test build changed during discovery")
        _, names = listed_tests(listing, args.filter, exact)
        selection = ["--exact", *names] if exact else args.filter
        execution_argv = argv + ["--", "-Z", "unstable-options", "--format", "json",
                                 "--test-threads", str(args.test_threads), *selection]
        if target["id"] == FND01_POLICY_TARGET and any(
            name.startswith("fnd_01_b_sdk_batch_") for name in names
        ):
            # The example runs on the Git checkout host. RCH must build for
            # that host and return the executable to this run's new directory.
            example_id = target_id(target["package"], "--example", SDK_BATCH_EXAMPLE)
            compiler = local(label + "-sdk-batch-host", ["rustc", f"+{pin}", "-vV"], [example_id])
            hosts = re.findall(r"^host: (\S+)$", compiler, re.MULTILINE)
            if len(hosts) != 1:
                raise Rejected("could not establish the SDK batch execution host target from rustc -vV")
            host = hosts[0]
            if args.target and args.target != host:
                raise Rejected(f"SDK batch tests need the native host target {host}; got {args.target}")
            sdk_target_dir = gates.output / "sdk-batch-target"
            sdk_target_dir.mkdir()
            remote(label + "-sdk-batch-build",
                   cargo_base + ["build", *common, *([] if args.target else ["--target", host]),
                                 "--target-dir", str(sdk_target_dir), "-p", target["package"],
                                 "--example", SDK_BATCH_EXAMPLE], [example_id])
            executable = sdk_batch_executable(sdk_target_dir, host)
            with executable.open("rb") as binary:
                receipt["fnd01_sdk_batch"] = {"path": str(executable), "target": host,
                                              "sha256": hashlib.file_digest(binary, "sha256").hexdigest()}
            execution_argv = ["env", f"FASTMCP_FND01_SDK_BATCH_BIN={executable}", *execution_argv]
        execution = run(label + "-run", execution_argv, [target["id"]])
        observed = observe_tests(listing, execution, args.filter, exact)
        if exact:
            if test_artifact(execution, target, obligation["features"], args.target) != build:
                raise Rejected(f"{target['id']}: test build changed during execution")
            observed["test_artifact"] = build
            observed["beads_by_test"] = exact
            observed["output_sha256"] = {"compile": digest(compilation.encode()),
                                         "list": digest(listing.encode()), "run": digest(execution.encode())}
        observed["lane"] = "local-policy" if target["id"] in LOCAL_LANE else "rch-remote"
        observed["lane_reason"] = LOCAL_LANE.get(target["id"])
        receipt.setdefault("test_targets", {})[target["id"]] = observed
        write_json(gates.output / f"{label}-tests.json", observed)
        if observed["reasons"]:
            raise Rejected(f"{target['id']}: " + "; ".join(observed["reasons"]))
    if set(receipt.get("test_targets", {})) != set(receipt["required_targets"]):
        raise Rejected("required test target inventory differs from executed target inventory")
    discovered = [name for target in receipt["test_targets"].values() for name in target["discovered"]]
    unmatched = [value for value in args.filter if not any(value in name for name in discovered)]
    if unmatched:
        raise Rejected(f"requested filters matched no discovered test: {unmatched}")


def distribution_handoff(directory, data, log):
    # The checker emits the digest of its original buffer. Re-reading a
    # replacement inputs.json must not silently redefine the expected files.
    if re.findall(r"^INPUTS_SHA256 (.*)$", log, re.MULTILINE) != [digest(data)]:
        raise Rejected("distribution input manifest changed")
    verified = json.loads(data, object_pairs_hook=unique_fields, parse_constant=reject_constant,
                          parse_float=finite_float)
    for kind, field, checksum in (("binaries", "path", "program_sha256"),
                                  ("binaries", "candidate", "candidate_sha256"),
                                  ("packages", "path", "sha256")):
        for name, item in verified[kind].items():
            path = Path(item[field])
            if (not path.is_relative_to(directory) or path.resolve() != path
                    or not path.is_file() or digest(path.read_bytes()) != item[checksum]):
                raise Rejected(f"{name}: distribution {field} changed")
    return verified


def distribution_handoff_self_test(output):
    directory = output / "handoff"
    directory.mkdir()
    program, archive, package = (directory / name for name in ("fastmcp", "cli.zip", "cli.crate"))
    for path in (program, archive, package):
        path.write_bytes(path.name.encode())
    binary = {"path": str(program), "program_sha256": digest(program.read_bytes()),
              "candidate": str(archive), "candidate_sha256": digest(archive.read_bytes())}
    crate = {"path": str(package), "sha256": digest(package.read_bytes())}
    manifest = {"binaries": {"cli": binary}, "packages": {"cli": crate}}
    data = json.dumps(manifest).encode()
    log = "INPUTS_SHA256 " + digest(data)
    if distribution_handoff(directory, data, log) != manifest:
        raise Rejected("wrong distribution inputs")
    print("PASS distribution_handoff_positive")
    for kind, field, reason in ((None, None, "manifest"), ("binaries", "program_sha256", "path"),
                                ("binaries", "candidate_sha256", "candidate"),
                                ("packages", "sha256", "path")):
        if kind is None:
            changed, report = data + b"\n", log
        else:
            altered = json.loads(data)
            altered[kind]["cli"][field] = digest(b"other")
            changed = json.dumps(altered).encode()
            report = "INPUTS_SHA256 " + digest(changed)
        try:
            distribution_handoff(directory, changed, report)
        except Rejected as error:
            if f"{reason} changed" not in str(error):
                raise
        else:
            raise Rejected(f"accepted a substituted distribution {reason}")
    print("PASS distribution_handoff_substitution_negative")


def verify_distribution(gates, receipt):
    checker = SCRIPT.with_name("verify_distribution.py")
    checker_digest = digest(checker.read_bytes())
    directory = gates.output / "distribution"
    log = gates.output / "distribution.log"
    required = ["distribution_v015_exact_set", "archive_member_exact",
                "archive_member_duplicate_refused", "distribution_v015_substitution_refused",
                "distribution_candidate_members"]
    receipt["mode"] = "v0.15.0 distribution byte checks and dry packaging only"
    command = redirected([sys.executable, "-I", checker, directory], log)
    gates.run("distribution-v015", [("distribution", command)], required)
    report = log.read_text()
    passed = re.findall(r"^PASS (\S+)$", report, re.MULTILINE)
    if passed != required:
        raise Rejected(f"incomplete distribution controls: {passed}")
    inputs = directory / "inputs.json"
    if inputs.resolve() != inputs or not inputs.is_file():
        raise Rejected("distribution input manifest moved")
    data = inputs.read_bytes()
    verified = distribution_handoff(directory, data, report)
    if (verified["verifier_sha256"] != checker_digest or digest(checker.read_bytes()) != checker_digest
            or verified["installed_dsr_sha256"] != receipt["installed_dsr"]["sha256"]
            or verified["version"] != "0.15.0" or len(verified["binaries"]) != 5
            or len(verified["packages"]) != 9 or verified["release_authorized"] is not False):
        raise Rejected("distribution checker, DSR or subject inventory changed")
    receipt["distribution"] = {"controls": passed, "inputs": str(inputs), "sha256": digest(data)}
    for name in passed:
        print(f"PASS {name}")


def parse_options(argv):
    parser = argparse.ArgumentParser(prog="scripts/verify_batch.sh", description="Fail-closed installed DSR → RCH qualification. Logs are retained; no Beads are closed.")
    parser.add_argument("--scope", help="e.g. '-p fastmcp-rust --lib' or '--workspace --all-targets'")
    parser.add_argument("--features")
    parser.add_argument("--all-features", action="store_true")
    parser.add_argument("--no-default-features", action="store_true")
    parser.add_argument("--filter", action="append", default=[],
                        help="exploratory substring only, never Bead evidence")
    parser.add_argument("--require-test", action="append", nargs=4, default=[],
                        metavar=("BEAD", "PACKAGE::FLAG::TARGET", "FEATURES", "FULL_NAME"),
                        help="repeat per approved test with --beads and --target. Example: "
                             "--require-test bd-example fastmcp-cli::--test::e2e_cli "
                             "default,legacy-2024-11-05,tasks,e2e-fixture task_commands::cli_02_a_positive. "
                             "Use all compiled package features, including defaults, or '' for none.")
    parser.add_argument("--alias", choices=ALIASES, default="fastmcp_rust")
    parser.add_argument("--worker", help="RCH worker ID; never an SSH hostname")
    parser.add_argument("--target", help="explicit Rust target triple")
    parser.add_argument("--toolchain", help="must match the repository pin")
    parser.add_argument("--test-threads", type=int)
    parser.add_argument("--jobs", type=int)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--all-profiles", action="store_true",
                        help="check the whole workspace with default, no default, and all features")
    parser.add_argument("--clippy", action="store_true")
    parser.add_argument("--beads")
    parser.add_argument("--out", help="parent directory for a fresh retained run directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test-dsr-contract", action="store_true")
    mode.add_argument("--distribution-v015", action="store_true",
                      help="verify published CLI and crate bytes and dry-run packaging under DSR")
    args = parser.parse_args(argv)
    if args.self_test_dsr_contract or args.distribution_v015:
        if (args.check_only or args.clippy or args.all_profiles or args.all_features
                or args.no_default_features or args.require_test or args.filter
                or any(value is not None for value in (args.scope, args.features, args.beads,
                       args.target, args.toolchain, args.worker, args.test_threads, args.jobs))):
            parser.error("conflicting verification modes: standalone checks accept only --alias and --out")
    elif not args.scope:
        parser.error("--scope is required")
    if args.check_only and args.clippy:
        parser.error("conflicting verification modes: choose --check-only or --clippy")
    args.jobs = 1 if args.jobs is None else args.jobs
    args.test_threads = 1 if args.test_threads is None else args.test_threads
    args.beads = args.beads or ""
    args.features = args.features or ""
    if args.jobs < 1 or args.test_threads < 1:
        parser.error("--jobs and --test-threads must be positive")
    if args.filter and (args.check_only or args.clippy):
        parser.error("--filter is only valid for test execution")
    if args.filter and (args.beads or args.require_test):
        parser.error("--filter is exploratory and cannot select Bead evidence")
    if args.require_test and (not args.target or args.check_only or args.clippy):
        parser.error("--require-test needs test execution with an explicit --target triple")
    if args.require_test and not re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_.]+){2,}", args.target):
        parser.error("--require-test needs a Rust target triple, not a target file")
    if any(not value or value.startswith("-") for value in args.filter):
        parser.error("--filter requires a nonempty test substring, not a libtest option")
    return args


def main():
    args = parse_options(sys.argv[2:])
    if args.out:
        Path(args.out).mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="fastmcp-verify-", dir=args.out)).resolve()
    receipt = {"verdict": "INVALID", "script_sha256": digest(SCRIPT.read_bytes()),
               "beads": [value for value in args.beads.split(",") if value],
               "note": "Evidence only; no gate verdict, closure, capability credit, or maturity promotion."}
    gates = None
    try:
        gates = Gates(output, args.alias)
        installed = Path(gates.dsr).resolve()
        receipt["installed_dsr"] = {"path": str(installed), "sha256": digest(installed.read_bytes())}
        quality_module = installed.parent / "src" / "quality_gates.sh"
        if quality_module.is_file():
            receipt["installed_dsr"]["quality_module_sha256"] = digest(quality_module.read_bytes())
        if args.distribution_v015:
            verify_distribution(gates, receipt)
        elif args.self_test_dsr_contract:
            self_test(gates)
            receipt["mode"] = "installed-DSR configuration self-test; no Rust or MCP proof"
        else:
            qualify(args, gates, receipt)
        receipt["verdict"] = "DIAGNOSTIC" if args.filter else "GREEN"
    except (Rejected, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        receipt["reason"] = str(error)
        print(f"INVALID: {error}", file=sys.stderr)
    finally:
        receipt["dsr_runs"] = gates.runs if gates is not None else []
        if "subject" in receipt:
            receipt["subject"]["head_after"] = git("rev-parse", "HEAD")
            receipt["subject"]["source_claim"] = "the frozen committed revision, not subsequent working-tree edits"
        write_json(output / "receipt.json", receipt)
        print(f"artifacts: {output}", flush=True)
    return 0 if receipt["verdict"] in ("GREEN", "DIAGNOSTIC") else 1


if sys.argv[2:3] == [CHECKOUT_CARGO_MODE] and len(sys.argv) > 3:
    raise SystemExit(capture_checkout_cargo(sys.argv[3:]))
raise SystemExit(main())
PY
