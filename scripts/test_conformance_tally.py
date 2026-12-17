#!/usr/bin/env python3
"""DSR controls for the wrapper. Planted records never measure an adapter."""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile

import conformance_tally as subject


SCRIPT = Path(__file__).resolve()
RUNNER = SCRIPT.with_name("run_official_conformance.sh")
DOUBLE = "sep-2243-header-name-case-insensitive"
SINGLE = "sep-2243-server-accepts-whitespace-header-value"


def record(check, status="SUCCESS"):
    return dict(id=check, status=status, name="Planted", description="Control only",
                timestamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))


def emit(root, role, scenario, records, defect=""):
    prefix = "server-" if role == "server" else ""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H-%M-%S-%f")[:-3] + "Z"
    if defect == "stale":
        stamp = "2001-01-01T00-00-00-000Z"
    if defect == "role":
        prefix = "" if prefix else "server-"
    directory = root / f"{prefix}{scenario}-{stamp}"
    directory.mkdir(parents=True)
    if defect == "omitted":
        return
    if defect == "unknown":
        records[0]["status"] = "PASSED"
    if defect == "stale-record":
        records[0]["timestamp"] = "2001-01-01T00:00:00.000Z"
    if defect == "future-record":
        records[0]["timestamp"] = "2099-01-01T00:00:00.000Z"
    if defect == "replace":
        next(item for item in records if item["id"] == SINGLE)["id"] = DOUBLE
    if defect == "failure":
        records[0].update(status="FAILURE", errorMessage="private-failure-canary")
    raw = {"empty": "", "corrupt": "[", "bad-type": "[false]"}.get(defect, json.dumps(records))
    (directory / "checks.json").write_text(raw, encoding="utf-8")


def tally_occurrence_multiset_exact(parent):
    root = parent / "exact"
    ids = [DOUBLE, SINGLE, DOUBLE]
    emit(root, "server", "probe", [record(key) for key in ids])
    report = subject.tally(root, "server", {"probe": ids}, 0)
    assert [(o["id"], o["occurrence"]) for o in report["observations"]] == [
        (DOUBLE, 1), (SINGLE, 1), (DOUBLE, 2)]


def tally_same_length_replacement_refused(parent):
    root = parent / "replacement"
    emit(root, "server", "probe", [record(DOUBLE) for _ in range(3)])
    try:
        subject.tally(root, "server", {"probe": [DOUBLE, SINGLE, DOUBLE]}, 0)
    except ValueError as error:
        assert f"missing={{'{SINGLE}': 1}}" in str(error)
        assert f"extra={{'{DOUBLE}': 1}}" in str(error)
    else:
        raise AssertionError("three copies hid a missing singleton")


def planted_suite():
    # Separate process at the npx boundary. Never read selection.json.
    assert sys.argv[1:3] == ["-y", "@modelcontextprotocol/conformance@0.2.0-alpha.10"]
    role = sys.argv[3]
    assert sys.argv[sys.argv.index("--spec-version") + 1] == "2026-07-28"
    root = Path(sys.argv[sys.argv.index("--output-dir") + 1])
    defect = os.environ["PLANTED_DEFECT"]
    if "--scenario" in sys.argv:
        name = sys.argv[sys.argv.index("--scenario") + 1]
        ids = {
            "http-header-validation": [
                "sep-2243-server-reject-invalid-headers", "sep-2243-server-reject-error-code"
            ] * 5 + [DOUBLE, SINGLE, DOUBLE],
            "tools_call": ["tool-add-numbers"],
        }
        checks = {name: ids[name]}
    else:
        assert sys.argv[sys.argv.index("--suite") + 1] == "all"
        checks = subject.inventory(role, "all", "")
    for index, (name, ids) in enumerate(checks.items()):
        if defect == "missing" and not index:
            continue
        records = [record(key) for key in ids]
        if name == "http-standard-headers":
            records[0]["status"] = "SKIPPED"
        if name == "tools_call" and len(checks) > 1:
            records[0]["status"] = "WARNING"
        if name.startswith("auth/"):
            records[0]["status"] = "INFO"
        emit(root, role, name, records, defect if not index else "")
    if defect == "sibling":
        emit(root, "server", "earlier", [record("stale")], "stale")
    if defect == "moved-start":
        path = root.parent / "selection.json"
        data = load_report(path)
        data["started_ms"] -= 1
        path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("private-suite-log-canary")
    return 23 if defect == "suite" else 0


def load_report(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AssertionError(f"missing or unreadable report {path}") from error


def wrapper(parent, role, defect="", full=False, live=None, suite_js=None,
            oauth_bridge=False, oauth_profile="", spec_version=""):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("FASTMCP_CONFORMANCE_OAUTH", None)
    env.pop("FASTMCP_CONFORMANCE_OAUTH_HARNESS", None)
    env.pop("FASTMCP_OAUTH_BRIDGE", None)
    env.pop("FASTMCP_OAUTH_PROFILE", None)
    if not live:
        env.update(PATH=str(parent / "bin") + os.pathsep + env["PATH"], PLANTED_DEFECT=defect)
    adapter = live or parent / "bin" / "adapter"
    command = ["bash", str(RUNNER), "--bin", str(adapter), "--mode", role,
               "--out", str(parent), "--suite", "all"]
    if spec_version:
        command += ["--spec-version", spec_version]
    if oauth_bridge:
        command += ["--oauth-bridge"]
        if oauth_profile:
            command += ["--oauth-profile", oauth_profile]
    if suite_js:
        command += ["--suite-js", str(suite_js)]
    if not full:
        command += ["--scenario", "http-header-validation" if role == "server" else "tools_call"]
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=False,
                            timeout=600 if live else 20)
    output = result.stdout + result.stderr
    assert "private-suite-log-canary" not in output and "private-failure-canary" not in output
    attempt = Path(output.split("== artifacts: ", 1)[1].split(" ==", 1)[0])
    assert attempt.parent == parent and attempt.stat().st_mode & 0o077 == 0
    status = load_report(attempt / "status.json")
    return result.returncode, attempt, status, output


def tally_fresh_both_roles(parent):
    tally_occurrence_multiset_exact(parent)
    for role in ("server", "client"):
        for full in (True, False):
            code, attempt, status, output = wrapper(parent, role, full=full)
            assert code == 0 and not any(status.values()), output
            report = load_report(attempt / "tally.json")
            assert report["role"] == role
            assert set(report["severity_counts"]) == set(subject.ORDERED_STATUSES)
            assert report["verdict"]["independent_of_other_role"] is True
            rows = report["observations"]
            if full and role == "server":
                assert len(report["expected"]) == 40
                assert len({(row["scenario"], row["id"]) for row in rows}) == 99
                assert len(rows) - 99 == 16
                assert report["unique_check_pairs"] == 99
                assert report["repeated_check_occurrences"] == 16
                assert report["unrun"]["unrun_role_count"] == 0
                assert report["unrun"]["unrun_out_of_spec_count"] == 21
                assert report["verdict"]["complete_role_selection"] is True
                assert report["verdict"]["eligible_for_role_only"] is True
                assert report["verdict"]["status"] == "qualified_clean"
                assert report["protocol_inventory"]["supported_server_revisions"] == [
                    "2026-07-28", "2024-11-05"
                ]
                assert report["protocol_inventory"]["unsupported_server_revision_count"] == 3
            elif full:
                assert len(report["expected"]) == 32
                assert sum(report["partitions"]["auth"].values()) == 100
                assert sum(report["partitions"]["non-auth"].values()) == 55
                assert report["counts"]["INFO"] == 25
                assert report["counts"]["WARNING"] == report["counts"]["SKIPPED"] == 1
                assert report["severity_counts"]["SKIPPED"] == 1
                # An inactive OAuth driver must NEVER appear as supported/eligible
                # and must report auth/* as an unrun authorization lane with vacuous passes flagged.
                assert report["unrun"]["auth_driver_active"] is False
                assert report["unrun"]["auth_lane_unrun"] is True
                assert report["unrun"]["auth_unrun_scenario_count"] == 25
                assert report["unrun"]["vacuous_auth_success_count"] == 75
                assert report["verdict"]["eligible_for_role_only"] is False
                assert report["verdict"]["status"] == "inactive_auth_driver"
            elif role == "server":
                assert [o["occurrence"] for o in rows if o["id"] == DOUBLE] == [1, 2]
                # A partial single-scenario run must report unrun scenarios and NEVER look supported.
                assert report["unrun"]["unrun_role_count"] == 39
                assert report["verdict"]["complete_role_selection"] is False
                assert report["verdict"]["eligible_for_role_only"] is False
                assert report["verdict"]["status"] == "incomplete_unrun_scenarios"
            else:
                assert [o["id"] for o in rows] == ["tool-add-numbers"]
                assert report["unrun"]["unrun_role_count"] == 31
                assert report["verdict"]["eligible_for_role_only"] is False
                assert report["verdict"]["status"] == "incomplete_unrun_scenarios"


def tally_non_success_explanations_and_spec_refusals(parent):
    # Documented 112 SUCCESS / 2 WARNING / 1 INFO server standing.
    root = parent / "documented-server"
    expected = subject.inventory("server", "all", "")
    for scenario, ids in expected.items():
        records = [record(check) for check in ids]
        for item in records:
            doc = subject.DOCUMENTED_SERVER_NON_SUCCESSES.get((scenario, item["id"]))
            if doc:
                item["status"] = doc["expected_status"]
        emit(root, "server", scenario, records)
    report = subject.tally(root, "server", expected, 0)
    assert report["severity_counts"] == {
        "SUCCESS": 112, "FAILURE": 0, "WARNING": 2, "INFO": 1, "SKIPPED": 0
    }
    assert report["unique_check_pairs"] == 99
    assert report["repeated_check_occurrences"] == 16
    assert len(report["non_successes"]) == 3
    assert all(item["documented"] for item in report["non_successes"])
    assert report["verdict"]["status"] == "qualified_with_documented_non_successes"
    assert report["verdict"]["eligible_for_role_only"] is True
    assert report["verdict"]["unexplained_non_success_count"] == 0

    # Planted negative: a single SKIPPED check disqualifies even with 0 FAILUREs.
    skipped_root = parent / "skipped-server"
    for scenario, ids in expected.items():
        records = [record(check) for check in ids]
        if scenario == "tools-list":
            records[0]["status"] = "SKIPPED"
        emit(skipped_root, "server", scenario, records)
    skipped_report = subject.tally(skipped_root, "server", expected, 0)
    assert skipped_report["severity_counts"]["SKIPPED"] == 1
    assert skipped_report["severity_counts"]["FAILURE"] == 0
    assert skipped_report["verdict"]["eligible_for_role_only"] is False
    assert skipped_report["verdict"]["status"] == "incomplete_skipped_checks"

    # Planted negative: undocumented WARNING is surfaced as unexplained.
    unexplained_root = parent / "unexplained-warning-server"
    for scenario, ids in expected.items():
        records = [record(check) for check in ids]
        if scenario == "tools-list":
            records[0]["status"] = "WARNING"
        emit(unexplained_root, "server", scenario, records)
    unexplained = subject.tally(unexplained_root, "server", expected, 0)
    assert unexplained["verdict"]["unexplained_non_success_count"] == 1
    assert unexplained["verdict"]["status"] == "qualified_with_unexplained_non_successes"

    # Unsupported and non-suite spec versions fail closed in run_official_conformance.sh.
    adapter = parent / "bin" / "adapter"
    for spec_version, expected_snippet in [
        ("2024-11-05", "server_protocol_qualification"),
        ("2025-03-26", "unsupported by fastmcp-rust"),
        ("2025-06-18", "unsupported by fastmcp-rust"),
        ("2025-11-25", "unsupported by fastmcp-rust"),
        ("not-a-version", "unsupported or malformed --spec-version"),
    ]:
        proc = subprocess.run(
            ["bash", str(RUNNER), "--mode", "server", "--bin", str(adapter),
             "--spec-version", spec_version, "--out", str(parent)],
            capture_output=True, text=True, check=False, timeout=15,
        )
        assert proc.returncode == 2, (spec_version, proc.returncode, proc.stderr)
        assert expected_snippet in proc.stderr, (spec_version, proc.stderr)


def tally_client_oauth_lanes_and_negative_controls(parent):
    # 1. Planted negative: inactive OAuth driver with ALL 155 checks marked SUCCESS
    #    must STILL be refused eligibility and flag all 100 auth checks as unrun/vacuous.
    inactive_all_green = parent / "client-inactive-all-green"
    expected_inactive = subject.inventory("client", "all", "", spec=subject.SPEC, oauth_profile="inactive")
    for scenario, ids in expected_inactive.items():
        emit(inactive_all_green, "client", scenario, [record(cid, "SUCCESS") for cid in ids])
    rep = subject.tally(
        inactive_all_green, "client", expected_inactive, 0,
        spec=subject.SPEC, oauth_driver_active=False, oauth_profile="inactive",
    )
    assert rep["severity_counts"]["FAILURE"] == 0
    assert rep["severity_counts"]["SKIPPED"] == 0
    assert rep["unrun"]["auth_lane_unrun"] is True
    assert rep["unrun"]["auth_unrun_scenario_count"] == 25
    assert rep["unrun"]["auth_unrun_check_count"] == 100
    assert rep["unrun"]["vacuous_auth_success_count"] == 100
    assert rep["verdict"]["eligible_for_role_only"] is False
    assert rep["verdict"]["status"] == "inactive_auth_driver"

    # 2. Planted negative: empty authorization run (only the 7 non-auth scenarios,
    #    even with oauth_driver_active=True and 0 failures/skips) cannot yield eligibility.
    non_auth_only = parent / "client-empty-auth-run"
    expected_non_auth = subject.client_non_auth_checks_2026()
    for scenario, ids in expected_non_auth.items():
        emit(non_auth_only, "client", scenario, [record(cid, "SUCCESS") for cid in ids])
    rep_empty_auth = subject.tally(
        non_auth_only, "client", expected_non_auth, 0,
        spec=subject.SPEC, oauth_driver_active=True, oauth_profile="cimd-preregistered",
    )
    assert rep_empty_auth["unrun"]["auth_lane_unrun"] is True
    assert rep_empty_auth["unrun"]["auth_unrun_scenario_count"] == 25
    assert rep_empty_auth["verdict"]["eligible_for_role_only"] is False
    assert rep_empty_auth["verdict"]["status"] == "incomplete_unrun_scenarios"

    # 3. Active bridged cimd-preregistered run separates discovery vs library failures
    #    cleanly (0 transport, 0 interaction, 0 inactive_driver) and keeps non-auth unchanged.
    prereg_root = parent / "client-bridged-prereg"
    expected_prereg = subject.inventory(
        "client", "all", "", spec=subject.SPEC, oauth_profile="cimd-preregistered"
    )
    expected_failures = {
        ("auth/authorization-server-migration", "sep-2352-reregister-on-as-change"),
        ("auth/iss-not-advertised", "sep-2468-client-proceed-no-iss"),
        ("auth/iss-unexpected", "sep-2468-client-compare-iss-unadvertised"),
        ("auth/metadata-default", "client-registration"),
        ("auth/metadata-var1", "client-registration"),
        ("auth/metadata-var2", "authorization-server-metadata"),
        ("auth/metadata-var2", "client-registration"),
        ("auth/metadata-var2", "authorization-request"),
        ("auth/metadata-var2", "token-request"),
        ("auth/metadata-var3", "client-registration"),
        ("auth/pre-registration", "pre-registration-auth"),
        ("auth/token-endpoint-auth-basic", "token-endpoint-auth-method"),
        ("auth/token-endpoint-auth-basic", "resource-parameter-in-authorization"),
        ("auth/token-endpoint-auth-basic", "resource-parameter-in-token"),
        ("auth/token-endpoint-auth-post", "token-endpoint-auth-method"),
        ("auth/token-endpoint-auth-post", "resource-parameter-in-authorization"),
        ("auth/token-endpoint-auth-post", "resource-parameter-in-token"),
    }
    for scenario, ids in expected_prereg.items():
        records = []
        for idx, cid in enumerate(ids):
            status = "SUCCESS"
            if (scenario, cid) in expected_failures:
                status = "FAILURE"
            elif scenario == "http-standard-headers" and idx >= 9:
                status = "SKIPPED"
            elif scenario == "request-metadata" and cid == "sep-2575-client-retry-supported-version":
                status = "WARNING"
            records.append(record(cid, status))
        emit(prereg_root, "client", scenario, records)
    rep_prereg = subject.tally(
        prereg_root, "client", expected_prereg, 0,
        spec=subject.SPEC, oauth_driver_active=True, oauth_profile="cimd-preregistered",
    )
    assert len(rep_prereg["observations"]) == 907
    assert sum(rep_prereg["partitions"]["non-auth"].values()) == 55
    assert rep_prereg["partitions"]["non-auth"].get("FAILURE", 0) == 0
    assert rep_prereg["partitions"]["auth"]["FAILURE"] == 17
    assert rep_prereg["failure_taxonomy"] == {
        "discovery": 7,
        "interaction": 0,
        "transport": 0,
        "library": 10,
        "inactive_driver": 0,
        "unsupported_revision": 0,
    }
    assert rep_prereg["unrun"]["auth_lane_unrun"] is False
    assert rep_prereg["unrun"]["vacuous_auth_success_count"] == 0
    assert rep_prereg["verdict"]["eligible_for_role_only"] is False
    assert rep_prereg["verdict"]["status"] == "failed"

    # 4. Original client spec revision 2025-11-25 always marks protocol unsupported.
    root_2025 = parent / "client-2025-11-25"
    expected_2025 = subject.inventory(
        "client", "all", "", spec=subject.ORIGINAL_CLIENT_SPEC, oauth_profile="cimd-preregistered"
    )
    for scenario, ids in expected_2025.items():
        recs = [record(cid, "FAILURE" if not scenario.startswith("auth/") else "SUCCESS") for cid in ids]
        emit(root_2025, "client", scenario, recs)
    rep_2025 = subject.tally(
        root_2025, "client", expected_2025, 0,
        spec=subject.ORIGINAL_CLIENT_SPEC, oauth_driver_active=True, oauth_profile="cimd-preregistered",
    )
    assert rep_2025["verdict"]["protocol_revision_supported"] is False
    assert rep_2025["verdict"]["eligible_for_role_only"] is False
    assert rep_2025["verdict"]["status"] == "unsupported_protocol_revision"
    assert rep_2025["failure_taxonomy"]["unsupported_revision"] > 0

    # 5. CLI flag validation for --oauth-bridge / --oauth-profile.
    adapter = parent / "bin" / "adapter"
    for cli_args, snippet in [
        (["--mode", "server", "--oauth-bridge"], "--oauth-bridge is only valid with --mode client"),
        (["--mode", "client", "--oauth-profile", "cimd-dcr"], "--oauth-profile requires --oauth-bridge"),
        (["--mode", "client", "--oauth-bridge", "--oauth-profile", "bogus"], "must be cimd-preregistered or cimd-dcr"),
    ]:
        proc = subprocess.run(
            ["bash", str(RUNNER), "--bin", str(adapter), "--out", str(parent), *cli_args],
            capture_output=True, text=True, check=False, timeout=15,
        )
        assert proc.returncode == 2, (cli_args, proc.returncode, proc.stderr)
        assert snippet in proc.stderr, (cli_args, proc.stderr)


def tally_stale_or_corrupt_refused(parent):
    tally_same_length_replacement_refused(parent)
    _, first, _, _ = wrapper(parent, "server")
    prior = {p: p.read_bytes() for p in first.rglob("*") if p.is_file()}
    assert first / "tally.json" in prior
    for defect in ("sibling", "role", "stale", "corrupt", "empty", "omitted",
                   "unknown", "bad-type", "missing", "replace", "stale-record",
                   "future-record", "moved-start"):
        role = "server" if defect == "replace" else "client"
        code, attempt, status, output = wrapper(parent, role, defect, full=defect == "missing")
        assert code and status["suite"] == status["log"] == 0 and status["tally"], output
        assert first != attempt and not (attempt / "tally.json").exists()
        assert "baseline" not in output and role in output
        if defect in {"stale-record", "future-record"}:
            assert "client/tools_call stale or future check at occurrence 1" in output
        if defect == "moved-start":
            assert "selection or adapter changed" in output
        if defect == "replace":
            assert f"missing={{'{SINGLE}': 1}}" in output and f"extra={{'{DOUBLE}': 1}}" in output
        assert {p: p.read_bytes() for p in first.rglob("*") if p.is_file()} == prior


def live_exit_code(attempts):
    """Check the wrapper's accounting without masking an actual failure."""
    first_failure = 0
    seen = False
    for code, attempt, status, output in attempts:
        seen = True
        print(attempt, status, flush=True)
        assert status["log"] == status["adapter_exited"] == 0
        report = load_report(attempt / "tally.json")
        failed = report["counts"].get("FAILURE", 0)
        assert bool(code) == bool(status["suite"] or failed), output
        assert status["tally"] == 0 and bool(status["unexpected_failure"]) == bool(failed)
        first_failure = first_failure or code
    assert seen, "no conformance attempts ran"
    return first_failure


def tally_wrapper_propagates_failure(parent):
    valid_reports = []
    for role in ("server", "client"):
        for defect, expected in [("log", 19), ("suite", 23), ("corrupt", 1), ("failure", 1)]:
            code, attempt, status, output = wrapper(parent, role, defect)
            assert code == expected, output
            assert status["suite"] == (23 if defect == "suite" else 0)
            assert status["log"] == (19 if defect == "log" else 0)
            assert status["tally"] == int(defect == "corrupt")
            assert status["unexpected_failure"] == int(defect == "failure")
            if defect == "failure":
                assert f"for the {role} role" in output and "FAILURE=1" in output
            if defect == "corrupt":
                assert not (attempt / "tally.json").exists()
            if defect in ("suite", "failure"):
                valid_reports.append((code, attempt, status, output))
    success = wrapper(parent, "client")
    assert live_exit_code([success]) == 0
    assert live_exit_code([*valid_reports, success]) == 23
    assert live_exit_code([success, *reversed(valid_reports)]) == 1
    code, attempt, status, output = wrapper(parent, "server", "defer-term")
    assert code == 0 and not any(status.values()), output
    assert (attempt / "adapter.log").read_text(encoding="utf-8") == "deferred shutdown\n"


def verify_selection(suite_js):
    if subject.sha256(suite_js) != subject.SUITE_SHA256:
        raise ValueError("expected the pinned suite")
    for role in ("server", "client"):
        listed = subprocess.run(["node", str(suite_js), "list", "--spec-version", "2026-07-28",
                                 "--" + role], text=True, capture_output=True, timeout=20, check=True)
        names = re.findall(r"^  - (\S+)", listed.stdout, flags=re.MULTILINE)
        assert sorted(names) == sorted(subject.inventory(role, "all", ""))
        print(f"{role} inventory matches {len(names)} pinned scenarios")
    unfiltered = subprocess.run(["node", str(suite_js), "list", "--server"],
                                text=True, capture_output=True, timeout=20, check=True)
    all_server_names = re.findall(r"^  - (\S+)", unfiltered.stdout, flags=re.MULTILINE)
    accounted = (
        set(subject.server_checks())
        | set(subject.UNRUN_2025_ONLY_SERVER_SCENARIOS)
        | set(subject.UNRUN_EXTENSION_SERVER_SCENARIOS)
    )
    assert sorted(all_server_names) == sorted(accounted), (
        set(all_server_names) ^ accounted
    )
    print(f"all {len(all_server_names)} server scenarios in pinned suite accounted for "
          f"(40 2026-07-28 + 11 2025-only + 10 extension)")
    for version, info in subject.UNSUPPORTED_SERVER_REVISIONS.items():
        listed = subprocess.run(["node", str(suite_js), "list", "--spec-version", version,
                                 "--server"], text=True, capture_output=True, timeout=20, check=True)
        names = re.findall(r"^  - (\S+)", listed.stdout, flags=re.MULTILINE)
        assert len(names) == info["suite_server_scenarios"], (version, len(names), info)
    unfiltered_client = subprocess.run(["node", str(suite_js), "list", "--client"],
                                       text=True, capture_output=True, timeout=20, check=True)
    all_client_names = re.findall(r"^  - (\S+)", unfiltered_client.stdout, flags=re.MULTILINE)
    accounted_client = (
        set(subject.client_checks(spec=subject.SPEC, oauth_profile="inactive"))
        | set(subject.UNRUN_2025_ONLY_CLIENT_SCENARIOS)
        | set(subject.UNRUN_EXTENSION_CLIENT_SCENARIOS)
    )
    assert sorted(all_client_names) == sorted(accounted_client), (
        set(all_client_names) ^ accounted_client
    )
    print(f"all {len(all_client_names)} client scenarios in pinned suite accounted for "
          f"(32 2026-07-28 + 5 2025-only + 6 extension)")
    for version, info in subject.UNSUPPORTED_CLIENT_REVISIONS.items():
        listed = subprocess.run(["node", str(suite_js), "list", "--spec-version", version,
                                 "--client"], text=True, capture_output=True, timeout=20, check=True)
        names = re.findall(r"^  - (\S+)", listed.stdout, flags=re.MULTILINE)
        assert len(names) == info["suite_client_scenarios"], (version, len(names), info)
    legacy_probe = subprocess.run(["node", str(suite_js), "list", "--spec-version", "2024-11-05",
                                   "--server"], text=True, capture_output=True, timeout=20, check=False)
    assert legacy_probe.returncode != 0, "expected pinned suite to reject 2024-11-05"


def main():
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    executable = Path(sys.argv[0]).name
    if executable == "npx":
        return planted_suite()
    if executable == "tee":
        status = subprocess.run(["/usr/bin/tee", *sys.argv[1:]], timeout=30, check=False).returncode
        return 19 if os.environ["PLANTED_DEFECT"] == "log" else status
    if executable == "adapter":
        if os.environ.get("PLANTED_DEFECT") == "defer-term":
            signal.signal(signal.SIGTERM, lambda *_: print("deferred shutdown", flush=True))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", int(sys.argv[1].split(":")[1])))
            listener.listen()
            if os.environ.get("PLANTED_DEFECT") == "defer-term":
                listener.settimeout(12)
            while True:
                listener.accept()[0].close()
    controls = {f.__name__: f for f in (tally_fresh_both_roles,
                                        tally_non_success_explanations_and_spec_refusals,
                                        tally_client_oauth_lanes_and_negative_controls,
                                        tally_stale_or_corrupt_refused,
                                        tally_wrapper_propagates_failure)}
    parent = Path(tempfile.mkdtemp(prefix="fastmcp-tally-control-"))
    print(f"retained attempts {parent}", flush=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path, nargs=2, metavar=("ADAPTER_DIR", "SUITE_JS"))
    parser.add_argument("--inventory", type=Path, metavar="SUITE_JS")
    parser.add_argument("controls", nargs="*")
    args = parser.parse_args()
    if args.inventory:
        verify_selection(args.inventory.resolve(strict=True))
        if not args.live and not args.controls:
            return 0
    if args.live:
        # Independent verification uses the two matching DSR-built executables.
        directory, suite_js = (p.resolve(strict=True) for p in args.live)
        if args.controls or not directory.is_dir():
            parser.error("live verification requires both adapters and the pinned suite")
        verify_selection(suite_js)
        adapters = {role: directory / f"conformance_{role}" for role in ("server", "client")}
        for binary in adapters.values():
            if not binary.is_file() or binary.is_symlink() or not os.access(binary, os.X_OK):
                parser.error(f"missing regular executable {binary}")
        return live_exit_code(
            wrapper(parent, role, full=full, live=binary, suite_js=suite_js)
            for role, binary in adapters.items() for full in (True, False)
        )
    (parent / "bin").mkdir()
    for entry in ("npx", "tee", "adapter"):
        (parent / "bin" / entry).symlink_to(SCRIPT)
    for name in args.controls or controls:
        controls[name](parent)
        print(f"passed planted control {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
