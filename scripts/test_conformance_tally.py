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


def wrapper(parent, role, defect="", full=False, live=None, suite_js=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("FASTMCP_CONFORMANCE_OAUTH", None)
    if not live:
        env.update(PATH=str(parent / "bin") + os.pathsep + env["PATH"], PLANTED_DEFECT=defect)
    adapter = live or parent / "bin" / "adapter"
    command = ["bash", str(RUNNER), "--bin", str(adapter), "--mode", role,
               "--out", str(parent), "--suite", "all"]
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
            rows = report["observations"]
            if full and role == "server":
                assert len(report["expected"]) == 40
                assert len({(row["scenario"], row["id"]) for row in rows}) == 99
                assert len(rows) - 99 == 16
            elif full:
                assert len(report["expected"]) == 32
                assert sum(report["partitions"]["auth"].values()) == 100
                assert sum(report["partitions"]["non-auth"].values()) == 55
                assert report["counts"]["INFO"] == 25
                assert report["counts"]["WARNING"] == report["counts"]["SKIPPED"] == 1
            elif role == "server":
                assert [o["occurrence"] for o in rows if o["id"] == DOUBLE] == [1, 2]
            else:
                assert [o["id"] for o in rows] == ["tool-add-numbers"]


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
    controls = {f.__name__: f for f in (tally_fresh_both_roles, tally_stale_or_corrupt_refused,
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
