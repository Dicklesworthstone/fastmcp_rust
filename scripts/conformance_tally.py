"""Check the pinned MCP suite's occurrence inventory for one private attempt."""

import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time


PIN = "@modelcontextprotocol/conformance@0.2.0-alpha.10"
SPEC = "2026-07-28"
SUITE_SHA256 = "5e06bcdc0a80da1cafd48d0ef2a7307b44fe39cc3ff2a70a0ebe11f31b2e3e6f"
STATUSES = {"SUCCESS", "FAILURE", "WARNING", "INFO", "SKIPPED"}
STAMP = r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z"


def prefixed(prefix, suffixes):
    return [prefix + suffix for suffix in suffixes.split()]


# From the scenario definitions in the pinned alpha.10 dist/index.js.
# These are check IDs on the complete adapter paths, never expected outcomes.
# A failure that short-circuits a scenario leaves incomplete measurements.
def server_checks():
    checks = {name: [name] for name in """
        completion-complete tools-list tools-call-simple-text tools-call-image
        tools-call-audio tools-call-embedded-resource tools-call-mixed-content
        tools-call-error tools-call-with-progress resources-list resources-read-text
        resources-read-binary resources-templates-read prompts-list prompts-get-simple
        prompts-get-with-args prompts-get-embedded-resource prompts-get-with-image
    """.split()}
    checks["tools-list"].append("tools-name-format")
    checks["server-stateless"] = prefixed("sep-2575-", """
        request-meta-invalid-missing-meta http-server-meta-invalid-400
        request-meta-invalid-missing-protocol-version http-server-meta-invalid-400
        request-meta-invalid-missing-client-capabilities http-server-meta-invalid-400
        request-meta-client-info-optional server-implements-discover
        server-identifies-in-result-meta server-declares-prompts-in-discover
        discover-capabilities-match-handlers server-unsupported-version-error
        http-server-unsupported-version-400 http-server-header-mismatch-400
        server-rejects-undeclared-capability missing-capability-http-400
        http-server-method-not-found-404-initialize http-server-method-not-found-404-ping
        http-server-method-not-found-404-logging-setlevel
        http-server-method-not-found-404-resources-subscribe
        http-server-method-not-found-404-resources-unsubscribe
        http-server-method-not-found-404 http-server-no-independent-requests-on-stream
        server-no-log-without-loglevel server-sends-subscription-ack
        server-tags-subscription-id server-honors-notification-filter
        server-sends-prompts-list-changed-on-subscription
        server-sends-tools-list-changed-on-subscription http-server-error-jsonrpc-id
    """)
    checks["json-schema-2020-12"] = (
        prefixed("json-schema-2020-12-", "tool-found $schema $defs additionalProperties")
        + prefixed("sep-2106-", "composition-keywords-preserved conditional-keywords-preserved anchor-keyword-preserved")
    )
    checks["server-sse-multiple-streams"] = ["server-accepts-multiple-post-streams", "server-sse-streams-functional"]
    checks["sep-2164-resource-not-found"] = prefixed("sep-2164-", "no-empty-contents error-code data-uri")
    checks["dns-rebinding-protection"] = ["localhost-host-rebinding-rejected", "localhost-host-valid-accepted"]
    checks["caching"] = prefixed("sep-2549-", """
        tools-list-caching-hints prompts-list-caching-hints resources-list-caching-hints
        resources-templates-list-caching-hints resources-read-caching-hints ttl-non-negative cache-scope-valid
    """)
    # Five invalid standard headers each exercise HTTP and JSON-RPC rejection.
    checks["http-header-validation"] = (
        prefixed("sep-2243-server-", "reject-invalid-headers reject-error-code") * 5
        + ["sep-2243-server-accepts-whitespace-header-value"]
        + ["sep-2243-header-name-case-insensitive"] * 2
    )
    checks["http-custom-header-server-validation"] = prefixed("sep-2243-server-", """
        decode-base64 reject-invalid-param-chars reject-param-mismatch
        reject-invalid-param-chars reject-param-mismatch validate-param-match
        validate-param-match validate-param-match reject-param-mismatch
    """)
    for name, stem in {
        "basic-elicitation": "elicitation", "basic-sampling": "sampling",
        "basic-list-roots": "list-roots", "request-state": "request-state",
        "multiple-input-requests": "multiple-inputs", "non-tool-request": "non-tool",
    }.items():
        checks["input-required-result-" + name] = prefixed(f"sep-2322-{stem}-", "incomplete complete")
    for name, suffixes in {
        "multi-round": "multi-round-r1 multi-round-r2 multi-round-r3",
        "missing-input-response": "missing-response-rerequests",
        "result-type": "result-type-included",
        "unsupported-methods": "not-on-unsupported-requests",
        "tampered-state": "reject-tampered-state",
        "capability-check": "respect-client-capabilities",
        "ignore-extra-params": "ignore-unexpected-params",
        "validate-input": "validate-input-responses error-on-protocol-error",
    }.items():
        checks["input-required-result-" + name] = prefixed("sep-2322-", suffixes)
    return checks


def client_checks():
    checks = {
        "tools_call": ["tool-add-numbers"],
        "request-metadata": prefixed("sep-2575-", """
            http-client-sends-version-header client-populates-meta client-sends-client-info
            http-version-header-matches-meta client-declares-roots-capability
            client-declares-sampling-capability client-declares-elicitation-capability
            client-retry-supported-version
        """),
        "sep-2322-client-request-state": prefixed("sep-2322-", """
            client-request-state-echoed client-jsonrpc-id-different client-no-state-omitted
            client-parallel-isolation default-result-type-complete
        """),
        "json-schema-ref-no-deref": ["sep-2106-no-network-ref-deref"],
        # Eight methods (including two legacy skips) and three names.
        "http-standard-headers": ["sep-2243-client-includes-standard-headers"] * 11,
        "http-invalid-tool-headers": (
            ["sep-2243-client-reject-invalid-tool", "sep-2243-x-mcp-header-not-empty"]
            + ["sep-2243-x-mcp-header-primitive-only"] * 3
            + ["sep-2243-x-mcp-header-unique"] * 2
            + ["sep-2243-x-mcp-header-charset"] * 4
        ),
        # The suite calls both supplied tools. Seven unsafe strings, three
        # scalar encodings, four literal mirrors and two forbidden mirrors.
        "http-custom-headers": (
            ["sep-2243-client-supports-custom-headers", "sep-2243-client-omit-null"]
            + ["sep-2243-client-base64-unsafe"] * 7
            + ["sep-2243-client-encode-values"] * 3
            + ["sep-2243-client-mirrors-designated-params"] * 6
        ),
    }
    auth = {
        "basic-cimd": "cimd-client-id-used",
        "scope-from-www-authenticate": "scope-from-www-authenticate",
        "scope-from-scopes-supported": "scope-from-scopes-supported",
        "scope-omitted-when-undefined": "scope-omitted-when-undefined",
        "scope-step-up": "scope-step-up-initial scope-step-up-escalation sep-2350-scope-union-on-reauth",
        "scope-retry-limit": "scope-retry-limit",
        "pre-registration": "pre-registration-auth",
        "resource-mismatch": "resource-mismatch-rejected",
        "offline-access-scope": "sep-2207-client-metadata-grant-types sep-2207-offline-access-requested",
        "offline-access-not-supported": "sep-2207-offline-access-not-requested",
        "authorization-server-migration": "sep-2352-reregister-on-as-change sep-2352-no-reuse-on-as-change sep-2352-no-cross-as-credential-reuse",
        "iss-supported": "sep-2468-client-compare-iss-supported",
        "iss-not-advertised": "sep-2468-client-proceed-no-iss",
        "iss-supported-missing": "sep-2468-client-reject-missing-iss",
        "iss-wrong-issuer": "sep-2468-client-compare-iss-supported",
        "iss-unexpected": "sep-2468-client-compare-iss-unadvertised",
        "iss-normalized": "sep-2468-client-no-normalization",
        "metadata-issuer-mismatch": "sep-2468-client-validate-metadata-issuer",
    }
    for variant in ["default", "var1", "var2", "var3"]:
        prm = "prm-pathbased-requested " if variant in {"default", "var1"} else ""
        auth["metadata-" + variant] = prm + "authorization-server-metadata client-registration authorization-request token-request"
    for method in ["basic", "post", "none"]:
        auth["token-endpoint-auth-" + method] = "token-endpoint-auth-method resource-parameter-in-authorization resource-parameter-in-token"
    # The unconfigured adapter makes one unauthenticated MCP request per
    # scenario. A configured OAuth exchange requires a separate inventory.
    for name, ids in auth.items():
        checks["auth/" + name] = ["incoming-request", "outgoing-response", *ids.split()]
    return checks


def inventory(role, suite, scenario):
    if role == "server":
        all_checks = server_checks()
        pending = {"json-schema-2020-12", "http-header-validation", "http-custom-header-server-validation"}
        draft = {s for s in all_checks if s.startswith("input-required-result-")}
        draft.update(["server-stateless", "sep-2164-resource-not-found", "caching",
                      "http-header-validation", "http-custom-header-server-validation"])
        active = set(all_checks) - draft - pending
        groups = {"core": active, "active": active, "draft": draft, "pending": pending}
    elif role == "client":
        all_checks = client_checks()
        auth = {s for s in all_checks if s.startswith(("auth/metadata-var", "auth/token-endpoint-auth-", "auth/scope-"))}
        auth.update(["auth/metadata-default", "auth/basic-cimd", "auth/pre-registration"])
        core = auth | {"tools_call"}
        groups = {"auth": auth, "core": core, "draft": set(all_checks) - core,
                  "metadata": {s for s in auth if s.startswith("auth/metadata-")},
                  "sep-835": {s for s in auth if s.startswith("auth/scope-")}}
    else:
        raise ValueError("unknown role")
    groups["all"] = set(all_checks)
    selected = {scenario} if scenario else groups.get(suite)
    if not selected or not selected.issubset(all_checks):
        raise ValueError(f"{role} selection has no pinned {SPEC} inventory")
    return {s: all_checks[s] for s in sorted(selected)}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(262144), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest(root, role, suite, scenario, adapter, baseline, pin, spec, suite_js):
    if pin != PIN or spec != SPEC:
        raise ValueError("suite or specification changed without inventory review")
    if suite_js and sha256(Path(suite_js)) != SUITE_SHA256:
        raise ValueError("installed suite differs from pinned inventory")
    repo = Path(__file__).resolve().parent.parent
    revision = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False, timeout=5)
    return {
        "attempt": root.name, "role": role, "suite": suite, "scenario": scenario,
        "pin": pin, "spec": spec, "expected": inventory(role, suite, scenario),
        "installed_suite_sha256": SUITE_SHA256 if suite_js else None,
        "oauth_configured": "FASTMCP_CONFORMANCE_OAUTH" in os.environ,
        "adapter_sha256": sha256(Path(adapter)), "tally_sha256": sha256(Path(__file__)),
        "baseline_sha256": sha256(Path(baseline)) if baseline else None,
        "revision": revision.stdout.strip() or "unknown",
        "host": [platform.system(), platform.machine()],
        "build_target": os.environ.get("FASTMCP_ADAPTER_TARGET", "unknown"),
        "features": os.environ.get("FASTMCP_ADAPTER_FEATURES", "unknown"),
        "toolchain": os.environ.get("FASTMCP_ADAPTER_TOOLCHAIN", "unknown"),
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("non-finite JSON number")


def utc_ms(timestamp, pattern):
    parsed = datetime.datetime.strptime(timestamp, pattern)
    delta = parsed - datetime.datetime(1970, 1, 1)
    return delta // datetime.timedelta(milliseconds=1)


def parse_records(path, role, scenario, started, finished):
    label = f"{role}/{scenario}"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError(f"{label} missing, empty or invalid checks file")
    raw = path.read_bytes()
    try:
        records = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{label} invalid JSON") from error
    if not isinstance(records, list) or not records:
        raise ValueError(f"{label} expected nonempty check array")
    for index, record in enumerate(records, 1):
        if (not isinstance(record, dict)
                or not all(isinstance(record.get(k), str) and record[k].strip()
                           for k in ("id", "name", "description", "status", "timestamp"))
                or not re.fullmatch(r"[A-Za-z0-9_.$-]{1,192}", record["id"])
                or record["status"] not in STATUSES
                or not isinstance(record.get("errorMessage", ""), str)
                or record.get("role", role) != role
                or record.get("scenario", scenario) != scenario):
            raise ValueError(f"{label} malformed check at occurrence {index}")
        try:
            observed = utc_ms(record["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError as error:
            raise ValueError(f"{label} bad timestamp at occurrence {index}") from error
        if not started <= observed <= finished:
            raise ValueError(f"{label} stale or future check at occurrence {index}")
    return records, hashlib.sha256(raw).hexdigest()


def scenario_files(results, role, expected, started, finished):
    # Ya() in the pinned suite prefixes only the server role. Client auth
    # scenarios use a real auth/ subdirectory. Accept no other nesting.
    if results.is_symlink() or not results.is_dir():
        raise ValueError(f"{role} missing results directory")
    directories = []
    for path in sorted(results.iterdir()):
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"{role} unexpected result entry")
        if path.name == "auth" and role == "client":
            children = sorted(path.iterdir())
            if not children:
                raise ValueError("client empty auth partition")
            directories.extend(children)
        else:
            directories.append(path)
    files = {}
    prefix = "server-" if role == "server" else ""
    for path in directories:
        relative = path.relative_to(results).as_posix()
        match = re.fullmatch(rf"{prefix}((?:auth/)?[A-Za-z0-9_-]+)-({STAMP})", relative)
        if path.is_symlink() or not path.is_dir() or not match:
            raise ValueError(f"{role} invalid or wrong-role scenario directory")
        scenario, stamp = match.groups()
        if scenario not in expected or scenario in files:
            raise ValueError(f"{role}/{scenario} unexpected or duplicate scenario")
        created_ms = utc_ms(stamp, "%Y-%m-%dT%H-%M-%S-%fZ")
        if not started <= created_ms <= finished:
            raise ValueError(f"{role}/{scenario} stale or future attempt")
        for entry in path.iterdir():
            if entry.is_symlink() or not entry.is_file():
                raise ValueError(f"{role}/{scenario} unexpected nested output")
        files[scenario] = path / "checks.json"
    missing = sorted(expected.keys() - files.keys())
    if missing:
        raise ValueError(f"{role} missing scenarios {missing}")
    return files


def tally(results, role, expected, started):
    if not expected:
        raise ValueError(f"{role} empty selection")
    counts = collections.Counter()
    groups = collections.defaultdict(collections.Counter)
    observations = []
    digests = {}
    finished = time.time_ns() // 1_000_000
    for scenario, path in scenario_files(results, role, expected, started, finished).items():
        records, digests[scenario] = parse_records(path, role, scenario, started, finished)
        required = collections.Counter(expected[scenario])
        observed = collections.Counter(record["id"] for record in records)
        if required != observed:
            raise ValueError(f"{role}/{scenario} missing={dict(required - observed)} "
                             f"extra={dict(observed - required)}")
        occurrences = collections.Counter()
        group = "auth" if scenario.startswith("auth/") else "non-auth"
        for record in records:
            check, status = record["id"], record["status"]
            occurrences[check] += 1
            counts[status] += 1
            groups[group][status] += 1
            observations.append({"scenario": scenario, "group": group, "id": check,
                                 "occurrence": occurrences[check], "status": status})
    return {"checks_sha256": digests, "counts": counts, "finished_ms": finished,
            "partitions": dict(groups), "observations": observations}


def write_new(path, data):
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, sort_keys=True, indent=2)
        output.write("\n")


def main():
    action, directory, *args = sys.argv[1:]
    root = Path(directory)
    plan = manifest(root, *args)
    path = root / "selection.json"
    if action == "prepare":
        write_new(path, dict(plan, started_ms=time.time_ns() // 1_000_000))
        print(sha256(path))
        return
    if action != "check":
        raise ValueError("unknown action")
    try:
        raw = path.read_bytes()
        selected = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        started = selected.pop("started_ms")
    except (ValueError, AttributeError, KeyError) as error:
        raise ValueError("unreadable selection") from error
    if (type(started) is not int or started <= 0 or selected != plan
            or hashlib.sha256(raw).hexdigest() != os.environ.get("FASTMCP_SELECTION_SHA256")):
        raise ValueError("selection or adapter changed during the attempt")
    role = plan["role"]
    expected = plan["expected"]
    if plan["oauth_configured"] and any(s.startswith("auth/") for s in expected):
        raise ValueError("configured OAuth has no pinned occurrence inventory")
    result = tally(root / "results", role, expected, started)
    write_new(root / "tally.json", dict(plan, started_ms=started, **result))
    print(f"{role} scenarios={len(expected)} checks={len(result['observations'])} "
          + " ".join(f"{k}={v}" for k, v in sorted(result["counts"].items())))
    for group, counts in sorted(result["partitions"].items()):
        print(f"{group} checks={sum(counts.values())} " +
              " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for item in result["observations"]:
        if item["status"] in {"WARNING", "FAILURE"}:
            print("{status} {scenario}:{id} occurrence={occurrence}".format(**item))
    if result["counts"]["FAILURE"]:
        print(f"Review failures for the {role} role before changing any baseline.")
        if not plan["baseline_sha256"]:
            # A valid measurement containing failed checks is distinct from
            # a parser error. The wrapper records each result separately.
            sys.exit(3)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, OverflowError, subprocess.TimeoutExpired) as error:
        detail = str(error) if isinstance(error, ValueError) else type(error).__name__
        sys.exit(f"unverified conformance attempt: {detail}")
