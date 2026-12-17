#!/usr/bin/env bash
#
# Run the official MCP conformance suite against this workspace's adapter.
#
# WHY THIS EXISTS
#
# Plan section 2.6 admits an MCP 2026-07-28 support claim only once the
# official harness passes in server and client modes. That harness is
# `@modelcontextprotocol/conformance`; it owns no server lifecycle and simply
# connects to a URL as an MCP client. `conformance_server` is the server it
# connects to, and this script is the repeatable way to point one at the other.
# Before it existed the measurement was a hand-assembled one-off, so the
# project's only end-to-end measure of its headline claim was run once.
#
# A pass count from this script is NOT an aggregate conformance claim. It is a
# count of named checks at one revision, under one adapter, on one transport.
#
# THE PIN IS LOAD-BEARING
#
# npm's `latest` tag excludes prereleases, so `@latest` resolves to 0.1.16,
# which rejects `--spec-version 2026-07-28` outright. 0.2.0-alpha.10 is also
# the anchor named by upstream `requirements/2026-07-28.yaml`. Do not float it.
#
# THE SUITE DEFAULT HIDES MOST OF THE WORK
#
# `--suite active` runs ~20 scenarios and omits server-stateless, caching,
# header validation and every input-required scenario. This script passes
# `--suite all` deliberately. Narrow it only with intent.
#
# USAGE
#
#   scripts/run_official_conformance.sh [--mode server|client] [--bin PATH]
#                                       [--port N] [--suite NAME]
#                                       [--spec-version VERSION]
#                                       [--oauth-bridge]
#                                       [--oauth-profile cimd-preregistered|cimd-dcr]
#                                       [--baseline PATH] [--scenario NAME]
#                                       [--out PARENT] [--suite-js PATH]
#
# Each invocation creates a private attempt under PARENT. selection.json
# freezes the role and expected check occurrences before the suite runs.
# Only complete attempts get tally.json. Always inspect status.json as well.
# For offline workers --suite-js selects the installed pinned dist/index.js.
#
# --mode server (the default) runs OUR server against the harness: this script
# owns the adapter's lifecycle, binds it, waits for the port and reaps it.
#
# --mode client runs OUR client against the harness. There the suite owns every
# server -- one per scenario, with the URL passed to our binary as its last
# argument -- so nothing of ours is spawned and --port is meaningless. A
# consequence worth knowing: in client mode a stale binary CANNOT hide behind an
# already-running server, which it can in server mode.
#
# Server-mode suites are all, active, core, draft and pending.
# Client-mode suites with a pinned inventory are all, core, auth, metadata,
# draft and sep-835. In client mode the authorization scenarios
# measure whether the ADAPTER supplies an OAuth driver, not whether the library
# conforms, so never quote a client-mode total without splitting auth out.
#
# With no --bin it builds the adapter through cargo (which this repo routes to
# RCH). On a machine whose architecture differs from the build worker's, build
# and run on the worker instead: RCH returns the worker's binary, and running a
# foreign ELF fails with RCH-E327 even though the compile succeeded.
#
# BASELINE GATING
#
# --baseline takes the suite's own `--expected-failures` YAML:
#
#   server:
#     - some-scenario-id
#     - other-scenario:specific-check-id
#
# That gates on the SET of failures rather than a count, so a fixed check and a
# newly broken one cannot cancel out into an unchanged number.

set -u -o pipefail
umask 077

SUITE_PIN='@modelcontextprotocol/conformance@0.2.0-alpha.10'
SPEC_VERSION='2026-07-28'

MODE='server'
BIN=''
PORT=0
SUITE='all'
SUITE_JS=''
BASELINE=''
SCENARIO=''
OUT=''
OAUTH_BRIDGE=0
OAUTH_PROFILE=''

die() { printf '%s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --mode)          MODE="${2:?--mode needs server or client}"; shift 2 ;;
        --bin)           BIN="${2:?--bin needs a path}"; shift 2 ;;
        --port)          PORT="${2:?--port needs a number}"; shift 2 ;;
        --suite)         SUITE="${2:?--suite needs a name}"; shift 2 ;;
        --spec-version)  SPEC_VERSION="${2:?--spec-version needs a revision}"; shift 2 ;;
        --suite-js)      SUITE_JS="${2:?--suite-js needs a path}"; shift 2 ;;
        --oauth-bridge)  OAUTH_BRIDGE=1; shift 1 ;;
        --oauth-profile) OAUTH_PROFILE="${2:?--oauth-profile needs cimd-preregistered or cimd-dcr}"; shift 2 ;;
        --baseline)      BASELINE="${2:?--baseline needs a path}"; shift 2 ;;
        --scenario)      SCENARIO="${2:?--scenario needs a name}"; shift 2 ;;
        --out)           OUT="${2:?--out needs a directory}"; shift 2 ;;
        -h|--help)       sed -n '2,/^set -u -o pipefail$/{ /^#/p; }' "$0"; exit 0 ;;
        *)               die "unknown argument: $1" ;;
    esac
done

case "$MODE" in
    server|client) ;;
    *) die "--mode must be server or client, got: $MODE" ;;
esac

if [ "$OAUTH_BRIDGE" -eq 1 ]; then
    [ "$MODE" = client ] || die '--oauth-bridge is only valid with --mode client'
    OAUTH_PROFILE="${OAUTH_PROFILE:-cimd-preregistered}"
    case "$OAUTH_PROFILE" in
        cimd-preregistered|cimd-dcr) ;;
        *) die "--oauth-profile must be cimd-preregistered or cimd-dcr, got: $OAUTH_PROFILE" ;;
    esac
elif [ -n "$OAUTH_PROFILE" ]; then
    die '--oauth-profile requires --oauth-bridge'
fi

case "$SPEC_VERSION" in
    2026-07-28) ;;
    2024-11-05)
        die "spec version 2024-11-05 is supported by fastmcp-rust (legacy-2024-11-05 feature) but unsupported by $SUITE_PIN; verify with: cargo test --locked -p fastmcp-rust --test server_protocol_qualification"
        ;;
    2025-11-25)
        if [ "$MODE" = server ]; then
            die "spec version $SPEC_VERSION is unsupported by fastmcp-rust (supported server revisions: 2026-07-28, 2024-11-05)"
        fi
        ;;
    2025-03-26|2025-06-18)
        die "spec version $SPEC_VERSION is unsupported by fastmcp-rust (supported server revisions: 2026-07-28, 2024-11-05)"
        ;;
    *)
        die "unsupported or malformed --spec-version: $SPEC_VERSION (pinned official suite target: 2026-07-28; supported server revisions: 2026-07-28, 2024-11-05)"
        ;;
esac

if [ -n "$SUITE_JS" ]; then
    command -v node >/dev/null 2>&1 || die 'node is required for --suite-js'
else
    command -v npx >/dev/null 2>&1 || die 'npx is required to run the official suite'
fi

OUT="${OUT:-${TMPDIR:-/tmp}}"
mkdir -p "$OUT" || die "cannot create $OUT"
OUT="$(mktemp -d "$OUT/fastmcp-conformance.XXXXXXXX")" || die 'cannot create private attempt'
mkdir "$OUT/results" || die 'cannot create suite output'
printf '== artifacts: %s ==\n' "$OUT"
TALLY="$(dirname "$0")/conformance_tally.py"

ADAPTER=""
cleanup_all() {
    [ -n "$ADAPTER" ] || return 0
    if jobs -p | grep -Fxq "$ADAPTER" && kill -TERM "$ADAPTER" 2>/dev/null; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$ADAPTER" 2>/dev/null || break
            sleep 0.2
        done
        # Bash may already have reaped the child. Escalate only for a job
        # still owned by this shell, then collect its exit status either way.
        if jobs -p | grep -Fxq "$ADAPTER"; then
            kill -KILL "$ADAPTER" 2>/dev/null || true
        fi
    fi
    wait "$ADAPTER" 2>/dev/null || true
    ADAPTER=''
}
trap 'cleanup_all' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

attempt_tally() {
    python3 "$TALLY" "$1" "$OUT" "$MODE" "$SUITE" "$SCENARIO" "$BIN" \
        "$BASELINE" "$SUITE_PIN" "$SPEC_VERSION" "$SUITE_JS"
}

# A port of 0 means "pick one that is free right now". The adapter takes an
# explicit host:port, so resolve it here rather than asking the kernel twice.
if [ "$MODE" = server ]; then
    [[ "$PORT" =~ ^(0|[1-9][0-9]{0,4})$ ]] && [ "$PORT" -le 65535 ] || die 'invalid port'
    PORT="$(python3 -c '
import socket,sys
with socket.socket() as sock:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
    print(sock.getsockname()[1])
' "$PORT")" || die 'cannot bind requested port'
fi

TARGET_BIN="conformance_server"
[ "$MODE" = client ] && TARGET_BIN="conformance_client"

if [ -z "$BIN" ]; then
    printf '== building %s ==\n' "$TARGET_BIN"
    rch exec -- cargo build --locked -p fastmcp-rust --features tasks --bin "$TARGET_BIN" \
        || die 'adapter build failed'
    export FASTMCP_ADAPTER_FEATURES=default,tasks
    target_dir="$(cargo metadata --locked --format-version 1 --no-deps \
        | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')" \
        || die 'cannot resolve adapter build directory'
    [[ "$target_dir" = /* ]] || die 'adapter build directory must be absolute'
    BIN="$target_dir/debug/$TARGET_BIN"
fi

[ -f "$BIN" ] && [ -x "$BIN" ] || die "adapter binary is not executable: $BIN"
BIN="$(python3 -c 'import os,sys;print(os.path.abspath(sys.argv[1]))' "$BIN")" || die 'invalid binary'
# alpha.10 splits --command on spaces and invokes a shell. Pass only a
# literal executable path. No user-supplied command text crosses that boundary.
if [ "$MODE" = client ] && [[ ! "$BIN" =~ ^[a-zA-Z0-9_./+-]+$ ]]; then
    die 'the pinned client harness needs a shell-safe adapter path'
fi

BRIDGE=''
if [ "$OAUTH_BRIDGE" -eq 1 ]; then
    BRIDGE="$(python3 -c 'import os,sys;print(os.path.abspath(sys.argv[1]))' "$(dirname "$0")/conformance_oauth_bridge.py")" \
        || die 'invalid OAuth TLS bridge path'
    [ -f "$BRIDGE" ] && [ -x "$BRIDGE" ] || die "OAuth TLS bridge is not executable: $BRIDGE"
    [[ "$BRIDGE" =~ ^[a-zA-Z0-9_./+-]+$ ]] || die 'the pinned client harness needs a shell-safe bridge path'
    python3 "$BRIDGE" --init-tls "$OUT/tls" || die 'cannot initialize ephemeral loopback TLS CA'
    export FASTMCP_BRIDGE_BIN="$BIN"
    export FASTMCP_BRIDGE_TLS_DIR="$OUT/tls"
    export FASTMCP_BRIDGE_PROFILE="$OAUTH_PROFILE"
    export FASTMCP_OAUTH_BRIDGE=1
    export FASTMCP_OAUTH_PROFILE="$OAUTH_PROFILE"
else
    unset FASTMCP_BRIDGE_BIN FASTMCP_BRIDGE_TLS_DIR FASTMCP_BRIDGE_PROFILE FASTMCP_OAUTH_BRIDGE FASTMCP_OAUTH_PROFILE
fi
selection_sha256="$(attempt_tally prepare)" || die 'cannot freeze suite selection'

# CLIENT MODE. The suite owns every server here: it starts one scenario server
# per scenario and runs our binary against it, passing the URL as the last
# argument. So there is no listener of ours to spawn, bind-wait on, or reap --
# which also means --port is meaningless and a stale binary cannot hide behind
# a running server, as it can in server mode.
if [ "$MODE" = client ]; then
    if [ "$OAUTH_BRIDGE" -eq 1 ]; then
        printf '== adapter: %s\n== mode: client (oauth-bridge profile=%s)\n== suite: %s @ %s\n' \
            "$BIN" "$OAUTH_PROFILE" "$SUITE" "$SPEC_VERSION"
        set -- client --command "$BRIDGE"
    else
        printf '== adapter: %s\n== mode: client (oauth-driver=inactive)\n== suite: %s @ %s\n' \
            "$BIN" "$SUITE" "$SPEC_VERSION"
        set -- client --command "$BIN"
    fi
else
    printf '== adapter: %s\n== endpoint: http://127.0.0.1:%s/mcp\n== suite: %s @ %s\n' \
        "$BIN" "$PORT" "$SUITE" "$SPEC_VERSION"

    "$BIN" "127.0.0.1:$PORT" > "$OUT/adapter.log" 2>&1 &
    ADAPTER=$!
    bound=0
    for _ in $(seq 1 120); do
        if ! kill -0 "$ADAPTER" 2>/dev/null; then
            wait "$ADAPTER" 2>/dev/null
            die "adapter exited before binding (status $?)"
        fi
        if python3 -c '
import socket,sys
with socket.socket() as sock:
    sock.settimeout(0.4)
    sys.exit(0 if sock.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)
' "$PORT" 2>/dev/null; then bound=1; break; fi
        sleep 0.25
    done
    if [ "$bound" != 1 ] || ! kill -0 "$ADAPTER" 2>/dev/null; then
        die "adapter never bound port $PORT"
    fi
    printf '== adapter listening (pid %s) ==\n' "$ADAPTER"
    set -- server --url "http://127.0.0.1:$PORT/mcp"
fi
set -- "$@" --spec-version "$SPEC_VERSION" --output-dir "$OUT/results"
if [ -n "$SCENARIO" ]; then
    set -- "$@" --scenario "$SCENARIO"
else
    set -- "$@" --suite "$SUITE"
fi
[ -n "$BASELINE" ] && set -- "$@" --expected-failures "$BASELINE"

# The suite can print authorization fixture data. Keep raw diagnostics
# private and expose only validated, bounded labels and status counts.
run_suite() {
    if [ -n "$SUITE_JS" ]; then
        node "$SUITE_JS" "$@"
    else
        npm_config_user_agent='fastmcp_rust-agent (+https://github.com/Dicklesworthstone/fastmcp_rust)' \
            npx -y "$SUITE_PIN" "$@"
    fi
}
run_suite "$@" 2>&1 | tee "$OUT/suite.log" >/dev/null
statuses=("${PIPESTATUS[@]}")
adapter_status=0
if [ -n "$ADAPTER" ] && ! kill -0 "$ADAPTER" 2>/dev/null; then
    adapter_status=1
fi
cleanup_all
FASTMCP_SELECTION_SHA256="$selection_sha256" attempt_tally check
tally_status=$?
check_failure=0
if [ "$tally_status" = 3 ] && [ -s "$OUT/tally.json" ]; then
    tally_status=0
    check_failure=1
fi
printf '{"suite":%s,"log":%s,"tally":%s,"adapter_exited":%s,"unexpected_failure":%s}\n' \
    "${statuses[0]}" "${statuses[1]}" "$tally_status" "$adapter_status" "$check_failure" \
    > "$OUT/status.json" || die 'cannot record attempt status'
printf 'suite exit status: %s\nlog exit status: %s\ntally exit status: %s\n' \
    "${statuses[0]}" "${statuses[1]}" "$tally_status"
printf 'Results apply only to this %s adapter and selection; %s eligibility is independent of the other mode.\n' "$MODE" "$MODE"
[ "${statuses[0]}" -eq 0 ] || exit "${statuses[0]}"
[ "${statuses[1]}" -eq 0 ] || exit "${statuses[1]}"
[ "$adapter_status" -eq 0 ] || die 'adapter exited before shutdown'
[ "$check_failure" -eq 0 ] || exit 1
exit "$tally_status"
