//! E2E tests for connection probes, inspection, and single MCP operations.

#![cfg(unix)]

#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ExitStatus, Stdio};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const CLI_DEADLINE: Duration = Duration::from_secs(120);
const CAPTURE_DRAIN_DEADLINE: Duration = Duration::from_secs(1);
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const PROCESS_CLEANUP_DEADLINE: Duration = Duration::from_secs(2);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PROCESS_TERM_GRACE: Duration = Duration::from_millis(500);
const FORBIDDEN_CONTACT_WORK_CAP: usize = 16;
const FORBIDDEN_CONTACT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const FORBIDDEN_CONTACT_FINAL_QUIET_INTERVAL: Duration = Duration::from_millis(20);
const FORBIDDEN_CONTACT_FINAL_DRAIN_DEADLINE: Duration = Duration::from_millis(250);
const FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE: Duration = Duration::from_millis(2500);
const LOOPBACK_FIXTURE_DEADLINE: Duration = Duration::from_secs(2);
const LOOPBACK_FIXTURE_ACK_DEADLINE: Duration = Duration::from_millis(2500);
const LOOPBACK_FIXTURE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const STATIC_MCP_SERVER_FIXTURE: &str = include_str!("fixtures/static_mcp_server.sh");
const INSPECT_PROTOCOL_WIRE_PREFIX: &str = "FASTMCP_E2E_WIRE ";

const MODERN_INSPECT_FIXTURE: &str = r#"
emit_wire() {
    printf 'FASTMCP_E2E_WIRE %s\n' "$1" >&2
}

is_exact_modern_discovery() {
    printf '%s\n' "$1" | grep -Eq '^\{"jsonrpc":"2\.0","method":"server/discover","params":\{"_meta":\{"io\.modelcontextprotocol/clientCapabilities":\{\},"io\.modelcontextprotocol/clientInfo":\{"name":"[^"]*","version":"[^"]*"\},"io\.modelcontextprotocol/protocolVersion":"2026-07-28"\}\},"id":1\}$' || return 1
}

while IFS= read -r request; do
    emit_wire "$request"
    if ! is_exact_modern_discovery "$request"; then
        printf 'FASTMCP_E2E_REJECT modern-discovery\n' >&2
        exit 1
    fi
    printf 'FASTMCP_E2E_RESPONSE modern-discovery\n' >&2
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"completions":{},"extensions":{"io.example/inspect":{"enabled":true}}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-inspect-server","version":"1.0.0"}},"ttlMs":0,"cacheScope":"private"}}'
done
printf 'FASTMCP_E2E_EOF\n' >&2
"#;

const MODERN_NO_CATALOGS_TEST_FIXTURE: &str = r#"
emit_wire() {
    printf 'FASTMCP_E2E_WIRE %s\n' "$1" >&2
}

request_id() {
    id=${1##*\"id\":}
    id=${id%\}}
    case "$id" in
        '' | *[!0-9]*) return 1 ;;
    esac
    printf '%s' "$id"
}

state=discover
while IFS= read -r request; do
    emit_wire "$request"
    id=$(request_id "$request") || exit 1
    case "$state:$request" in
        discover:*'"method":"server/discover"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"no-catalogs","version":"1"}},"ttlMs":0,"cacheScope":"private"}}\n' "$id"
            state=ping
            ;;
        ping:*'"method":"server/discover"'*)
            # The modern liveness probe: MCP 2026-07-28 removed `ping`.
            printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"no-catalogs","version":"1"}},"ttlMs":0,"cacheScope":"private"}}\n' "$id"
            state=done
            ;;
        *) exit 1 ;;
    esac
done
[ "$state" = done ]
"#;

const LEGACY_FALLBACK_INSPECT_FIXTURE: &str = r#"
emit_wire() {
    printf 'FASTMCP_E2E_WIRE %s\n' "$1" >&2
}

require_no_final_metadata() {
    case "$1" in
        *'io.modelcontextprotocol/protocolVersion'*|*'io.modelcontextprotocol/clientCapabilities'*|*'io.modelcontextprotocol/clientInfo'*|*'io.modelcontextprotocol/serverInfo'*|*'io.modelcontextprotocol/subscriptionId'*)
            return 1
            ;;
    esac
}

is_exact_modern_discovery() {
    printf '%s\n' "$1" | grep -Eq '^\{"jsonrpc":"2\.0","method":"server/discover","params":\{"_meta":\{"io\.modelcontextprotocol/clientCapabilities":\{\},"io\.modelcontextprotocol/clientInfo":\{"name":"[^"]*","version":"[^"]*"\},"io\.modelcontextprotocol/protocolVersion":"2026-07-28"\}\},"id":1\}$' || return 1
}

is_exact_legacy_initialize() {
    printf '%s\n' "$1" | grep -Eq '^\{"jsonrpc":"2\.0","method":"initialize","params":\{"capabilities":\{\},"clientInfo":\{"name":"[^"]*","version":"[^"]*"\},"protocolVersion":"2024-11-05"\},"id":[0-9]+\}$' || return 1
    require_no_final_metadata "$1"
}

is_exact_legacy_initialized_notification() {
    [ "$1" = '{"jsonrpc":"2.0","method":"notifications/initialized"}' ] || return 1
    require_no_final_metadata "$1"
}

is_exact_legacy_operating_request() {
    printf '%s\n' "$1" | grep -Eq '^\{"jsonrpc":"2\.0","method":"(tools/list|resources/list|resources/templates/list|prompts/list)","params":\{\},"id":[0-9]+\}$' || return 1
    require_no_final_metadata "$1"
}

respond() {
    printf 'FASTMCP_E2E_RESPONSE id=%s result=%s\n' "$request_id" "$1" >&2
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$request_id" "$1"
}

respond_method_not_found() {
    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$request_id"
}

require_request_id() {
    request_id=${1##*\"id\":}
    request_id=${request_id%\}}
    case "$request_id" in
        '' | *[!0-9]*) return 1 ;;
    esac
}

state=awaiting_initialize
while IFS= read -r request; do
    emit_wire "$request"

    case "$state" in
        awaiting_initialize)
            require_request_id "$request" || exit 1
            case "$request" in
                *'"method":"server/discover"'*)
                    is_exact_modern_discovery "$request" || exit 1
                    respond_method_not_found
                    exit 0
                    ;;
                *'"method":"initialize"'*)
                    is_exact_legacy_initialize "$request" || exit 1
                    respond '{"protocolVersion":"2024-11-05","capabilities":{"tools":{},"resources":{},"prompts":{}},"serverInfo":{"name":"legacy-inspect-server","version":"1.0.0"}}'
                    state=awaiting_initialized_notification
                    ;;
                *) exit 1 ;;
            esac
            ;;
        awaiting_initialized_notification)
            is_exact_legacy_initialized_notification "$request" || exit 1
            state=operating
            ;;
        operating)
            require_request_id "$request" || exit 1
            is_exact_legacy_operating_request "$request" || exit 1
            case "$request" in
                *'"method":"tools/list"'*)
                    respond '{"tools":[]}'
                    ;;
                *'"method":"resources/list"'*)
                    respond '{"resources":[]}'
                    ;;
                *'"method":"resources/templates/list"'*)
                    respond '{"resourceTemplates":[]}'
                    ;;
                *'"method":"prompts/list"'*)
                    respond '{"prompts":[]}'
                    ;;
                *) exit 1 ;;
            esac
            ;;
        *) exit 1 ;;
    esac
done
printf 'FASTMCP_E2E_EOF\n' >&2
"#;

const LEGACY_PLANTED_INITIALIZE_REQUEST: &str = r#"{"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"},"protocolVersion":"2024-11-05"},"id":1}"#;
const LEGACY_PLANTED_REPEATED_INITIALIZE_REQUEST: &str = r#"{"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"},"protocolVersion":"2024-11-05"},"id":2}"#;
const LEGACY_PLANTED_INITIALIZED_NOTIFICATION: &str =
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LEGACY_PLANTED_TOOLS_LIST_REQUEST: &str =
    r#"{"jsonrpc":"2.0","method":"tools/list","params":{},"id":2}"#;

#[cfg(feature = "legacy-2024-11-05")]
const UNAUTHORIZED_DISCOVERY_REJECTION_INSPECT_FIXTURE: &str = r#"
emit_wire() {
    printf 'FASTMCP_E2E_WIRE %s\n' "$1" >&2
}

is_exact_modern_discovery() {
    printf '%s\n' "$1" | grep -Eq '^\{"jsonrpc":"2\.0","method":"server/discover","params":\{"_meta":\{"io\.modelcontextprotocol/clientCapabilities":\{\},"io\.modelcontextprotocol/clientInfo":\{"name":"[^"]*","version":"[^"]*"\},"io\.modelcontextprotocol/protocolVersion":"2026-07-28"\}\},"id":1\}$' || return 1
}

while IFS= read -r request; do
    emit_wire "$request"
    is_exact_modern_discovery "$request" || exit 1
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"final discovery rejected"}}'
    exit 0
done
"#;

fn fastmcp_bin() -> String {
    env!("CARGO_BIN_EXE_fastmcp").to_string()
}

fn stdout_str(output: &Output) -> String {
    std::str::from_utf8(&output.stdout)
        .expect("fastmcp test stdout must be valid UTF-8")
        .to_owned()
}

fn stderr_str(output: &Output) -> String {
    std::str::from_utf8(&output.stderr)
        .expect("fastmcp test stderr must be valid UTF-8")
        .to_owned()
}

fn observed_protocol_wire(output: &Output) -> Vec<serde_json::Value> {
    stderr_str(output)
        .lines()
        .filter_map(|line| line.strip_prefix(INSPECT_PROTOCOL_WIRE_PREFIX))
        .map(|request| {
            serde_json::from_str(request)
                .unwrap_or_else(|error| panic!("fixture must record valid JSON-RPC wire: {error}"))
        })
        .collect()
}

fn request_method(request: &serde_json::Value) -> &str {
    request
        .get("method")
        .and_then(serde_json::Value::as_str)
        .expect("recorded wire message must have a method")
}

fn assert_no_final_metadata(request: &serde_json::Value) {
    let encoded = serde_json::to_string(request).expect("recorded wire must serialize");
    for final_metadata_key in [
        "io.modelcontextprotocol/protocolVersion",
        "io.modelcontextprotocol/clientCapabilities",
        "io.modelcontextprotocol/clientInfo",
        "io.modelcontextprotocol/serverInfo",
        "io.modelcontextprotocol/subscriptionId",
    ] {
        assert!(
            !encoded.contains(final_metadata_key),
            "legacy wire must not carry {final_metadata_key}"
        );
    }
}

fn assert_exact_modern_discovery_request(request: &serde_json::Value) {
    assert_eq!(
        request
            .as_object()
            .expect("modern discovery must be a JSON object")
            .len(),
        4,
        "modern discovery must contain only JSON-RPC envelope fields"
    );
    assert_eq!(request["jsonrpc"], "2.0");
    assert_eq!(request_method(request), "server/discover");
    assert_eq!(request["id"], 1);
    let params = request["params"]
        .as_object()
        .expect("modern discovery must carry object params");
    assert_eq!(
        params.len(),
        1,
        "modern discovery params must contain only _meta"
    );
    let metadata = params["_meta"]
        .as_object()
        .expect("modern discovery must carry request metadata");
    assert_eq!(
        metadata.len(),
        3,
        "modern discovery metadata must contain only final protocol fields"
    );
    assert_eq!(
        metadata["io.modelcontextprotocol/protocolVersion"],
        "2026-07-28"
    );
    assert!(
        metadata
            .get("io.modelcontextprotocol/clientCapabilities")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|capabilities| capabilities.is_empty()),
        "modern discovery must carry exactly the empty final client capabilities object"
    );
    let client_info = metadata
        .get("io.modelcontextprotocol/clientInfo")
        .and_then(serde_json::Value::as_object)
        .expect("modern discovery must carry final client info object");
    assert_eq!(
        client_info.len(),
        2,
        "modern discovery client info must contain only name and version"
    );
    assert!(
        client_info
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "modern discovery client info name must be a string"
    );
    assert!(
        client_info
            .get("version")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "modern discovery client info version must be a string"
    );
}

fn assert_exact_legacy_initialize_request(request: &serde_json::Value) {
    assert_eq!(
        request
            .as_object()
            .expect("legacy initialize must be a JSON object")
            .len(),
        4,
        "legacy initialize must contain only JSON-RPC envelope fields"
    );
    assert_eq!(request["jsonrpc"], "2.0");
    assert_eq!(request_method(request), "initialize");
    assert!(
        request.get("id").is_some_and(serde_json::Value::is_number),
        "legacy initialize must carry a numeric JSON-RPC request ID"
    );
    let params = request["params"]
        .as_object()
        .expect("legacy initialize must carry params");
    assert_eq!(
        params.len(),
        3,
        "legacy initialize must contain exactly its three legacy fields"
    );
    assert_eq!(
        params
            .get("protocolVersion")
            .and_then(serde_json::Value::as_str),
        Some("2024-11-05"),
        "legacy initialize must carry the exact protocol version string"
    );
    assert!(
        params
            .get("capabilities")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|capabilities| capabilities.is_empty()),
        "legacy initialize must carry exactly the empty legacy capabilities object"
    );
    let client_info = params
        .get("clientInfo")
        .and_then(serde_json::Value::as_object)
        .expect("legacy initialize clientInfo must be an object");
    assert_eq!(
        client_info.len(),
        2,
        "legacy clientInfo must contain only name and version"
    );
    assert!(
        client_info
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "legacy clientInfo.name must be a string"
    );
    assert!(
        client_info
            .get("version")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "legacy clientInfo.version must be a string"
    );
    assert!(
        !params.contains_key("_meta"),
        "legacy initialize must not carry final metadata"
    );
    assert_no_final_metadata(request);
}

fn assert_exact_legacy_initialized_notification_request(request: &serde_json::Value) {
    assert_eq!(
        request
            .as_object()
            .expect("legacy initialized notification must be a JSON object")
            .len(),
        2,
        "legacy initialized notification must contain only JSON-RPC envelope fields"
    );
    assert_eq!(request["jsonrpc"], "2.0");
    assert_eq!(request_method(request), "notifications/initialized");
    assert!(
        request.get("id").is_none(),
        "legacy initialized notification must not have an ID"
    );
    assert!(
        request.get("params").is_none(),
        "legacy initialized notification must not have params"
    );
    assert_no_final_metadata(request);
}

fn assert_exact_legacy_operating_request(request: &serde_json::Value) {
    assert_eq!(
        request
            .as_object()
            .expect("legacy operating request must be a JSON object")
            .len(),
        4,
        "legacy operating request must contain only JSON-RPC envelope fields"
    );
    assert_eq!(request["jsonrpc"], "2.0");
    assert!(
        matches!(
            request_method(request),
            "tools/list" | "resources/list" | "resources/templates/list" | "prompts/list"
        ),
        "legacy inspect must issue only operating list requests after initialization"
    );
    assert!(
        request.get("id").is_some_and(serde_json::Value::is_number),
        "legacy operating request must carry a numeric JSON-RPC request ID"
    );
    assert!(
        request
            .get("params")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|params| params.is_empty()),
        "legacy operating request must carry exactly an empty params object"
    );
    assert_no_final_metadata(request);
}

fn assert_no_legacy_initialize(wire: &[serde_json::Value]) {
    assert!(
        wire.iter()
            .all(|request| request_method(request) != "initialize"),
        "a failed modern negotiation must not send a legacy initialize request"
    );
}

fn assert_modern_negotiation_wire(wire: &[serde_json::Value]) {
    assert_eq!(
        wire.len(),
        1,
        "modern inspect must send exactly one discovery request"
    );
    assert_exact_modern_discovery_request(&wire[0]);
}

#[cfg(feature = "legacy-2024-11-05")]
fn assert_legacy_lifecycle_wire(wire: &[serde_json::Value]) {
    assert_eq!(
        wire.iter().map(request_method).collect::<Vec<_>>(),
        vec![
            "initialize",
            "notifications/initialized",
            "tools/list",
            "resources/list",
            "resources/templates/list",
            "prompts/list",
        ],
        "legacy inspect must run initialize, notification, then its operating requests exactly once"
    );
    assert_exact_legacy_initialize_request(&wire[0]);
    assert_exact_legacy_initialized_notification_request(&wire[1]);
    for request in &wire[2..] {
        assert_exact_legacy_operating_request(request);
    }
}

#[cfg(feature = "legacy-2024-11-05")]
fn assert_legacy_negotiation_wire(wire: &[serde_json::Value]) {
    assert_legacy_lifecycle_wire(wire);
}

#[cfg(feature = "legacy-2024-11-05")]
fn assert_auto_legacy_fallback_wire(wire: &[serde_json::Value]) {
    assert_eq!(
        request_method(
            wire.first()
                .expect("Auto fallback must record a modern discovery request"),
        ),
        "server/discover"
    );
    assert_exact_modern_discovery_request(&wire[0]);
    assert_legacy_lifecycle_wire(&wire[1..]);
}

#[derive(Debug)]
struct DeadlineExceeded {
    timeout: Duration,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    cleanup_error: Option<String>,
}

struct ProcessGroupGuard {
    child: Option<Child>,
    process_group_id: u32,
    owns_process_group: bool,
    armed: bool,
}

impl ProcessGroupGuard {
    fn spawn(command: &mut Command) -> Self {
        command.process_group(0);
        let child = command.spawn().expect("spawn command");
        let process_group_id = child.id();
        Self {
            child: Some(child),
            process_group_id,
            owns_process_group: true,
            armed: true,
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("process guard is disarmed")
    }

    fn wait_until(&mut self, timeout: Duration) -> Result<ExitStatus, DeadlineExceeded> {
        let started = Instant::now();
        loop {
            match self.child_is_zombie("failed to inspect child process") {
                Ok(true) => {
                    return Ok(self
                        .kill_and_reap()
                        .unwrap_or_else(|error| {
                            panic!("failed to clean up command descendants after exit: {error}")
                        })
                        .expect("observed zombie child must yield an exit status"));
                }
                Ok(false) => {}
                Err(error) => {
                    self.owns_process_group = false;
                    self.armed = false;
                    panic!("{error}; guard disarmed without signaling");
                }
            }

            if started.elapsed() >= timeout {
                return Err(DeadlineExceeded {
                    timeout,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    cleanup_error: self.kill_and_reap().err(),
                });
            }
            std::thread::sleep(PROCESS_POLL_INTERVAL);
        }
    }

    fn signal_group(&self, signal: &str) -> Result<(), String> {
        let target = format!("-{}", self.process_group_id);
        let status = Command::new("/bin/kill")
            .args([signal, "--", &target])
            .status()
            .map_err(|error| format!("failed to execute /bin/kill: {error}"))?;
        if status.success() || !process_group_has_live_member(self.process_group_id)? {
            return Ok(());
        }
        Err(format!(
            "/bin/kill {signal} -- {target} exited with {status}"
        ))
    }

    fn child_is_zombie(&self, context: &str) -> Result<bool, String> {
        process_is_zombie(self.child.as_ref().expect("process guard is disarmed").id())
            .map_err(|error| format!("{context}: {error}"))
    }

    fn wait_for_cleanup_state(&mut self, deadline: Instant) -> Result<(bool, bool), String> {
        loop {
            let child_exited = self.child_is_zombie("failed to inspect exact child")?;
            let group_live =
                self.owns_process_group && process_group_has_live_member(self.process_group_id)?;
            if (child_exited && !group_live) || Instant::now() >= deadline {
                return Ok((child_exited, group_live));
            }
            std::thread::sleep(PROCESS_POLL_INTERVAL);
        }
    }

    fn kill_and_reap(&mut self) -> Result<Option<ExitStatus>, String> {
        if !self.armed {
            return Ok(None);
        }

        let deadline = Instant::now()
            .checked_add(PROCESS_CLEANUP_DEADLINE)
            .unwrap_or_else(Instant::now);
        let mut errors = Vec::new();
        let mut direct_kill_error = None;
        let mut child_exited = match self.child_is_zombie("failed to inspect exact child") {
            Ok(exited) => exited,
            Err(error) => {
                self.owns_process_group = false;
                self.armed = false;
                return Err(format!("{error}; guard disarmed without signaling"));
            }
        };
        // Do not reap the process-group leader before group cleanup. Its live
        // or zombie PID pins the PGID until all TERM/KILL decisions are over.
        let mut group_live = match process_group_has_live_member(self.process_group_id) {
            Ok(live) => live,
            Err(error) => {
                self.owns_process_group = false;
                self.armed = false;
                return Err(format!(
                    "failed to inspect owned process group; guard disarmed without signaling: {error}"
                ));
            }
        };

        if group_live {
            if let Err(error) = self.signal_group("-TERM") {
                self.owns_process_group = false;
                self.armed = false;
                return Err(format!("{error}; guard disarmed without further signaling"));
            } else {
                let term_deadline = deadline.min(
                    Instant::now()
                        .checked_add(PROCESS_TERM_GRACE)
                        .unwrap_or(deadline),
                );
                match self.wait_for_cleanup_state(term_deadline) {
                    Ok((exited, live)) => {
                        child_exited = exited;
                        group_live = live;
                    }
                    Err(error) => {
                        self.owns_process_group = false;
                        self.armed = false;
                        return Err(format!("{error}; guard disarmed without further signaling"));
                    }
                }
                if group_live {
                    if let Err(error) = self.signal_group("-KILL") {
                        self.owns_process_group = false;
                        self.armed = false;
                        return Err(format!("{error}; guard disarmed without further signaling"));
                    }
                }
            }
        }

        if !child_exited {
            match self.child_is_zombie("failed to inspect exact child before direct kill") {
                Ok(true) => {}
                Ok(false) => {
                    direct_kill_error = self.child_mut().kill().err();
                }
                Err(error) => {
                    self.owns_process_group = false;
                    self.armed = false;
                    return Err(format!("{error}; guard disarmed without direct signaling"));
                }
            }
        }

        match self.wait_for_cleanup_state(deadline) {
            Ok((exited, live)) => {
                child_exited = exited;
                group_live = live;
            }
            Err(error) => {
                self.owns_process_group = false;
                self.armed = false;
                return Err(format!("{error}; guard disarmed without further signaling"));
            }
        }
        if !child_exited {
            if let Some(error) = direct_kill_error {
                errors.push(format!("failed to kill exact child: {error}"));
            }
            errors.push(format!(
                "exact child did not exit within {PROCESS_CLEANUP_DEADLINE:?}"
            ));
        }
        if group_live {
            errors.push(format!(
                "owned process group {} still has live members after {PROCESS_CLEANUP_DEADLINE:?}",
                self.process_group_id
            ));
        }
        // Reaping may release the PID, so permanently end numeric signaling
        // before polling for the real exit status. A zombie is not yet waitable
        // while other threads in its group are still exiting.
        self.owns_process_group = false;
        self.armed = false;
        let exit_status = loop {
            match self.child_mut().try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        errors.push(format!(
                            "exact child exit status was not available within {PROCESS_CLEANUP_DEADLINE:?}"
                        ));
                        break None;
                    }
                    std::thread::sleep(PROCESS_POLL_INTERVAL.min(remaining));
                }
                Err(error) => {
                    errors.push(format!(
                        "failed to reap exact child after all signaling completed: {error}"
                    ));
                    break None;
                }
            }
        };
        if exit_status.is_some() {
            self.child = None;
        }

        if errors.is_empty() {
            Ok(exit_status)
        } else {
            Err(errors.join("; "))
        }
    }
}

#[cfg(target_os = "linux")]
fn proc_process_disappeared(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
}

#[cfg(target_os = "linux")]
fn process_group_has_live_member(process_group_id: u32) -> Result<bool, String> {
    let processes = std::fs::read_dir("/proc")
        .map_err(|error| format!("failed to enumerate /proc: {error}"))?;
    for entry in processes {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!("failed to enumerate /proc entry: {error}"));
            }
        };
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Some((state, group)) = read_linux_process_state_and_group(pid)? else {
            continue;
        };
        if group == process_group_id && !matches!(state, 'Z' | 'X' | 'x') {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_group_has_live_member(process_group_id: u32) -> Result<bool, String> {
    let output = Command::new("/bin/ps")
        .args(["-ax", "-o", "pgid=", "-o", "stat="])
        .output()
        .map_err(|error| format!("failed to inspect process groups with /bin/ps: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "/bin/ps process-group inspection exited with {}",
            output.status
        ));
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("/bin/ps emitted non-UTF-8 process-group output: {error}"))?;
    let mut group_live = false;
    for (line_index, line) in stdout.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let group = fields
            .next()
            .ok_or_else(|| format!("/bin/ps line {} is missing a PGID", line_index + 1))?
            .parse::<u32>()
            .map_err(|error| {
                format!(
                    "/bin/ps line {} has an invalid PGID: {error}",
                    line_index + 1
                )
            })?;
        let state = fields
            .next()
            .and_then(|value| value.chars().next())
            .ok_or_else(|| format!("/bin/ps line {} is missing a state", line_index + 1))?;
        if fields.next().is_some() {
            return Err(format!(
                "/bin/ps line {} has unexpected extra fields",
                line_index + 1
            ));
        }
        if group == process_group_id && !matches!(state, 'Z' | 'X') {
            group_live = true;
        }
    }
    Ok(group_live)
}

#[cfg(target_os = "linux")]
fn process_is_zombie(pid: u32) -> Result<bool, String> {
    let (state, _) = read_linux_process_state_and_group(pid)?
        .ok_or_else(|| format!("process {pid} disappeared before it could be reaped"))?;
    Ok(matches!(state, 'Z' | 'X' | 'x'))
}

#[cfg(target_os = "linux")]
fn read_linux_process_state_and_group(pid: u32) -> Result<Option<(char, u32)>, String> {
    const MAX_STAT_READ_ATTEMPTS: usize = 3;

    let path = format!("/proc/{pid}/stat");
    for attempt in 0..MAX_STAT_READ_ATTEMPTS {
        match std::fs::read_to_string(&path) {
            Ok(stat) => {
                if let Some(parsed) = linux_process_state_and_group(&stat) {
                    return Ok(Some(parsed));
                }
                if attempt + 1 < MAX_STAT_READ_ATTEMPTS {
                    std::thread::yield_now();
                }
            }
            Err(error) if proc_process_disappeared(&error) => return Ok(None),
            Err(error) => {
                return Err(format!("failed to read process {pid} state: {error}"));
            }
        }
    }
    match std::fs::symlink_metadata(&path) {
        Err(error) if proc_process_disappeared(&error) => Ok(None),
        Err(error) => Err(format!(
            "failed to recheck malformed process {pid} state: {error}"
        )),
        Ok(_) => Err(format!(
            "malformed /proc/{pid}/stat after {MAX_STAT_READ_ATTEMPTS} reads"
        )),
    }
}

#[cfg(target_os = "linux")]
fn linux_process_state_and_group(stat: &str) -> Option<(char, u32)> {
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let _parent_pid = fields.next()?;
    let process_group_id = fields.next()?.parse().ok()?;
    Some((state, process_group_id))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_is_zombie(pid: u32) -> Result<bool, String> {
    let output = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .map_err(|error| format!("failed to inspect process {pid} with /bin/ps: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "/bin/ps inspection for process {pid} exited with {}",
            output.status
        ));
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|_| format!("/bin/ps returned non-UTF-8 state for process {pid}"))?;
    let mut fields = stdout.split_ascii_whitespace();
    let state = fields
        .next()
        .and_then(|value| value.chars().next())
        .ok_or_else(|| format!("process {pid} disappeared before it was reaped"))?;
    if fields.next().is_some() {
        return Err(format!(
            "/bin/ps returned multiple state fields for process {pid}"
        ));
    }
    Ok(matches!(state, 'Z' | 'X'))
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Err(error) = self.kill_and_reap() {
            eprintln!("fastmcp test-command harness cleanup failed: {error}");
        }
        if self.child.is_some() {
            eprintln!(
                "fastmcp test-command harness retained an unreaped child; aborting after cleanup failure"
            );
            std::process::abort();
        }
    }
}

struct PipeCapture {
    completion: mpsc::Receiver<CaptureOutcome>,
    retained: Arc<Mutex<Vec<u8>>>,
}

struct CaptureOutcome {
    truncated: bool,
    read_error: Option<String>,
}

fn capture_pipe<R>(mut pipe: R) -> PipeCapture
where
    R: Read + Send + 'static,
{
    let (completion, completed) = mpsc::sync_channel(1);
    let retained = Arc::new(Mutex::new(Vec::new()));
    let thread_retained = Arc::clone(&retained);
    drop(std::thread::spawn(move || {
        let mut buffer = [0_u8; 8 * 1024];
        let mut truncated = false;
        let read_error = loop {
            match pipe.read(&mut buffer) {
                Ok(0) => break None,
                Ok(read) => {
                    let mut bytes = thread_retained
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let retained_bytes = (MAX_CAPTURE_BYTES - bytes.len()).min(read);
                    bytes.extend_from_slice(&buffer[..retained_bytes]);
                    truncated |= retained_bytes < read;
                }
                Err(error) => break Some(error.to_string()),
            }
        };
        let _ = completion.send(CaptureOutcome {
            truncated,
            read_error,
        });
    }));
    PipeCapture {
        completion: completed,
        retained,
    }
}

fn finish_capture(capture: PipeCapture, stream: &str, wait: Duration) -> (Vec<u8>, Option<String>) {
    let completion = capture.completion.recv_timeout(wait);
    let error = match completion {
        Ok(CaptureOutcome {
            truncated,
            read_error,
        }) => match (read_error, truncated) {
            (Some(error), _) => Some(format!("failed to capture {stream}: {error}")),
            (None, true) => Some(format!(
                "{stream} exceeded the {MAX_CAPTURE_BYTES}-byte capture limit"
            )),
            (None, false) => None,
        },
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A detached descendant can retain this pipe. Safe Rust has no
            // portable blocked-read cancellation; preserve partial evidence.
            Some(format!("{stream} did not close within {wait:?}"))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Some(format!("{stream} capture thread disconnected"))
        }
    };
    let bytes = capture
        .retained
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    (bytes, error)
}

fn run_with_deadline(mut command: Command, timeout: Duration) -> Result<Output, DeadlineExceeded> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut process = ProcessGroupGuard::spawn(&mut command);
    let stdout = capture_pipe(
        process
            .child_mut()
            .stdout
            .take()
            .expect("child stdout must be piped"),
    );
    let stderr = capture_pipe(
        process
            .child_mut()
            .stderr
            .take()
            .expect("child stderr must be piped"),
    );

    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let (stdout, stdout_error) = finish_capture(stdout, "stdout", remaining(deadline));
    if let Some(error) = stdout_error {
        let cleanup_error = process.kill_and_reap().err();
        let (stderr, stderr_error) = finish_capture(stderr, "stderr", CAPTURE_DRAIN_DEADLINE);
        return Err(DeadlineExceeded {
            timeout,
            stdout,
            stderr,
            cleanup_error: Some(
                [Some(error), stderr_error, cleanup_error]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        });
    }

    let (stderr, stderr_error) = finish_capture(stderr, "stderr", remaining(deadline));
    if let Some(error) = stderr_error {
        let cleanup_error = process.kill_and_reap().err();
        return Err(DeadlineExceeded {
            timeout,
            stdout,
            stderr,
            cleanup_error: Some(
                [Some(error), cleanup_error]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        });
    }

    match process.wait_until(remaining(deadline)) {
        Ok(status) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        Err(mut expired) => {
            expired.timeout = timeout;
            expired.stdout = stdout;
            expired.stderr = stderr;
            Err(expired)
        }
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn run_cli(args: &[&str]) -> Output {
    let mut command = Command::new(fastmcp_bin());
    command.args(args).env("FASTMCP_CHECK_FOR_UPDATES", "0");
    run_with_deadline(command, CLI_DEADLINE).unwrap_or_else(|expired| {
        panic!(
            "fastmcp exceeded the {:?} harness deadline; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            expired.timeout,
            expired.cleanup_error,
            expired.stdout.len(),
            expired.stderr.len()
        )
    })
}

fn fixture_wait(deadline: Instant, context: &str) -> Duration {
    let wait = deadline.saturating_duration_since(Instant::now());
    assert!(
        !wait.is_zero(),
        "loopback fixture deadline elapsed while {context}"
    );
    wait.min(LOOPBACK_FIXTURE_POLL_INTERVAL)
}

fn accept_h1_fixture_connection(
    listener: &TcpListener,
    deadline: Instant,
    context: &str,
) -> TcpStream {
    listener
        .set_nonblocking(true)
        .expect("make loopback fixture listener nonblocking");
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::park_timeout(fixture_wait(deadline, context));
            }
            Err(error) => panic!("{context}: accept loopback HTTP connection: {error}"),
        }
    }
}

fn read_h1_fixture_chunk(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
    context: &str,
) -> usize {
    loop {
        stream
            .set_read_timeout(Some(fixture_wait(deadline, context)))
            .expect("set loopback fixture read timeout");
        match stream.read(buffer) {
            Ok(read) => return read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => panic!("{context}: read loopback HTTP request: {error}"),
        }
    }
}

/// Waits for the client to reset an exchange it abandoned before response
/// headers. A clean FIN would read as a legal request write-half close and
/// leave the server's handler running, so the client resets instead.
fn expect_h1_fixture_reset(stream: &mut TcpStream, deadline: Instant, context: &str) {
    let mut byte = [0_u8; 1];
    loop {
        match stream.set_read_timeout(Some(fixture_wait(deadline, context))) {
            Ok(()) => {}
            // macOS refuses SO_RCVTIMEO on a socket the peer has already
            // reset; the read below then reports that reset.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(error) => panic!("{context}: set loopback fixture read timeout: {error}"),
        }
        match stream.read(&mut byte) {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            result => panic!("{context}: expected a reset, got {result:?}"),
        }
    }
}

fn configure_h1_fixture_write(stream: &TcpStream, deadline: Instant, context: &str) {
    stream
        .set_write_timeout(Some(fixture_wait(deadline, context)))
        .expect("set loopback fixture write timeout");
}

fn read_h1_json_request(stream: &mut TcpStream, deadline: Instant) -> (String, serde_json::Value) {
    let mut wire = Vec::new();
    let mut buffer = [0_u8; 4_096];
    let head_end = loop {
        let read = read_h1_fixture_chunk(stream, &mut buffer, deadline, "read HTTP request head");
        assert!(read > 0, "HTTP client closed before a complete request");
        wire.extend_from_slice(&buffer[..read]);
        if let Some(position) = wire.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = std::str::from_utf8(&wire[..head_end])
        .expect("HTTP fixture request head is UTF-8")
        .to_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length").then(|| {
                value
                    .trim()
                    .parse::<usize>()
                    .expect("HTTP fixture content length is numeric")
            })
        })
        .expect("HTTP fixture request has a content length");
    while wire.len() < head_end + content_length {
        let read = read_h1_fixture_chunk(stream, &mut buffer, deadline, "read HTTP request body");
        assert!(
            read > 0,
            "HTTP client closed before its complete request body"
        );
        wire.extend_from_slice(&buffer[..read]);
    }
    let body = serde_json::from_slice(&wire[head_end..head_end + content_length])
        .expect("HTTP fixture request body is JSON-RPC");
    (head, body)
}

fn write_h1_json_response(stream: &mut TcpStream, deadline: Instant, body: &str) {
    write_h1_json_response_with_status(stream, deadline, 200, body);
}

fn write_h1_json_response_with_status(
    stream: &mut TcpStream,
    deadline: Instant,
    status: u16,
    body: &str,
) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Test Response",
    };
    configure_h1_fixture_write(stream, deadline, "write HTTP JSON response");
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("write HTTP fixture response head");
    stream
        .write_all(body.as_bytes())
        .expect("write HTTP fixture response body");
    stream.flush().expect("flush HTTP fixture response");
}

#[cfg(feature = "legacy-2024-11-05")]
fn read_h1_request_head(stream: &mut TcpStream, deadline: Instant) -> String {
    let mut wire = Vec::new();
    let mut buffer = [0_u8; 4_096];
    while !wire.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = read_h1_fixture_chunk(stream, &mut buffer, deadline, "read HTTP request head");
        assert!(read > 0, "HTTP client closed before its request head");
        wire.extend_from_slice(&buffer[..read]);
    }
    std::str::from_utf8(&wire)
        .expect("HTTP fixture request head is UTF-8")
        .to_owned()
}

#[cfg(feature = "legacy-2024-11-05")]
fn write_h1_empty_response(stream: &mut TcpStream, deadline: Instant, status: u16) {
    let reason = match status {
        202 => "Accepted",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Test Response",
    };
    configure_h1_fixture_write(stream, deadline, "write empty HTTP response");
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .expect("write empty HTTP fixture response head");
    stream.flush().expect("flush empty HTTP fixture response");
}

#[cfg(feature = "legacy-2024-11-05")]
fn begin_h1_chunked_sse(stream: &mut TcpStream, deadline: Instant) {
    configure_h1_fixture_write(stream, deadline, "write chunked SSE response");
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
        )
        .expect("write chunked legacy SSE response head");
    stream
        .flush()
        .expect("flush chunked legacy SSE response head");
}

#[cfg(feature = "legacy-2024-11-05")]
fn write_h1_chunked_sse_event(stream: &mut TcpStream, deadline: Instant, event: &str) {
    configure_h1_fixture_write(stream, deadline, "write chunked SSE event");
    write!(stream, "{:X}\r\n{event}\r\n", event.len()).expect("write chunked legacy SSE event");
    stream.flush().expect("flush chunked legacy SSE event");
}

#[cfg(feature = "legacy-2024-11-05")]
fn serve_legacy_http_inspect_bundle(
    listener: TcpListener,
    deadline: Instant,
    modern_probe_status: Option<u16>,
    advertised_message_target: String,
    test_liveness: bool,
) {
    if let Some(status) = modern_probe_status {
        let mut modern =
            accept_h1_fixture_connection(&listener, deadline, "accept modern HTTP probe");
        let (head, request) = read_h1_json_request(&mut modern, deadline);
        assert!(
            head.starts_with("POST /mcp HTTP/1.1\r\n"),
            "Auto must contact the configured modern POST endpoint first"
        );
        assert_eq!(request["id"], 1);
        assert_eq!(request["method"], "server/discover");
        write_h1_empty_response(&mut modern, deadline, status);
    }

    let mut sse = accept_h1_fixture_connection(&listener, deadline, "accept legacy SSE GET");
    let sse_head = read_h1_request_head(&mut sse, deadline);
    assert!(
        sse_head.starts_with("GET /legacy-sse HTTP/1.1\r\n"),
        "the first legacy contact must use the configured SSE endpoint"
    );
    assert!(
        !sse_head.contains("MCP-Protocol-Version:"),
        "the exact legacy SSE GET must not carry final headers"
    );
    begin_h1_chunked_sse(&mut sse, deadline);
    write_h1_chunked_sse_event(
        &mut sse,
        deadline,
        &format!("event: endpoint\ndata: {advertised_message_target}\n\n"),
    );

    for (expected_method, response) in [
        Some((
            "initialize",
            Some(
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"legacy-h1-inspect","version":"1.0.0"}}}"#,
            ),
        )),
        Some(("notifications/initialized", None)),
        test_liveness.then_some((
            "ping",
            Some(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#),
        )),
        Some((
            "tools/list",
            Some(if test_liveness {
                r#"{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"legacy-h1-tool","inputSchema":{"type":"object"}}]}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"legacy-h1-tool","description":"legacy H1 catalog","inputSchema":{"type":"object"}}]}}"#
            }),
        )),
    ]
    .into_iter()
    .flatten()
    {
        let mut message = accept_h1_fixture_connection(
            &listener,
            deadline,
            "accept configured legacy message POST",
        );
        let (head, request) = read_h1_json_request(&mut message, deadline);
        assert!(
            head.starts_with("POST /legacy-message HTTP/1.1\r\n"),
            "legacy request must retain the configured message POST endpoint"
        );
        assert_eq!(request["method"], expected_method);
        assert!(
            request
                .get("params")
                .and_then(serde_json::Value::as_object)
                .is_none_or(|params| !params.contains_key("_meta")),
            "legacy wire must not carry final metadata"
        );
        write_h1_empty_response(&mut message, deadline, 202);
        if let Some(response) = response {
            write_h1_chunked_sse_event(
                &mut sse,
                deadline,
                &format!("event: message\ndata: {response}\n\n"),
            );
        }
    }
}

struct LoopbackFixture {
    completion: mpsc::Receiver<Result<(), String>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LoopbackFixture {
    fn drop(&mut self) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        // Fixture I/O has a finite deadline. Even an assertion failure in the
        // owning test must retain and join the worker rather than detach it.
        let _ = self.completion.recv_timeout(LOOPBACK_FIXTURE_ACK_DEADLINE);
        let _ = worker.join();
    }
}

fn spawn_loopback_fixture<F>(context: &'static str, fixture: F) -> LoopbackFixture
where
    F: FnOnce(Instant) + Send + 'static,
{
    spawn_loopback_fixture_with_deadline(context, LOOPBACK_FIXTURE_DEADLINE, fixture)
}

fn spawn_loopback_fixture_with_deadline<F>(
    context: &'static str,
    timeout: Duration,
    fixture: F,
) -> LoopbackFixture
where
    F: FnOnce(Instant) + Send + 'static,
{
    let (completed, completion) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let deadline = Instant::now() + timeout;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fixture(deadline)))
            .map_err(|_| format!("{context} panicked"));
        // This acknowledgement is the worker's final action. Once the
        // bounded receipt arrives, joining cannot wait on fixture work.
        let _ = completed.send(result);
    });
    LoopbackFixture {
        completion,
        worker: Some(worker),
    }
}

fn wait_for_loopback_fixture(mut fixture: LoopbackFixture, context: &str) {
    let completion = fixture
        .completion
        .recv_timeout(LOOPBACK_FIXTURE_ACK_DEADLINE)
        .unwrap_or_else(|error| panic!("{context} did not acknowledge completion: {error}"));
    fixture
        .worker
        .take()
        .expect("loopback fixture worker must be retained until joined")
        .join()
        .unwrap_or_else(|_| panic!("{context} worker must join after completion acknowledgement"));
    completion.unwrap_or_else(|error| panic!("{context} failed: {error}"));
}

#[test]
fn loopback_fixture_timeout_acknowledges_before_settled_join() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback timeout fixture");
    let started = Instant::now();
    let mut fixture = spawn_loopback_fixture_with_deadline(
        "loopback timeout fixture",
        Duration::from_millis(30),
        move |deadline| {
            let _ =
                accept_h1_fixture_connection(&listener, deadline, "accept absent loopback client");
        },
    );

    // `catch_unwind` cannot publish the completion receipt until the panic
    // hook has finished. Full backtraces under a loaded workspace can outlive
    // the planted 30 ms I/O deadline, so use the fixture's bounded ownership
    // acknowledgement window rather than inventing a second 250 ms bound.
    let completion = fixture
        .completion
        .recv_timeout(LOOPBACK_FIXTURE_ACK_DEADLINE)
        .expect("timed-out loopback fixture must acknowledge completion");
    fixture
        .worker
        .take()
        .expect("timed-out loopback fixture worker must be retained until joined")
        .join()
        .expect("timed-out loopback fixture must join after acknowledgement");
    assert!(
        completion.is_err(),
        "absent loopback client must fail the fixture"
    );
    // ILLUSORY GUARD — retained deliberately, and it does NOT protect this path.
    //
    // This assertion sits AFTER the `.join()` above. In the failure it names — a
    // fixture that never acknowledges and never settles — `.join()` blocks
    // forever, the harness kills the binary, and this line is never evaluated.
    // It is structurally incapable of observing that hang. What it CAN do is
    // fail a slow-but-correct run, because 2500 ms of real wall time on a
    // loaded host is not a property of this code.
    //
    // It is left here rather than removed because removing it would be
    // technically accurate and would erase the only signal that somebody once
    // judged protection necessary on this path. Nothing else bounds it: unlike
    // the sibling fixture cases in this file, there is no `wait_until` behind
    // the join.
    //
    // KNOWN GAP: this path needs a real bounded wait — a join with a deadline
    // that distinguishes "the harness deadline expired" from "the fixture
    // failed", as `run_with_deadline` does for the subprocess cases below.
    // Until then this assertion is a marker, not a guard, and a green here does
    // not mean the acknowledgement was bounded.
    assert!(
        started.elapsed() < LOOPBACK_FIXTURE_ACK_DEADLINE,
        "absent loopback client must fail within the fixture deadline \
         (ILLUSORY GUARD: cannot fire on a hang; see comment above)"
    );
}

#[test]
fn loopback_fixture_drop_joins_an_abandoned_bounded_worker() {
    let completed = Arc::new(AtomicBool::new(false));
    let worker_completed = Arc::clone(&completed);
    let fixture = spawn_loopback_fixture_with_deadline(
        "abandoned loopback fixture",
        Duration::from_millis(250),
        move |_| {
            std::thread::park_timeout(Duration::from_millis(40));
            worker_completed.store(true, Ordering::SeqCst);
        },
    );

    drop(fixture);
    assert!(
        completed.load(Ordering::SeqCst),
        "dropping a fixture must join its bounded worker instead of detaching it"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
fn inspect_http_bundle(
    policy: &str,
    modern_url: &str,
    legacy_sse_url: &str,
    legacy_message_url: &str,
) -> Output {
    run_cli(&[
        "inspect",
        "--http-url",
        modern_url,
        "--legacy-sse-url",
        legacy_sse_url,
        "--legacy-message-url",
        legacy_message_url,
        "--protocol-policy",
        policy,
        "--format",
        "json",
    ])
}

struct ForbiddenHttpContactObserver {
    shutdown: Option<mpsc::Sender<()>>,
    completion: Option<mpsc::Receiver<Result<(), String>>>,
    observer: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ForbiddenHttpContactObserver {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(completion) = self.completion.take() {
            let _ = completion.recv_timeout(FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE);
        }
        if let Some(observer) = self.observer.take() {
            let _ = observer.join();
        }
    }
}

struct ForbiddenContactFinalDrainControl {
    started: mpsc::Sender<()>,
    permit: mpsc::Receiver<()>,
}

fn observer_shutdown_requested(shutdown_requested: &mpsc::Receiver<()>) -> bool {
    matches!(
        shutdown_requested.try_recv(),
        Ok(()) | Err(mpsc::TryRecvError::Disconnected)
    )
}

fn drain_forbidden_http_contacts_after_shutdown(
    listener: &TcpListener,
    contacts: &AtomicUsize,
    context: &str,
    shutdown_requested: &mpsc::Receiver<()>,
) -> Result<(), String> {
    let final_deadline = Instant::now() + FORBIDDEN_CONTACT_FINAL_DRAIN_DEADLINE;
    let mut quiet_deadline = Instant::now() + FORBIDDEN_CONTACT_FINAL_QUIET_INTERVAL;

    loop {
        for _ in 0..FORBIDDEN_CONTACT_WORK_CAP {
            match listener.accept() {
                Ok((_stream, _)) => {
                    contacts.fetch_add(1, Ordering::SeqCst);
                    quiet_deadline = Instant::now() + FORBIDDEN_CONTACT_FINAL_QUIET_INTERVAL;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    return Err(format!(
                        "observe forbidden {context} contact during shutdown: {error}"
                    ));
                }
            }
        }

        let now = Instant::now();
        if now >= quiet_deadline || now >= final_deadline {
            return Ok(());
        }
        let wait = quiet_deadline
            .min(final_deadline)
            .saturating_duration_since(now)
            .min(FORBIDDEN_CONTACT_POLL_INTERVAL);
        match shutdown_requested.recv_timeout(wait) {
            Ok(())
            | Err(mpsc::RecvTimeoutError::Disconnected | mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

fn observe_forbidden_http_contacts(
    listener: TcpListener,
    contacts: Arc<AtomicUsize>,
    context: &'static str,
    shutdown_requested: &mpsc::Receiver<()>,
    final_drain_control: Option<ForbiddenContactFinalDrainControl>,
) -> Result<(), String> {
    'observe: loop {
        if observer_shutdown_requested(shutdown_requested) {
            break;
        }

        for _ in 0..FORBIDDEN_CONTACT_WORK_CAP {
            if observer_shutdown_requested(shutdown_requested) {
                break 'observe;
            }
            match listener.accept() {
                Ok((_stream, _)) => {
                    contacts.fetch_add(1, Ordering::SeqCst);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(format!("observe forbidden {context} contact: {error}")),
            }
        }

        match shutdown_requested.recv_timeout(FORBIDDEN_CONTACT_POLL_INTERVAL) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }

    if let Some(control) = final_drain_control {
        control
            .started
            .send(())
            .map_err(|_| format!("forbidden {context} final drain control was dropped"))?;
        control
            .permit
            .recv_timeout(FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
            .map_err(|error| {
                format!("forbidden {context} final drain was not permitted: {error}")
            })?;
    }
    drain_forbidden_http_contacts_after_shutdown(&listener, &contacts, context, shutdown_requested)
}

fn spawn_forbidden_http_contact_observer(
    listener: TcpListener,
    contacts: Arc<AtomicUsize>,
    context: &'static str,
) -> ForbiddenHttpContactObserver {
    spawn_forbidden_http_contact_observer_with_final_drain_control(
        listener, contacts, context, None,
    )
}

fn spawn_forbidden_http_contact_observer_with_final_drain_control(
    listener: TcpListener,
    contacts: Arc<AtomicUsize>,
    context: &'static str,
    final_drain_control: Option<ForbiddenContactFinalDrainControl>,
) -> ForbiddenHttpContactObserver {
    listener
        .set_nonblocking(true)
        .expect("make forbidden HTTP observer nonblocking");
    let (shutdown, shutdown_requested) = mpsc::channel();
    let (completed, completion) = mpsc::channel();
    let observer = std::thread::spawn(move || {
        let result = observe_forbidden_http_contacts(
            listener,
            contacts,
            context,
            &shutdown_requested,
            final_drain_control,
        );
        // The final drain has completed before this final worker action.
        let _ = completed.send(result);
    });
    ForbiddenHttpContactObserver {
        shutdown: Some(shutdown),
        completion: Some(completion),
        observer: Some(observer),
    }
}

fn stop_forbidden_http_contact_observer(mut observer: ForbiddenHttpContactObserver, context: &str) {
    let shutdown_result = observer
        .shutdown
        .take()
        .expect("forbidden HTTP observer shutdown sender must be retained")
        .send(());
    let completion = observer
        .completion
        .take()
        .expect("forbidden HTTP observer completion receiver must be retained")
        .recv_timeout(FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
        .unwrap_or_else(|error| {
            panic!("forbidden {context} observer did not acknowledge shutdown: {error}")
        });
    observer
        .observer
        .take()
        .expect("forbidden HTTP observer worker must be retained until joined")
        .join()
        .unwrap_or_else(|_| panic!("forbidden {context} observer must complete"));
    shutdown_result.unwrap_or_else(|_| panic!("signal forbidden {context} observer shutdown"));
    completion.unwrap_or_else(|error| panic!("forbidden {context} observer failed: {error}"));
}

#[test]
fn forbidden_contact_observer_caps_continuous_contacts_and_drains_shutdown_queue() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind observer helper fixture");
    let address = listener
        .local_addr()
        .expect("read observer helper fixture address");
    let contacts = Arc::new(AtomicUsize::new(0));
    let (final_drain_started, final_drain_started_at) = mpsc::channel();
    let (permit_final_drain, final_drain_permit) = mpsc::channel();
    let mut observer = spawn_forbidden_http_contact_observer_with_final_drain_control(
        listener,
        Arc::clone(&contacts),
        "observer helper fixture",
        Some(ForbiddenContactFinalDrainControl {
            started: final_drain_started,
            permit: final_drain_permit,
        }),
    );

    let continuous_contact_count = FORBIDDEN_CONTACT_WORK_CAP * 2;
    let continuous_contacts = (0..continuous_contact_count)
        .map(|_| {
            TcpStream::connect_timeout(&address, FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
                .expect("queue continuous observer contact")
        })
        .collect::<Vec<_>>();
    observer
        .shutdown
        .as_ref()
        .expect("observer helper shutdown sender must be retained")
        .send(())
        .expect("signal observer helper shutdown");
    final_drain_started_at
        .recv_timeout(FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
        .expect("observer helper must acknowledge final-drain start");
    let shutdown_continuous_contact_count = FORBIDDEN_CONTACT_WORK_CAP * 2;
    let shutdown_continuous_contacts = (0..shutdown_continuous_contact_count)
        .map(|_| {
            TcpStream::connect_timeout(&address, FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
                .expect("queue continuous observer contact during shutdown")
        })
        .collect::<Vec<_>>();
    let queued_at_shutdown =
        TcpStream::connect_timeout(&address, FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
            .expect("queue observer contact after shutdown acknowledgement");
    permit_final_drain
        .send(())
        .expect("permit observer helper final drain");

    let completion = observer
        .completion
        .take()
        .expect("observer helper completion receiver must be retained")
        .recv_timeout(FORBIDDEN_CONTACT_SHUTDOWN_ACK_DEADLINE)
        .expect("observer helper must acknowledge shutdown completion");
    observer
        .observer
        .take()
        .expect("observer helper worker must be retained until joined")
        .join()
        .expect("observer helper must join after completion acknowledgement");
    completion.expect("observer helper final drain must succeed");
    assert_eq!(
        contacts.load(Ordering::SeqCst),
        continuous_contact_count + shutdown_continuous_contact_count + 1,
        "the capped observer must count continuous contacts and the contact queued at shutdown"
    );
    drop((
        continuous_contacts,
        shutdown_continuous_contacts,
        queued_at_shutdown,
    ));
}

fn inspect_protocol_fixture(policy: &str, format: &str, fixture: &str) -> Output {
    run_cli(&[
        "inspect",
        "--protocol-policy",
        policy,
        "--format",
        format,
        "/bin/sh",
        "--",
        "-c",
        fixture,
    ])
}

fn run_legacy_fixture_with_requests(requests: &[&str]) -> Output {
    let input = format!("{}\n", requests.join("\n"));
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("printf '%s' \"$1\" | /bin/sh -c \"$2\"")
        .arg("legacy-lifecycle-fixture")
        .arg(&input)
        .arg(LEGACY_FALLBACK_INSPECT_FIXTURE);
    run_with_deadline(command, Duration::from_secs(10))
        .expect("legacy lifecycle fixture must exit after its input closes")
}

fn run_modern_fixture_with_request(request: &str) -> Output {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("printf '%s\n' \"$1\" | /bin/sh -c \"$2\"")
        .arg("modern-discovery-fixture")
        .arg(request)
        .arg(MODERN_INSPECT_FIXTURE);
    run_with_deadline(command, Duration::from_secs(10))
        .expect("modern discovery fixture must exit after its input closes")
}

#[cfg(unix)]
const SINGLE_OPERATION_STDIO_FIXTURE: &str = r#"
expected_method=$1
response_member=$2
response_body=$3
operation_seen=0
while IFS= read -r request; do
    printf 'FASTMCP_E2E_WIRE %s\n' "$request" >&2
    id=${request##*\"id\":}
    id=${id%\}}
    case "$id" in '' | *[!0-9]*) exit 1 ;; esac
    case "$request" in
        *'"method":"server/discover"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"resources":{},"prompts":{}},"ttlMs":0,"cacheScope":"private"}}\n' "$id"
            ;;
        *"\"method\":\"$expected_method\""*)
            [ "$operation_seen" = 0 ] || exit 1
            operation_seen=1
            printf '{"jsonrpc":"2.0","id":%s,"%s":%s}\n' "$id" "$response_member" "$response_body"
            ;;
        *) exit 1 ;;
    esac
done
[ "$operation_seen" = 1 ] || exit 1
printf 'FASTMCP_OPERATION_EOF\n' >&2
"#;

fn operation_method(command: &str) -> &'static str {
    match command {
        "call" => "tools/call",
        "read" => "resources/read",
        "prompt" => "prompts/get",
        _ => panic!("unknown operation fixture command"),
    }
}

fn run_stdio_operation_fixture(
    command: &str,
    target: &str,
    arguments: Option<&str>,
    response_member: &str,
    response_body: &str,
) -> Output {
    let mut args = vec![
        command,
        target,
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        SINGLE_OPERATION_STDIO_FIXTURE,
        "--server-arg",
        "fastmcp-operation-fixture",
        "--server-arg",
        operation_method(command),
        "--server-arg",
        response_member,
        "--server-arg",
        response_body,
        "--protocol-policy",
        "modern-only",
        "--json",
        "--timeout",
        "5",
    ];
    if let Some(arguments) = arguments {
        args.extend(["--arguments", arguments]);
    }
    run_cli(&args)
}

fn run_http_operation_fixture(
    command: &str,
    target: &str,
    arguments: Option<&str>,
    response_member: &str,
    response_body: &str,
    json: bool,
) -> (Output, Vec<serde_json::Value>) {
    run_http_operation_fixture_with_resume(
        command,
        target,
        arguments,
        response_member,
        response_body,
        json,
        None,
    )
}

fn run_http_operation_fixture_with_resume(
    command: &str,
    target: &str,
    arguments: Option<&str>,
    response_member: &str,
    response_body: &str,
    json: bool,
    resume: Option<(&str, &str)>,
) -> (Output, Vec<serde_json::Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind operation HTTP fixture");
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let method = operation_method(command);
    let response_member = response_member.to_owned();
    let response_body = response_body.to_owned();
    let (finished, finish) = mpsc::channel();
    let (sent, received) = mpsc::channel();
    let fixture = spawn_loopback_fixture_with_deadline(
        "single operation HTTP fixture",
        Duration::from_secs(10),
        move |deadline| {
            let mut wire = Vec::new();
            let mut stream =
                accept_h1_fixture_connection(&listener, deadline, "operation discovery");
            let (head, request) = read_h1_json_request(&mut stream, deadline);
            assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert_eq!(request["method"], "server/discover");
            write_h1_json_response(
                &mut stream,
                deadline,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{{"tools":{{}},"resources":{{}},"prompts":{{}}}},"ttlMs":0,"cacheScope":"private"}}}}"#,
                    request["id"],
                ),
            );
            wire.push(request);
            drop(stream);
            let mut stream = accept_h1_fixture_connection(&listener, deadline, "operation request");
            let (head, request) = read_h1_json_request(&mut stream, deadline);
            assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert_eq!(request["method"], method);
            write_h1_json_response(
                &mut stream,
                deadline,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":{},"{response_member}":{response_body}}}"#,
                    request["id"],
                ),
            );
            wire.push(request);
            drop(stream);
            // Keep the route live through CLI termination: a failed action or
            // input_required must never silently cause another connection.
            loop {
                let done = finish.try_recv().is_ok();
                match listener.accept() {
                    Ok(_) => panic!("single operation command retried or continued the action"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("operation retry observer failed: {error}"),
                }
                if done {
                    break;
                }
                std::thread::park_timeout(fixture_wait(deadline, "observe no operation replay"));
            }
            sent.send(wire).expect("report observed operation requests");
        },
    );
    let mut args = vec![
        command,
        target,
        "--http-url",
        &url,
        "--protocol-policy",
        "modern-only",
        "--timeout",
        "5",
    ];
    if let Some(arguments) = arguments {
        args.extend(["--arguments", arguments]);
    }
    if json {
        args.push("--json");
    }
    if let Some((result_path, responses_path)) = resume {
        args.extend([
            "--resume-result-file",
            result_path,
            "--input-responses-file",
            responses_path,
        ]);
    }
    let output = run_cli(&args);
    finished.send(()).expect("operation observer remains alive");
    wait_for_loopback_fixture(fixture, "single operation HTTP fixture");
    (output, received.recv().expect("observed HTTP wire"))
}

const OPERATION_CALL_RESULT: &str = r#"{"resultType":"complete","content":[{"type":"text","text":"echoed"}],"com.example/exact":{"negativeZero":-0,"decimal":1.2300,"large":9007199254740993}}"#;
const OPERATION_READ_RESULT: &str = r#"{"resultType":"complete","contents":[{"uri":"demo://status","mimeType":"text/plain","text":"healthy"}],"ttlMs":0,"cacheScope":"private"}"#;
const OPERATION_PROMPT_RESULT: &str = r#"{"resultType":"complete","messages":[{"role":"user","content":{"type":"text","text":"Hello Ada"}}]}"#;

#[cfg(target_os = "linux")]
fn operation_json_file(bytes: &[u8]) -> (std::fs::File, String) {
    use std::os::fd::AsRawFd as _;
    let mut file = std::fs::File::from(
        rustix::fs::memfd_create("fastmcp-operation-input", rustix::fs::MemfdFlags::CLOEXEC)
            .expect("anonymous regular operation file"),
    );
    file.write_all(bytes).expect("write operation JSON file");
    let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
    (file, path)
}

#[cfg(target_os = "linux")]
const OPERATION_INPUT_REQUIRED: &str = r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"},"approval":{"method":"elicitation/create","params":{"mode":"form","message":"Review operation","requestedSchema":{"type":"object","properties":{"approved":{"type":"boolean"}},"required":["approved"]}}}},"requestState":"opaque-state-\u0000-\u4e00-\n"}"#;
#[cfg(target_os = "linux")]
const OPERATION_INPUT_REMAINING: &str = r#"{"resultType":"input_required","inputRequests":{"approval":{"method":"elicitation/create","params":{"mode":"form","message":"Review operation","requestedSchema":{"type":"object","properties":{"approved":{"type":"boolean"}},"required":["approved"]}}}},"requestState":"rotated-state-\u0000-\ud83d\udd10"}"#;

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_http_resume_preserves_state_and_partial_answers() {
    for (command, target, arguments, complete) in [
        (
            "call",
            "echo",
            Some(r#"{"message":"original"}"#),
            OPERATION_CALL_RESULT,
        ),
        ("read", "demo://status", None, OPERATION_READ_RESULT),
        (
            "prompt",
            "greeting",
            Some(r#"{"name":"Ada"}"#),
            OPERATION_PROMPT_RESULT,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let (finished, finish) = mpsc::channel();
        let (sent, received) = mpsc::channel();
        let fixture = spawn_loopback_fixture_with_deadline(
            "explicit operation resume",
            Duration::from_secs(20),
            move |deadline| {
                let mut wire = Vec::new();
                let first: serde_json::Value =
                    serde_json::from_str(OPERATION_INPUT_REQUIRED).unwrap();
                let remaining: serde_json::Value =
                    serde_json::from_str(OPERATION_INPUT_REMAINING).unwrap();
                for (round, result) in [
                    OPERATION_INPUT_REQUIRED,
                    OPERATION_INPUT_REMAINING,
                    complete,
                ]
                .into_iter()
                .enumerate()
                {
                    let mut stream =
                        accept_h1_fixture_connection(&listener, deadline, "resume discovery");
                    let (_, request) = read_h1_json_request(&mut stream, deadline);
                    assert_eq!(request["method"], "server/discover");
                    assert_eq!(
                        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"],
                        serde_json::json!({"roots": {}, "sampling": {}, "elicitation": {"form": {}, "url": {}}})
                    );
                    write_h1_json_response(
                        &mut stream,
                        deadline,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{{"tools":{{}},"resources":{{}},"prompts":{{}}}},"ttlMs":0,"cacheScope":"private"}}}}"#,
                            request["id"],
                        ),
                    );
                    wire.push(request);
                    drop(stream);
                    let mut stream = accept_h1_fixture_connection(
                        &listener,
                        deadline,
                        "explicit resume request",
                    );
                    let (_, request) = read_h1_json_request(&mut stream, deadline);
                    assert_eq!(request["method"], operation_method(command));
                    let params = &request["params"];
                    assert_eq!(
                        params[if command == "read" { "uri" } else { "name" }],
                        target
                    );
                    assert_eq!(
                        params["_meta"]["io.modelcontextprotocol/clientCapabilities"],
                        serde_json::json!({"roots": {}, "sampling": {}, "elicitation": {"form": {}, "url": {}}})
                    );
                    if let Some(arguments) = arguments {
                        assert_eq!(
                            params["arguments"],
                            serde_json::from_str::<serde_json::Value>(arguments).unwrap()
                        );
                    } else {
                        assert!(params.get("arguments").is_none());
                    }
                    match round {
                        0 => {
                            assert!(params.get("requestState").is_none());
                            assert!(params.get("inputResponses").is_none());
                        }
                        1 => {
                            assert_eq!(params["requestState"], first["requestState"]);
                            assert_eq!(
                                params["inputResponses"],
                                serde_json::json!({"roots": {"roots": []}})
                            );
                        }
                        2 => {
                            assert_eq!(params["requestState"], remaining["requestState"]);
                            assert_eq!(
                                params["inputResponses"],
                                serde_json::json!({"approval": {"action": "accept", "content": {"approved": true}}})
                            );
                        }
                        _ => unreachable!(),
                    }
                    write_h1_json_response(
                        &mut stream,
                        deadline,
                        &format!(
                            r#"{{"jsonrpc":"2.0","id":{},"result":{result}}}"#,
                            request["id"],
                        ),
                    );
                    wire.push(request);
                }
                loop {
                    let done = finish.try_recv().is_ok();
                    match listener.accept() {
                        Ok(_) => panic!("explicit continuation must not trigger another action"),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("resume replay observer failed: {error}"),
                    }
                    if done {
                        break;
                    }
                    std::thread::park_timeout(fixture_wait(deadline, "observe no resume replay"));
                }
                sent.send(wire).unwrap();
            },
        );
        let mut base = vec![
            command,
            target,
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--json",
            "--timeout",
            "5",
            "--input-capability",
            "roots",
            "--input-capability",
            "elicitation-form",
            "--input-capability",
            "elicitation-url",
            "--input-capability",
            "sampling",
        ];
        if let Some(arguments) = arguments {
            base.extend(["--arguments", arguments]);
        }
        let initial = run_cli(&base);
        assert!(!initial.status.success(), "input_required exits nonzero");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&initial.stdout).unwrap(),
            serde_json::from_str::<serde_json::Value>(OPERATION_INPUT_REQUIRED).unwrap()
        );
        let (_first_file, first_path) = operation_json_file(&initial.stdout);
        let (_partial_file, partial_path) = operation_json_file(br#"{"roots":{"roots":[]}}"#);
        let mut partial_args = base.clone();
        partial_args.extend([
            "--resume-result-file",
            &first_path,
            "--input-responses-file",
            &partial_path,
        ]);
        let partial = run_cli(&partial_args);
        assert!(
            !partial.status.success(),
            "remaining input_required exits nonzero"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&partial.stdout).unwrap(),
            serde_json::from_str::<serde_json::Value>(OPERATION_INPUT_REMAINING).unwrap()
        );
        let (_remaining_file, remaining_path) = operation_json_file(&partial.stdout);
        let (_answers_file, answers_path) =
            operation_json_file(br#"{"approval":{"action":"accept","content":{"approved":true}}}"#);
        let mut complete_args = base;
        complete_args.extend([
            "--resume-result-file",
            &remaining_path,
            "--input-responses-file",
            &answers_path,
        ]);
        let completed = run_cli(&complete_args);
        finished.send(()).unwrap();
        wait_for_loopback_fixture(fixture, "explicit operation resume");
        assert!(completed.status.success(), "{}", stderr_str(&completed));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&completed.stdout).unwrap(),
            serde_json::from_str::<serde_json::Value>(complete).unwrap()
        );
        if command == "call" {
            assert!(stdout_str(&completed).contains(r#""negativeZero":-0"#));
            assert!(stdout_str(&completed).contains(r#""decimal":1.2300"#));
        }
        assert_eq!(
            received.recv().unwrap().len(),
            6,
            "each explicit invocation discovers and dispatches once"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_http_resume_preserves_absent_state_and_state_only_results() {
    for (challenge, answers, expect_responses) in [
        (
            r#"{"resultType":"input_required","requestState":""}"#,
            "{}",
            false,
        ),
        (
            r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}}}"#,
            r#"{"roots":{"roots":[]}}"#,
            true,
        ),
        (
            OPERATION_INPUT_REQUIRED,
            r#"{"roots":{"roots":[]},"approval":{"action":"decline"}}"#,
            true,
        ),
        (
            OPERATION_INPUT_REQUIRED,
            r#"{"approval":{"action":"accept","content":{"approved":true}}}"#,
            true,
        ),
    ] {
        let (_result_file, result_path) = operation_json_file(challenge.as_bytes());
        let (_responses_file, responses_path) = operation_json_file(answers.as_bytes());
        let (output, wire) = run_http_operation_fixture_with_resume(
            "call",
            "echo",
            None,
            "result",
            OPERATION_CALL_RESULT,
            true,
            Some((&result_path, &responses_path)),
        );
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert_eq!(wire.len(), 2);
        let prior: serde_json::Value = serde_json::from_str(challenge).unwrap();
        assert_eq!(
            wire[1]["params"].get("requestState"),
            prior.get("requestState")
        );
        if expect_responses {
            assert_eq!(
                wire[1]["params"]["inputResponses"],
                serde_json::from_str::<serde_json::Value>(answers).unwrap()
            );
        } else {
            assert!(wire[1]["params"].get("inputResponses").is_none());
        }
    }
    let (_result_file, result_path) = operation_json_file(OPERATION_INPUT_REQUIRED.as_bytes());
    let (_responses_file, responses_path) = operation_json_file(br#"{"roots":{"roots":[]}}"#);
    let (failed, wire) = run_http_operation_fixture_with_resume(
        "call",
        "echo",
        None,
        "error",
        r#"{"code":-32602,"message":"resume-reflected-private","data":{"requestState":"resume-reflected-private"}}"#,
        true,
        Some((&result_path, &responses_path)),
    );
    assert!(!failed.status.success());
    assert_eq!(
        wire.len(),
        2,
        "a failed explicit continuation is never replayed"
    );
    assert!(!stdout_str(&failed).contains("resume-reflected-private"));
    assert!(!stderr_str(&failed).contains("resume-reflected-private"));
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_resume_rejects_invalid_inputs_before_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer =
        spawn_forbidden_http_contact_observer(listener, Arc::clone(&contacts), "resume preflight");
    for (command, target) in [
        ("call", "echo"),
        ("read", "demo://status"),
        ("prompt", "greeting"),
    ] {
        for (result, responses) in [
            (r#"{"resultType":"complete","content":[]}"#, "{}"),
            (
                r#"{"resultType":"input_required","requestState":"first","requestState":"resume-private"}"#,
                "{}",
            ),
            (
                r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"unsupported/private"}},"requestState":"resume-private"}"#,
                r#"{"roots":{"roots":[]}}"#,
            ),
            ("null", "{}"),
            ("[]", "{}"),
            (OPERATION_INPUT_REQUIRED, "null"),
            (OPERATION_INPUT_REQUIRED, "[]"),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"approval":{"action":"accept","content":{"approved":{"\u0024serde_json::private::RawValue":"true"}}}}"#,
            ),
            (
                r#"{"resultType":"input_required","requestState":{"$serde_json::private::RawValue":"\"resume-private\""}}"#,
                "{}",
            ),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"unrequested-private":{"roots":[]}}"#,
            ),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"roots":{"action":"decline"}}"#,
            ),
            (OPERATION_INPUT_REQUIRED, r#"{"approval":{"roots":[]}}"#),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"approval":{"action":"accept","content":{"approved":"resume-private"}}}"#,
            ),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"roots":{"roots":[]},"roots":{"roots":[]}}"#,
            ),
            (
                OPERATION_INPUT_REQUIRED,
                r#"{"approval":{"action":"accept","content":{"approved":true,"approved":"resume-private"}}}"#,
            ),
            (
                r#"{"resultType":"input_required","requestState":"resume-private"}"#,
                r#"{"roots":{"roots":[]}}"#,
            ),
        ] {
            let (_result_file, result_path) = operation_json_file(result.as_bytes());
            let (_responses_file, responses_path) = operation_json_file(responses.as_bytes());
            let output = run_cli(&[
                command,
                target,
                "--http-url",
                &url,
                "--protocol-policy",
                "modern-only",
                "--json",
                "--resume-result-file",
                &result_path,
                "--input-responses-file",
                &responses_path,
            ]);
            assert!(!output.status.success(), "invalid resume input must fail");
            let error: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("one redacted resume failure");
            assert_eq!(error["command"], command);
            assert_eq!(error["success"], false);
            for secret in [
                "resume-private",
                "unrequested-private",
                "unsupported/private",
            ] {
                assert!(!stdout_str(&output).contains(secret));
                assert!(!stderr_str(&output).contains(secret));
            }
        }
    }
    let (_valid_result, result_path) = operation_json_file(OPERATION_INPUT_REQUIRED.as_bytes());
    let (_valid_responses, responses_path) = operation_json_file(br#"{"roots":{"roots":[]}}"#);
    let (oversized_result, oversized_result_path) = operation_json_file(b"{}");
    oversized_result.set_len(6 * 1024 * 1024 + 1).unwrap();
    let (oversized_responses, oversized_responses_path) = operation_json_file(b"{}");
    oversized_responses.set_len(1024 * 1024 + 1).unwrap();
    let (pipe_read, _pipe_write) = std::io::pipe().unwrap();
    use std::os::fd::AsRawFd as _;
    let pipe_path = format!("/proc/{}/fd/{}", std::process::id(), pipe_read.as_raw_fd());
    for (result, responses) in [
        (oversized_result_path.as_str(), responses_path.as_str()),
        (result_path.as_str(), oversized_responses_path.as_str()),
        ("/dev/null", responses_path.as_str()),
        (result_path.as_str(), "/dev/null"),
        ("/", responses_path.as_str()),
        (pipe_path.as_str(), responses_path.as_str()),
        (result_path.as_str(), pipe_path.as_str()),
    ] {
        let output = run_cli(&[
            "call",
            "echo",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--json",
            "--timeout",
            "1",
            "--resume-result-file",
            result,
            "--input-responses-file",
            responses,
        ]);
        assert!(
            !output.status.success(),
            "unbounded or non-regular resume file must fail"
        );
    }
    stop_forbidden_http_contact_observer(observer, "resume preflight");
    assert_eq!(
        contacts.load(Ordering::SeqCst),
        0,
        "resume admission finishes before discovery"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_resume_requires_modern_http_before_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer =
        spawn_forbidden_http_contact_observer(listener, Arc::clone(&contacts), "resume policy");
    let (_result_file, result_path) = operation_json_file(OPERATION_INPUT_REQUIRED.as_bytes());
    let (_responses_file, responses_path) = operation_json_file(br#"{"roots":{"roots":[]}}"#);
    for policy in ["auto", "legacy-only"] {
        for input in [
            vec![
                "--resume-result-file",
                result_path.as_str(),
                "--input-responses-file",
                responses_path.as_str(),
            ],
            vec!["--input-capability", "roots"],
        ] {
            let mut args = vec![
                "call",
                "echo",
                "--http-url",
                &url,
                "--protocol-policy",
                policy,
                "--json",
            ];
            args.extend(input);
            let output = run_cli(&args);
            assert!(
                !output.status.success(),
                "manual input cannot enter Auto or a legacy era"
            );
        }
    }
    for input in [
        vec!["--resume-result-file", result_path.as_str()],
        vec!["--input-responses-file", responses_path.as_str()],
        vec![
            "--resume-result-file",
            result_path.as_str(),
            "--input-responses-file",
            responses_path.as_str(),
            "--legacy-sse-url",
            url.as_str(),
        ],
    ] {
        let mut args = vec![
            "call",
            "echo",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--json",
        ];
        args.extend(input);
        assert!(!run_cli(&args).status.success());
    }
    stop_forbidden_http_contact_observer(observer, "resume policy");
    assert_eq!(contacts.load(Ordering::SeqCst), 0);
    for input in [
        vec![
            "--resume-result-file",
            result_path.as_str(),
            "--input-responses-file",
            responses_path.as_str(),
        ],
        vec!["--input-capability", "elicitation-form"],
    ] {
        let mut args = vec![
            "call",
            "echo",
            "--server",
            "/bin/sh",
            "--server-arg=-c",
            "--server-arg",
            "printf 'FORBIDDEN_RESUME_SPAWN\\n' >&2",
            "--protocol-policy",
            "modern-only",
            "--json",
        ];
        args.extend(input);
        let output = run_cli(&args);
        assert!(!output.status.success());
        assert!(!stderr_str(&output).contains("FORBIDDEN_RESUME_SPAWN"));
    }
}

#[test]
fn e2e_cli_operations_stdio_invoke_read_and_prompt_once() {
    for (command, target, arguments, result, payload, expected) in [
        (
            "call",
            "echo",
            Some(r#"{"message":"literal; $(no shell)"}"#),
            OPERATION_CALL_RESULT,
            "content",
            "echoed",
        ),
        (
            "read",
            "demo://status",
            None,
            OPERATION_READ_RESULT,
            "contents",
            "healthy",
        ),
        (
            "prompt",
            "greeting",
            Some(r#"{"name":"Ada"}"#),
            OPERATION_PROMPT_RESULT,
            "messages",
            "Hello Ada",
        ),
    ] {
        let output = run_stdio_operation_fixture(command, target, arguments, "result", result);
        assert!(
            output.status.success(),
            "{command} failed: {}",
            stderr_str(&output)
        );
        let rendered: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("one MCP result JSON document");
        assert_eq!(rendered["resultType"], "complete");
        let text = if command == "prompt" {
            &rendered[payload][0]["content"]["text"]
        } else {
            &rendered[payload][0]["text"]
        };
        assert_eq!(text, expected);
        let wire = observed_protocol_wire(&output);
        assert_eq!(wire.len(), 2, "one discovery and one action only");
        assert_eq!(wire[1]["method"], operation_method(command));
        let target_key = if command == "read" { "uri" } else { "name" };
        assert_eq!(wire[1]["params"][target_key], target);
        if let Some(arguments) = arguments {
            assert_eq!(
                wire[1]["params"]["arguments"],
                serde_json::from_str::<serde_json::Value>(arguments).unwrap()
            );
        } else {
            assert!(wire[1]["params"].get("arguments").is_none());
        }
        assert!(
            stderr_str(&output).contains("FASTMCP_OPERATION_EOF"),
            "stdio transport must close before success"
        );
        if command == "call" {
            for spelling in [
                r#""negativeZero":-0"#,
                r#""decimal":1.2300"#,
                "9007199254740993",
            ] {
                assert!(
                    stdout_str(&output).contains(spelling),
                    "admitted result lexemes must survive: {spelling}"
                );
            }
        }
    }
}

#[test]
fn e2e_cli_operations_http_invoke_read_and_prompt_once() {
    for (command, target, arguments, result, payload) in [
        (
            "call",
            "echo",
            Some(r#"{"message":"literal"}"#),
            OPERATION_CALL_RESULT,
            "content",
        ),
        (
            "read",
            "demo://status",
            None,
            OPERATION_READ_RESULT,
            "contents",
        ),
        (
            "prompt",
            "greeting",
            Some(r#"{"name":"Ada"}"#),
            OPERATION_PROMPT_RESULT,
            "messages",
        ),
    ] {
        let (output, wire) =
            run_http_operation_fixture(command, target, arguments, "result", result, true);
        assert!(
            output.status.success(),
            "{command} failed: {}",
            stderr_str(&output)
        );
        let rendered: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("one MCP result JSON document");
        assert_eq!(rendered["resultType"], "complete");
        assert_eq!(rendered[payload].as_array().unwrap().len(), 1);
        assert_eq!(wire.len(), 2);
        assert_eq!(
            wire[1]["params"][if command == "read" { "uri" } else { "name" }],
            target
        );
        assert_eq!(
            wire[1]["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        if let Some(arguments) = arguments {
            assert_eq!(
                wire[1]["params"]["arguments"],
                serde_json::from_str::<serde_json::Value>(arguments).unwrap()
            );
        }
        if command == "call" {
            assert!(stdout_str(&output).contains(r#""decimal":1.2300"#));
            assert!(stdout_str(&output).contains(r#""negativeZero":-0"#));
        }
    }
}

#[test]
fn e2e_cli_operations_refuse_ambiguous_result_values() {
    for (reading, accepted) in [
        (
            r#"{"label":"$serde_json::private::Number","amount":1.2300}"#,
            true,
        ),
        (r#"{"\u0024serde_json::private::Number":"123"}"#, false),
        (r#"{"$serde_json::private::RawValue":"123"}"#, false),
        (r#"{"a":1,"$serde_json::private::Number":"123"}"#, false),
    ] {
        let result = format!(
            r#"{{"resultType":"complete","content":[],"structuredContent":{{"reading":{reading}}}}}"#
        );
        let stdio = run_stdio_operation_fixture("call", "echo", Some("{}"), "result", &result);
        let stdio_wire = observed_protocol_wire(&stdio);
        let (http, http_wire) =
            run_http_operation_fixture("call", "echo", Some("{}"), "result", &result, true);
        for (output, wire) in [(stdio, stdio_wire), (http, http_wire)] {
            assert_eq!(wire.len(), 2, "one discovery and one call only");
            assert_eq!(wire[1]["method"], "tools/call");
            assert_eq!(output.status.success(), accepted, "{}", stderr_str(&output));
            let rendered: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            if accepted {
                let value = &rendered["structuredContent"]["reading"];
                assert_eq!(value["label"], "$serde_json::private::Number");
                assert_eq!(value["amount"].to_string(), "1.2300");
            } else {
                assert_eq!(rendered["exitCode"], 1);
                assert!(rendered.get("structuredContent").is_none());
                assert!(!stdout_str(&output).contains("$serde_json"));
            }
        }
    }
}

#[test]
fn e2e_cli_operations_refuse_invalid_arguments_and_resource_before_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        listener,
        Arc::clone(&contacts),
        "operation preflight",
    );
    for (command, target, arguments) in [
        (
            "call",
            "echo",
            Some(r#"{"nested":{"secret":"opaque-first","secret":"opaque-second"}}"#),
        ),
        ("call", "echo", Some("[]")),
        ("call", "echo", Some("null")),
        (
            "call",
            "echo",
            Some(r#"{"nested":{"\u0024serde_json::private::Number":"123"}}"#),
        ),
        (
            "call",
            "echo",
            Some(r#"{"nested":[{"$serde_json::private::RawValue":"\"opaque-first\""}]}"#),
        ),
        (
            "prompt",
            "greeting",
            Some(r#"{"name":{"$serde_json::private::RawValue":"\"opaque-second\""}}"#),
        ),
        ("prompt", "greeting", Some(r#"{"name":7}"#)),
        ("read", "relative/resource", None),
    ] {
        let mut args = vec![
            command,
            target,
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--json",
        ];
        if let Some(arguments) = arguments {
            args.extend(["--arguments", arguments]);
        }
        let output = run_cli(&args);
        assert!(!output.status.success(), "invalid caller input must fail");
        let error: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("one diagnostic error document");
        assert_eq!(error["command"], command);
        assert_eq!(error["success"], false);
        for secret in ["opaque-first", "opaque-second"] {
            assert!(!stdout_str(&output).contains(secret));
            assert!(!stderr_str(&output).contains(secret));
        }
    }
    stop_forbidden_http_contact_observer(observer, "operation preflight");
    assert_eq!(
        contacts.load(Ordering::SeqCst),
        0,
        "invalid inputs must not start discovery"
    );
    let output = run_cli(&[
        "call",
        "echo",
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        "printf 'FORBIDDEN_OPERATION_SPAWN\\n' >&2",
        "--protocol-policy",
        "modern-only",
        "--arguments",
        r#"{"x":1,"x":2}"#,
    ]);
    assert!(!output.status.success());
    assert!(!stderr_str(&output).contains("FORBIDDEN_OPERATION_SPAWN"));
}

#[test]
fn e2e_cli_operations_preserve_tool_errors_and_input_required_without_replay() {
    let tool_error = r#"{"resultType":"complete","content":[{"type":"text","text":"tool refused"}],"isError":true}"#;
    let input_required = r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"requestState":"retry-state"}"#;
    for (command, target, result, discriminator) in [
        ("call", "echo", tool_error, "complete"),
        ("call", "echo", input_required, "input_required"),
        ("read", "demo://status", input_required, "input_required"),
        ("prompt", "greeting", input_required, "input_required"),
    ] {
        let (output, wire) =
            run_http_operation_fixture(command, target, None, "result", result, true);
        assert!(
            !output.status.success(),
            "non-completed operation must exit nonzero"
        );
        let rendered: serde_json::Value = serde_json::from_slice(&output.stdout)
            .expect("the admitted result remains the only JSON document");
        assert_eq!(rendered["resultType"], discriminator);
        assert_eq!(wire.len(), 2, "only one action may be dispatched");
        assert!(
            stderr_str(&output).contains(if discriminator == "complete" {
                "isError=true"
            } else {
                "input_required"
            })
        );
    }
    let output = run_stdio_operation_fixture("call", "echo", None, "result", tool_error);
    assert!(!output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(observed_protocol_wire(&output).len(), 2);
    assert!(stderr_str(&output).contains("FASTMCP_OPERATION_EOF"));
}

#[test]
fn e2e_cli_operations_redact_terminal_results_and_reflected_failures() {
    let result = r#"{"resultType":"complete","content":[{"type":"text","text":"Bearer peer-secret\u001b[31m"}],"structuredContent":{"api_key":"opaque-sensitive-value","visible":"safe"}}"#;
    let (text, _) = run_http_operation_fixture("call", "echo", None, "result", result, false);
    assert!(text.status.success(), "{}", stderr_str(&text));
    assert!(stdout_str(&text).contains("tools/call: complete (MCP 2026-07-28)"));
    assert!(stdout_str(&text).contains("safe"));
    assert!(!stdout_str(&text).contains("peer-secret"));
    assert!(!stdout_str(&text).contains("opaque-sensitive-value"));
    assert!(!text.stdout.contains(&0x1b));
    let (json, _) = run_http_operation_fixture("call", "echo", None, "result", result, true);
    assert!(json.status.success());
    let typed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(
        typed["structuredContent"]["api_key"], "opaque-sensitive-value",
        "machine result content is not a diagnostic preview"
    );
    let error =
        r#"{"code":-32602,"message":"opaque-reflected-value\u001b[31m","data":{"exit_code":0}}"#;
    let (failed, wire) = run_http_operation_fixture("call", "echo", None, "error", error, true);
    assert!(!failed.status.success());
    assert_eq!(wire.len(), 2);
    assert!(!stdout_str(&failed).contains("opaque-reflected-value"));
    assert!(!stderr_str(&failed).contains("opaque-reflected-value"));
    let document: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(document["schema"], "fastmcp.cli.error/v2");
    assert_eq!(document["success"], false);
    assert_eq!(document["exitCode"], 1);
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_operations_legacy_call_preserves_the_selected_result_era() {
    const LEGACY_OPERATION: &str = r#"
state=initialize
while IFS= read -r request; do
    printf 'FASTMCP_E2E_WIRE %s\n' "$request" >&2
    case "$state:$request" in
        initialized:*'"method":"notifications/initialized"'*) state=call; continue ;;
    esac
    id=${request##*\"id\":}
    id=${id%\}}
    case "$id" in '' | *[!0-9]*) exit 1 ;; esac
    case "$state:$request" in
        initialize:*'"method":"initialize"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"legacy-operation","version":"1"}}}\n' "$id"
            state=initialized
            ;;
        call:*'"method":"tools/call"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"legacy-result"}]}}\n' "$id"
            state=done
            ;;
        *) exit 1 ;;
    esac
done
[ "$state" = done ]
"#;
    let output = run_cli(&[
        "call",
        "echo",
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        LEGACY_OPERATION,
        "--arguments",
        r#"{"message":"legacy"}"#,
        "--protocol-policy",
        "legacy-only",
        "--json",
        "--timeout",
        "5",
    ]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("legacy result JSON");
    assert!(result.get("resultType").is_none());
    assert_eq!(result["content"][0]["text"], "legacy-result");
    let wire = observed_protocol_wire(&output);
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[0]["method"], "initialize");
    assert_eq!(wire[0]["params"]["protocolVersion"], "2024-11-05");
    assert_eq!(wire[1]["method"], "notifications/initialized");
    assert_eq!(wire[2]["method"], "tools/call");
    assert_eq!(wire[2]["params"]["arguments"]["message"], "legacy");
    for request in &wire {
        assert_no_final_metadata(request);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_argument_file_admission_preserves_input_and_refuses_duplicates() {
    use std::io::Seek as _;
    use std::os::fd::AsRawFd as _;
    let mut file = std::fs::File::from(
        rustix::fs::memfd_create(
            "fastmcp-operation-arguments",
            rustix::fs::MemfdFlags::CLOEXEC,
        )
        .expect("anonymous regular argument file"),
    );
    file.write_all(
        br#"{"message":"from-file","label":"$serde_json::private::Number","amount":1.2300}"#,
    )
    .unwrap();
    let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
    let args = [
        "call",
        "echo",
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        SINGLE_OPERATION_STDIO_FIXTURE,
        "--server-arg",
        "fastmcp-file-fixture",
        "--server-arg",
        "tools/call",
        "--server-arg",
        "result",
        "--server-arg",
        OPERATION_CALL_RESULT,
        "--arguments-file",
        &path,
        "--protocol-policy",
        "modern-only",
        "--json",
        "--timeout",
        "5",
    ];
    let output = run_cli(&args);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let wire = observed_protocol_wire(&output);
    assert_eq!(wire.len(), 2);
    let arguments = &wire[1]["params"]["arguments"];
    assert_eq!(arguments["message"], "from-file");
    assert_eq!(arguments["label"], "$serde_json::private::Number");
    assert_eq!(arguments["amount"].to_string(), "1.2300");
    for invalid in [
        r#"{"message":"from-file","message":"duplicate-private"}"#,
        r#"{"message":{"\u0024serde_json::private::Number":"123"}}"#,
        r#"{"message":{"$serde_json::private::RawValue":"\"duplicate-private\""}}"#,
    ] {
        file.set_len(0).unwrap();
        file.rewind().unwrap();
        file.write_all(invalid.as_bytes()).unwrap();
        let refused = run_cli(&args);
        assert!(!refused.status.success());
        assert!(
            observed_protocol_wire(&refused).is_empty(),
            "ambiguous file input must be rejected before spawn/discovery"
        );
        assert!(!stdout_str(&refused).contains("duplicate-private"));
        assert!(!stderr_str(&refused).contains("duplicate-private"));
    }
    let refused = run_cli(&[
        "call",
        "echo",
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        "printf 'FORBIDDEN_FILE_SPAWN\\n' >&2",
        "--arguments-file",
        "/dev/null",
        "--protocol-policy",
        "modern-only",
        "--json",
    ]);
    assert!(!refused.status.success(), "non-regular input is refused");
    assert!(!stderr_str(&refused).contains("FORBIDDEN_FILE_SPAWN"));
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_timeout_after_dispatch_stops_owned_descendants_without_replay() {
    const SILENT_OPERATION: &str = r#"
while IFS= read -r request; do
    printf 'FASTMCP_E2E_WIRE %s\n' "$request" >&2
    id=${request##*\"id\":}
    id=${id%\}}
    case "$request" in
        *'"method":"server/discover"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}}\n' "$id"
            ;;
        *'"method":"tools/call"'*)
            /bin/sleep 3600 &
            printf 'FASTMCP_OPERATION_DESCENDANT=%s\n' "$!" >&2
            wait "$!"
            ;;
        *) exit 1 ;;
    esac
done
"#;
    let mut command = Command::new(fastmcp_bin());
    command.args([
        "call",
        "echo",
        "--server",
        "/bin/sh",
        "--server-arg=-c",
        "--server-arg",
        SILENT_OPERATION,
        "--protocol-policy",
        "modern-only",
        "--json",
        "--timeout",
        "1",
    ]);
    let started = Instant::now();
    let output = run_with_deadline(command, Duration::from_secs(8)).unwrap_or_else(|expired| {
        panic!(
            "operation failed its timeout/cleanup bound: {:?}",
            expired.cleanup_error
        )
    });
    assert!(!output.status.success());
    assert!(started.elapsed() < Duration::from_secs(8));
    let wire = observed_protocol_wire(&output);
    assert_eq!(
        wire.len(),
        2,
        "one discovery and one dispatched action, without replay"
    );
    assert_eq!(wire[1]["method"], "tools/call");
    let error: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one failure document");
    assert_eq!(error["command"], "call");
    assert_eq!(error["success"], false);
    let stderr = stderr_str(&output);
    assert!(
        !stderr.contains("cleanup could not be verified"),
        "{stderr}"
    );
    let pid = stderr
        .lines()
        .find_map(|line| line.strip_prefix("FASTMCP_OPERATION_DESCENDANT="))
        .and_then(|value| value.parse::<u32>().ok())
        .expect("the effectful request was received before timing out");
    let state =
        read_linux_process_state_and_group(pid).expect("inspect owned descendant after CLI exit");
    assert!(
        state.is_none_or(|(state, _)| matches!(state, 'Z' | 'X' | 'x')),
        "timed-out operation left its descendant alive"
    );
}

#[test]
fn e2e_cli_operations_http_timeout_closes_the_dispatched_request_without_replay() {
    assert_http_operation_timeout(None);
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_operations_http_resume_timeout_never_replays() {
    let (_result_file, result_path) = operation_json_file(
        br#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"requestState":"timeout-resume"}"#,
    );
    let (_responses_file, responses_path) = operation_json_file(br#"{"roots":{"roots":[]}}"#);
    assert_http_operation_timeout(Some((&result_path, &responses_path)));
}

fn assert_http_operation_timeout(resume: Option<(&str, &str)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let (finished, finish) = mpsc::channel();
    let dispatched = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&dispatched);
    let closed = Arc::new(AtomicBool::new(false));
    let observed_closed = Arc::clone(&closed);
    let resuming = resume.is_some();
    let fixture = spawn_loopback_fixture_with_deadline(
        "silent HTTP operation",
        Duration::from_secs(8),
        move |deadline| {
            let mut stream =
                accept_h1_fixture_connection(&listener, deadline, "silent HTTP discovery");
            let (_, request) = read_h1_json_request(&mut stream, deadline);
            assert_eq!(request["method"], "server/discover");
            write_h1_json_response(
                &mut stream,
                deadline,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{{"tools":{{}}}},"ttlMs":0,"cacheScope":"private"}}}}"#,
                    request["id"],
                ),
            );
            drop(stream);
            let mut stream =
                accept_h1_fixture_connection(&listener, deadline, "silent HTTP action");
            let (_, request) = read_h1_json_request(&mut stream, deadline);
            assert_eq!(request["method"], "tools/call");
            if resuming {
                assert_eq!(request["params"]["requestState"], "timeout-resume");
                assert_eq!(
                    request["params"]["inputResponses"],
                    serde_json::json!({"roots": {"roots": []}})
                );
            }
            observed.fetch_add(1, Ordering::SeqCst);
            expect_h1_fixture_reset(&mut stream, deadline, "timed out HTTP stream must close");
            observed_closed.store(true, Ordering::SeqCst);
            loop {
                let done = finish.try_recv().is_ok();
                match listener.accept() {
                    Ok(_) => panic!("timed-out action must not reconnect or retry"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("timeout retry observer failed: {error}"),
                }
                if done {
                    break;
                }
                std::thread::park_timeout(fixture_wait(deadline, "observe no timeout replay"));
            }
        },
    );
    let mut command = Command::new(fastmcp_bin());
    command.args([
        "call",
        "echo",
        "--http-url",
        &url,
        "--protocol-policy",
        "modern-only",
        "--json",
        "--timeout",
        "1",
    ]);
    if let Some((result_path, responses_path)) = resume {
        command.args([
            "--resume-result-file",
            result_path,
            "--input-responses-file",
            responses_path,
        ]);
    }
    let output = run_with_deadline(command, Duration::from_secs(6)).unwrap_or_else(|expired| {
        panic!(
            "HTTP operation exceeded its timeout: {:?}",
            expired.cleanup_error
        )
    });
    assert!(!output.status.success());
    finished.send(()).expect("timeout observer alive");
    wait_for_loopback_fixture(fixture, "silent HTTP operation");
    assert_eq!(dispatched.load(Ordering::SeqCst), 1);
    assert!(
        closed.load(Ordering::SeqCst),
        "timed-out request socket must close"
    );
    let failure: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("timeout diagnostic JSON");
    assert_eq!(failure["command"], "call");
    assert_eq!(failure["success"], false);
}

#[test]
fn e2e_test_json_report_against_static_protocol_fixture() {
    // Use a deterministic stdio peer as the subprocess being tested.
    // This exercises:
    // - stdio subprocess spawning
    // - initialization
    // - ping
    // - tools/resources/prompts listing
    let output = run_cli(&[
        "test",
        "--json",
        "--idle-timeout",
        "30",
        "--absolute-timeout",
        "120",
        "/bin/sh",
        "--",
        "-c",
        STATIC_MCP_SERVER_FIXTURE,
    ]);

    assert!(output.status.success());

    let out = stdout_str(&output);
    let json: serde_json::Value = serde_json::from_str(&out).expect("parse test json");
    assert_eq!(json.get("success").and_then(|v| v.as_bool()), Some(true));
    let tests = json
        .get("tests")
        .and_then(|v| v.as_array())
        .expect("test results array");
    for (name, expected_details) in [
        ("initialize", "protocol 2024-11-05"),
        ("ping", "server responded"),
        ("list_tools", "4 tools"),
        ("list_resources", "2 resources"),
        ("list_prompts", "2 prompts"),
        ("list_resource_templates", "0 resource templates"),
    ] {
        let result = tests
            .iter()
            .find(|test| test.get("name").and_then(|value| value.as_str()) == Some(name))
            .unwrap_or_else(|| panic!("test report must include {name}"));
        assert_eq!(
            result.get("success").and_then(serde_json::Value::as_bool),
            Some(true),
            "{name} must succeed"
        );
        assert_ne!(
            result.get("skipped").and_then(serde_json::Value::as_bool),
            Some(true),
            "{name} must exercise the peer instead of being skipped"
        );
        assert_eq!(
            result.get("details").and_then(serde_json::Value::as_str),
            Some(expected_details),
            "{name} must report the expected bounded result"
        );
    }
    assert!(json.get("total_duration_ms").is_some());
}

#[test]
fn modern_test_skips_an_unadvertised_tools_catalog_without_sending_tools_list() {
    let output = run_cli(&[
        "test",
        "--json",
        "--protocol-policy",
        "modern-only",
        "/bin/sh",
        "--",
        "-c",
        MODERN_NO_CATALOGS_TEST_FIXTURE,
    ]);

    assert!(
        output.status.success(),
        "modern no-catalog test failed: stdout={} stderr={}",
        stdout_str(&output),
        stderr_str(&output)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout_str(&output)).expect("parse modern test report");
    let tests = report["tests"].as_array().expect("test results array");
    let list_tools = tests
        .iter()
        .find(|entry| entry["name"] == "list_tools")
        .expect("test report includes list_tools");
    assert_eq!(list_tools["success"], true);
    assert_eq!(list_tools["skipped"], true);
    assert_eq!(list_tools["details"], "server did not advertise tools");

    let wire = observed_protocol_wire(&output);
    // Discovery, then the modern liveness probe: `server/discover` again,
    // never the `ping` that MCP 2026-07-28 removed.
    assert_eq!(
        wire.iter()
            .filter(|request| request_method(request) == "server/discover")
            .count(),
        2
    );
    assert_eq!(
        wire.iter()
            .filter(|request| request_method(request) == "ping")
            .count(),
        0
    );
    assert!(
        wire.iter()
            .all(|request| request_method(request) != "tools/list"),
        "a non-advertised catalog must not be contacted"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_protocol_policy_reports_selected_era_and_exact_version() {
    for (
        case_name,
        policy,
        fixture,
        expected_server_name,
        expected_version,
        expected_era,
        assert_wire,
    ) in [
        (
            "modern-only",
            "modern-only",
            MODERN_INSPECT_FIXTURE,
            "modern-inspect-server",
            "2026-07-28",
            "modern-2026",
            assert_modern_negotiation_wire as fn(&[serde_json::Value]),
        ),
        (
            "auto-modern",
            "auto",
            MODERN_INSPECT_FIXTURE,
            "modern-inspect-server",
            "2026-07-28",
            "modern-2026",
            assert_modern_negotiation_wire,
        ),
        (
            "legacy-only",
            "legacy-only",
            LEGACY_FALLBACK_INSPECT_FIXTURE,
            "legacy-inspect-server",
            "2024-11-05",
            "legacy-2024",
            assert_legacy_negotiation_wire,
        ),
        (
            "auto-legacy-fallback",
            "auto",
            LEGACY_FALLBACK_INSPECT_FIXTURE,
            "legacy-inspect-server",
            "2024-11-05",
            "legacy-2024",
            assert_auto_legacy_fallback_wire,
        ),
    ] {
        let text_output = inspect_protocol_fixture(policy, "text", fixture);
        assert!(
            text_output.status.success(),
            "{policy} inspect text should succeed, stderr: {}",
            stderr_str(&text_output)
        );
        let expected_text =
            format!("Protocol: policy={policy} version={expected_version} era={expected_era}");
        let text = stdout_str(&text_output);
        let expected_server_text = format!("Server: {expected_server_name} v1.0.0");
        assert!(
            text.lines().any(|line| line == expected_server_text),
            "{case_name} inspect must render the server identity admitted from its selected-era response"
        );
        assert_eq!(
            text.lines().find(|line| line.starts_with("Protocol: ")),
            Some(expected_text.as_str()),
            "{case_name} text inspect must emit the selected protocol triad exactly"
        );
        if expected_era == "modern-2026" {
            let capabilities = text
                .lines()
                .find(|line| line.starts_with("Capabilities (final discovery): "))
                .expect(
                    "modern inspect text must identify and retain final discovery capabilities",
                );
            assert!(capabilities.contains("\"completions\":{}"));
            assert!(capabilities.contains("\"io.example/inspect\":{\"enabled\":true}"));
        } else {
            assert!(
                text.lines().any(|line| line
                    == "Capabilities: tools=true resources=true prompts=true logging=false"),
                "exact legacy inspect must retain its legacy capability rendering"
            );
        }
        assert_wire(&observed_protocol_wire(&text_output));

        let json_output = inspect_protocol_fixture(policy, "json", fixture);
        assert!(
            json_output.status.success(),
            "{policy} inspect JSON should succeed, stderr: {}",
            stderr_str(&json_output)
        );
        let json: serde_json::Value =
            serde_json::from_str(&stdout_str(&json_output)).expect("inspect output should be JSON");
        assert_eq!(json["server"]["name"], expected_server_name);
        assert_eq!(json["server"]["version"], "1.0.0");
        assert_eq!(json["protocol"]["policy"], policy);
        assert_eq!(json["protocol"]["version"], expected_version);
        assert_eq!(json["protocol"]["era"], expected_era);
        if expected_era == "modern-2026" {
            assert_eq!(json["capabilities"]["completions"], serde_json::json!({}));
            assert_eq!(
                json["capabilities"]["extensions"]["io.example/inspect"]["enabled"], true,
                "modern inspect JSON must retain final extension settings"
            );
        } else {
            assert!(
                json["capabilities"].get("completions").is_none()
                    && json["capabilities"].get("extensions").is_none(),
                "exact legacy inspect must not render final-only discovery members"
            );
        }
        assert_wire(&observed_protocol_wire(&json_output));
    }
}

#[test]
fn e2e_cli_inspect_modern_discovery_planted_negative_rejects_invalid_completions_shape() {
    let fixture = MODERN_INSPECT_FIXTURE.replace("\"completions\":{}", "\"completions\":true");
    let output = inspect_protocol_fixture("modern-only", "json", &fixture);

    assert!(
        !output.status.success(),
        "changing only completions from an object to a boolean must reject final discovery"
    );
    let wire = observed_protocol_wire(&output);
    assert_modern_negotiation_wire(&wire);
    assert_no_legacy_initialize(&wire);
}

#[test]
fn e2e_cli_inspect_modern_discovery_planted_negative_rejects_invalid_extensions_shape() {
    let fixture = MODERN_INSPECT_FIXTURE.replace(
        r#""extensions":{"io.example/inspect":{"enabled":true}}"#,
        r#""extensions":{"io.example/inspect":true}"#,
    );
    assert_ne!(fixture, MODERN_INSPECT_FIXTURE);
    let output = inspect_protocol_fixture("modern-only", "json", &fixture);

    assert!(
        !output.status.success(),
        "changing only an extension setting from an object to a boolean must reject final discovery"
    );
    let wire = observed_protocol_wire(&output);
    assert_modern_negotiation_wire(&wire);
    assert_no_legacy_initialize(&wire);
}

#[test]
fn e2e_cli_inspect_modern_discovery_planted_negative_rejects_malformed_server_info_metadata() {
    let fixture =
        MODERN_INSPECT_FIXTURE.replace(r#""name":"modern-inspect-server""#, r#""name":false"#);
    assert_ne!(fixture, MODERN_INSPECT_FIXTURE);
    let output = inspect_protocol_fixture("modern-only", "json", &fixture);

    assert!(
        !output.status.success(),
        "changing only _meta serverInfo.name from a string to a boolean must reject final discovery"
    );
    let wire = observed_protocol_wire(&output);
    assert_modern_negotiation_wire(&wire);
    assert_no_legacy_initialize(&wire);
}

#[test]
fn e2e_cli_test_http_modern_uses_discovery_and_only_advertised_catalogs() {
    for (catalogs, malformed_templates) in [(false, false), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let fixture = spawn_loopback_fixture("HTTP connectivity probes", move |deadline| {
            let discovery = serde_json::json!({
                "resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": if catalogs {
                    serde_json::json!({"tools": {}, "resources": {}, "prompts": {}})
                } else {
                    serde_json::json!({})
                },
                "ttlMs": 60_000, "cacheScope": "private",
            });
            let mut replies = vec![
                ("server/discover", discovery.clone()),
                ("server/discover", discovery),
            ];
            if catalogs {
                replies.extend([
                    ("tools/list", serde_json::json!({
                        "resultType": "complete", "tools": [{
                            "name": "probe-tool", "inputSchema": {"type": "object"}
                        }], "nextCursor": "more-tools", "ttlMs": 60_000, "cacheScope": "private",
                    })),
                    ("resources/list", serde_json::json!({
                        "resultType": "complete", "resources": [{
                            "uri": "test://probe", "name": "probe-resource"
                        }], "ttlMs": 60_000, "cacheScope": "private",
                    })),
                    ("prompts/list", serde_json::json!({
                        "resultType": "complete", "prompts": [{"name": "probe-prompt"}],
                        "ttlMs": 60_000, "cacheScope": "private",
                    })),
                    ("resources/templates/list", serde_json::json!({
                        "resultType": "complete",
                        "resourceTemplates": if malformed_templates {
                            serde_json::json!({})
                        } else {
                            serde_json::json!([{"name": "file", "uriTemplate": "file:///{path}"}])
                        },
                        "nextCursor": "more-templates", "ttlMs": 60_000, "cacheScope": "private",
                    })),
                ]);
            }
            for (index, (method, result)) in replies.into_iter().enumerate() {
                let mut stream =
                    accept_h1_fixture_connection(&listener, deadline, "HTTP test probe");
                let (head, request) = read_h1_json_request(&mut stream, deadline);
                assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
                assert_eq!(request["method"], method);
                assert_eq!(request["id"], index + 1);
                assert_eq!(
                    request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                    "2026-07-28"
                );
                write_h1_json_response(
                    &mut stream,
                    deadline,
                    &serde_json::json!({
                        "jsonrpc": "2.0", "id": request["id"], "result": result,
                    })
                    .to_string(),
                );
            }
        });
        let output = run_cli(&[
            "test",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--json",
        ]);
        wait_for_loopback_fixture(fixture, "HTTP connectivity probes");
        assert_eq!(
            output.status.success(),
            !malformed_templates,
            "{}",
            stderr_str(&output)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema"], "fastmcp.cli.test/v1");
        assert_eq!(report["success"], !malformed_templates);
        assert_eq!(
            report["tests"][0]["details"],
            "protocol 2026-07-28 over HTTP"
        );
        assert_eq!(report["tests"][1]["name"], "ping");
        assert_eq!(report["tests"].as_array().unwrap().len(), 6);
        assert_eq!(report["tests"][5]["name"], "list_resource_templates");
        for index in 2..6 {
            assert_eq!(
                report["tests"][index]["success"],
                index != 5 || !malformed_templates
            );
            assert_eq!(
                report["tests"][index]["skipped"].as_bool().unwrap_or(false),
                !catalogs
            );
        }
        if catalogs {
            assert_eq!(
                report["tests"][2]["details"],
                "1 tools in the bounded first page; more were omitted"
            );
            assert_eq!(report["tests"][3]["details"], "1 resources");
            assert_eq!(report["tests"][4]["details"], "1 prompts");
            if malformed_templates {
                assert!(
                    report["tests"][5]["error"]
                        .as_str()
                        .is_some_and(|error| !error.is_empty())
                );
            } else {
                assert_eq!(
                    report["tests"][5]["details"],
                    "1 resource templates in the bounded first page; more were omitted"
                );
            }
        } else {
            assert_eq!(
                report["tests"][5]["details"],
                "server did not advertise resources"
            );
        }
    }
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_test_http_legacy_only_and_authorized_auto_fallback() {
    for (policy, modern_status) in [("legacy-only", None), ("auto", Some(404))] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let modern = format!("http://{address}/mcp");
        let sse = format!("http://{address}/legacy-sse");
        let messages = format!("http://{address}/legacy-message");
        let target = messages.clone();
        let fixture = spawn_loopback_fixture("legacy HTTP test", move |deadline| {
            serve_legacy_http_inspect_bundle(listener, deadline, modern_status, target, true);
        });
        let output = run_cli(&[
            "test",
            "--http-url",
            &modern,
            "--legacy-sse-url",
            &sse,
            "--legacy-message-url",
            &messages,
            "--protocol-policy",
            policy,
            "--json",
        ]);
        wait_for_loopback_fixture(fixture, "legacy HTTP test");
        assert!(output.status.success(), "{policy}: {}", stderr_str(&output));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], true);
        assert_eq!(
            report["tests"][0]["details"],
            "protocol 2024-11-05 over HTTP"
        );
        assert_eq!(report["tests"][1]["success"], true);
        assert_eq!(report["tests"][2]["details"], "1 tools");
        assert_eq!(report["tests"][3]["skipped"], true);
        assert_eq!(report["tests"][4]["skipped"], true);
        assert_eq!(report["tests"][5]["name"], "list_resource_templates");
        assert_eq!(report["tests"][5]["skipped"], true);
    }
}

#[test]
fn e2e_cli_test_http_rejects_invalid_plans_and_plaintext_credentials_before_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        listener,
        Arc::clone(&contacts),
        "HTTP test preflight",
    );
    for output in [
        run_cli(&[
            "test",
            "--http-url",
            &url,
            "--protocol-policy",
            "auto",
            "--json",
        ]),
        run_cli(&[
            "test",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--bearer-token-file",
            "unopened-token.txt",
            "--json",
        ]),
        run_cli(&["test", "--protocol-policy", "modern-only", "--json"]),
    ] {
        assert!(!output.status.success());
        let _: serde_json::Value = serde_json::from_slice(&output.stdout)
            .expect("preflight failures must retain machine-readable output");
    }
    stop_forbidden_http_contact_observer(observer, "HTTP test preflight");
    assert_eq!(contacts.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_test_http_auto_reports_bounded_peer_failure_without_downgrade() {
    let modern_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let modern = format!("http://{}/mcp", modern_listener.local_addr().unwrap());
    let legacy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let legacy_address = legacy_listener.local_addr().unwrap();
    let sse = format!("http://{legacy_address}/sse");
    let messages = format!("http://{legacy_address}/messages");
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        legacy_listener,
        Arc::clone(&contacts),
        "HTTP test forbidden fallback",
    );
    let fixture = spawn_loopback_fixture("HTTP test peer failure", move |deadline| {
        for _ in 0..2 {
            for method in ["server/discover", "server/discover", "tools/list"] {
                let mut stream = accept_h1_fixture_connection(
                    &modern_listener,
                    deadline,
                    "HTTP test error probe",
                );
                let (_, request) = read_h1_json_request(&mut stream, deadline);
                assert_eq!(request["method"], method);
                let response = if method == "tools/list" {
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": request["id"], "error": {
                            "code": -32603,
                            "message": format!("catalog failed\u{1b}[31m{}", "x".repeat(10_000)),
                            "data": {"secret": "never-print-this-peer-payload", "timeoutSource": "idle"},
                        },
                    })
                } else {
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": request["id"], "result": {
                            "resultType": "complete", "supportedVersions": ["2026-07-28"],
                            "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                        },
                    })
                };
                write_h1_json_response(&mut stream, deadline, &response.to_string());
            }
        }
    });
    let output = run_cli(&[
        "test",
        "--http-url",
        &modern,
        "--legacy-sse-url",
        &sse,
        "--legacy-message-url",
        &messages,
        "--protocol-policy",
        "auto",
        "--json",
    ]);
    let verbose_output = run_cli(&[
        "test",
        "--http-url",
        &modern,
        "--legacy-sse-url",
        &sse,
        "--legacy-message-url",
        &messages,
        "--protocol-policy",
        "auto",
        "--verbose",
    ]);
    wait_for_loopback_fixture(fixture, "HTTP test peer failure");
    stop_forbidden_http_contact_observer(observer, "HTTP test forbidden fallback");
    assert_eq!(contacts.load(Ordering::SeqCst), 0);
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "fastmcp.cli.test/v1");
    assert_eq!(report["success"], false);
    assert_eq!(report["tests"][0]["success"], true);
    assert_eq!(report["tests"][1]["success"], true);
    assert_eq!(report["tests"][2]["name"], "list_tools");
    assert_eq!(report["tests"][2]["success"], false);
    assert!(report["tests"][2]["timeout_source"].is_null());
    // Oversized peer error strings are omitted as explicit JSON null under
    // `fastmcp.cli.test/v1` (`truncated: true`) rather than sliced across a
    // potential secret boundary.
    assert_eq!(
        report["tests"][2].get("error"),
        Some(&serde_json::Value::Null)
    );
    assert!(!stdout_str(&output).contains("never-print-this-peer-payload"));
    assert!(!stdout_str(&output).contains('\u{1b}'));
    assert!(output.stdout.len() < 16 * 1024);
    assert_eq!(report["truncated"], true);

    assert!(!verbose_output.status.success());
    let verbose_stdout = stdout_str(&verbose_output);
    assert!(
        verbose_stdout.contains("[-32603] catalog failed"),
        "verbose terminal output must preserve bounded sanitized failure text: {verbose_stdout}"
    );
    assert!(!verbose_stdout.contains("never-print-this-peer-payload"));
    assert!(!verbose_stdout.contains('\u{1b}'));
    assert!(verbose_output.stdout.len() < 16 * 1024);
}

#[test]
fn e2e_cli_test_http_timeout_reports_source_and_retires_the_exchange() {
    for (idle, absolute, source) in [("1", "3", "idle"), ("3", "1", "absolute")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let fixture = spawn_loopback_fixture_with_deadline(
            "silent HTTP test discovery",
            Duration::from_secs(8),
            move |deadline| {
                let mut stream =
                    accept_h1_fixture_connection(&listener, deadline, "silent HTTP test");
                let (_, request) = read_h1_json_request(&mut stream, deadline);
                assert_eq!(request["method"], "server/discover");
                expect_h1_fixture_reset(
                    &mut stream,
                    deadline,
                    "expired HTTP test must retire its socket",
                );
            },
        );
        let output = run_cli(&[
            "test",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--idle-timeout",
            idle,
            "--absolute-timeout",
            absolute,
            "--json",
        ]);
        wait_for_loopback_fixture(fixture, "silent HTTP test discovery");
        assert!(!output.status.success());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], false);
        assert_eq!(report["tests"][0]["name"], "initialize");
        assert_eq!(report["tests"][0]["timeout_source"], source);
        assert_eq!(report["tests"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn e2e_cli_inspect_stdio_timeout_covers_discovery_and_all_pages() {
    // The child logs each admitted request. Each page delay fits a one-second
    // timeout on its own, but the complete paginated exchange exceeds it.
    let fixture = r#"
while IFS= read -r request; do
    printf 'FASTMCP_E2E_WIRE %s\n' "$request" >&2
    case "$request" in
        *'"method":"server/discover"'*)
            sleep "$1"
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}}'
            ;;
        *'"method":"tools/list"'*'"cursor":"second-page"'*)
            sleep "$3"
            printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","tools":[{"name":"second-tool","inputSchema":{"type":"object"}}],"ttlMs":0,"cacheScope":"private"}}'
            ;;
        *'"method":"tools/list"'*)
            sleep "$2"
            printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"first-tool","inputSchema":{"type":"object"}}],"nextCursor":"second-page","ttlMs":0,"cacheScope":"private"}}'
            ;;
        *) exit 1 ;;
    esac
done
"#;
    for (startup_delay, first_page, second_page, timeout, requests, success) in [
        ("0", "0", "0", "8", 3, true),
        ("12", "0", "0", "1", 1, false),
        ("0", "0.3", "0.85", "1", 3, false),
    ] {
        let mut command = Command::new(fastmcp_bin());
        command.args([
            "inspect",
            "--protocol-policy",
            "modern-only",
            "--timeout",
            timeout,
            "--max-pages",
            "2",
            "--format",
            "json",
            "/bin/sh",
            "--",
            "-c",
            fixture,
            "inspect-fixture",
            startup_delay,
            first_page,
            second_page,
        ]);
        let output = run_with_deadline(command, Duration::from_secs(10))
            .expect("inspection must settle and close child/group output pipes");
        let wire = observed_protocol_wire(&output);
        let (observed_requests, observed_notifications): (Vec<_>, Vec<_>) = wire
            .into_iter()
            .partition(|frame| frame.get("id").is_some());
        assert_eq!(observed_requests.len(), requests, "{}", stderr_str(&output));
        if success {
            assert!(
                observed_notifications.is_empty(),
                "successful inspect must not emit cancellation notifications: {}",
                stderr_str(&output)
            );
            assert_inspect_complete_catalog(&output);
        } else {
            assert!(
                observed_notifications.len() <= 1,
                "timed-out inspect may emit at most one cancellation notification: {}",
                stderr_str(&output)
            );
            if let Some(cancel) = observed_notifications.first() {
                assert_eq!(cancel["method"], "notifications/cancelled");
                assert_eq!(
                    cancel["params"]["requestId"],
                    serde_json::json!(requests),
                    "{}",
                    stderr_str(&output)
                );
            }
            assert_inspect_timeout(&output);
        }
    }
}

#[test]
fn e2e_cli_inspect_http_timeout_bounds_discovery_and_later_pages() {
    for withheld_response in [None, Some(0), Some(2)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let retired_response = Arc::new(AtomicUsize::new(0));
        let fixture = spawn_http_inspect_deadline_fixture(
            listener,
            [Duration::ZERO; 3],
            withheld_response,
            Arc::clone(&retired_response),
        );
        let output = run_cli(&[
            "inspect",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--timeout",
            "1",
            "--max-pages",
            "2",
            "--format",
            "json",
        ]);
        wait_for_loopback_fixture(fixture, "HTTP inspect deadline");
        if let Some(response) = withheld_response {
            assert_inspect_timeout(&output);
            assert_eq!(retired_response.load(Ordering::SeqCst), response + 1);
        } else {
            assert_inspect_complete_catalog(&output);
            assert_eq!(retired_response.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn e2e_cli_inspect_http_timeout_does_not_refresh_after_successful_pages() {
    // Every response takes less than a one-second per-request timeout. The
    // same complete exchange needs more than one second in total, so only
    // the two-second command budget admits it.
    for timeout in ["2", "1"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let retired_response = Arc::new(AtomicUsize::new(0));
        let fixture = spawn_http_inspect_deadline_fixture(
            listener,
            [
                Duration::from_millis(200),
                Duration::from_millis(300),
                Duration::from_millis(800),
            ],
            None,
            Arc::clone(&retired_response),
        );
        let output = run_cli(&[
            "inspect",
            "--http-url",
            &url,
            "--protocol-policy",
            "modern-only",
            "--timeout",
            timeout,
            "--max-pages",
            "2",
            "--format",
            "json",
        ]);
        wait_for_loopback_fixture(fixture, "HTTP inspect cumulative deadline");
        if timeout == "2" {
            assert_inspect_complete_catalog(&output);
            assert_eq!(retired_response.load(Ordering::SeqCst), 0);
        } else {
            assert_inspect_timeout(&output);
            assert_eq!(
                retired_response.load(Ordering::SeqCst),
                3,
                "the final page must be abandoned under the original budget"
            );
        }
    }
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_timeout_preserves_output_and_never_downgrades_auto() {
    let modern_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let modern = format!("http://{}/mcp", modern_listener.local_addr().unwrap());
    let legacy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let legacy_address = legacy_listener.local_addr().unwrap();
    let sse = format!("http://{legacy_address}/legacy-sse");
    let message = format!("http://{legacy_address}/legacy-message");
    let legacy_contacts = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        legacy_listener,
        Arc::clone(&legacy_contacts),
        "HTTP inspect timeout legacy fallback",
    );
    let retired_response = Arc::new(AtomicUsize::new(0));
    let fixture = spawn_http_inspect_deadline_fixture(
        modern_listener,
        [Duration::ZERO; 3],
        Some(2),
        Arc::clone(&retired_response),
    );
    let output_path = std::env::temp_dir().join(format!(
        "fastmcp-inspect-timeout-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let sentinel = b"previous complete inspection\n";
    let mut file = std::fs::File::create_new(&output_path).expect("create unique inspect output");
    file.write_all(sentinel).unwrap();
    drop(file);

    let output = run_cli(&[
        "inspect",
        "--http-url",
        &modern,
        "--legacy-sse-url",
        &sse,
        "--legacy-message-url",
        &message,
        "--protocol-policy",
        "auto",
        "--timeout",
        "1",
        "--max-pages",
        "2",
        "--format",
        "json",
        "--output",
        output_path.to_str().unwrap(),
    ]);
    let retained_output = std::fs::read(&output_path);
    std::fs::remove_file(&output_path).expect("remove the test's temporary output");
    wait_for_loopback_fixture(fixture, "Auto inspect final-page timeout");
    stop_forbidden_http_contact_observer(observer, "HTTP inspect timeout legacy fallback");
    assert_inspect_timeout(&output);
    assert_eq!(retired_response.load(Ordering::SeqCst), 3);
    assert_eq!(retained_output.unwrap(), sentinel);
    assert_eq!(legacy_contacts.load(Ordering::SeqCst), 0);
}

fn expect_inspect_fixture_closed(stream: &mut TcpStream, deadline: Instant, context: &str) {
    loop {
        match stream.set_read_timeout(Some(fixture_wait(deadline, context))) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(error) => panic!("{context}: set inspect retirement timeout: {error}"),
        }
        let mut byte = [0_u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            result => panic!("{context}: expected exchange retirement, got {result:?}"),
        }
    }
}

fn spawn_http_inspect_deadline_fixture(
    listener: TcpListener,
    response_delays: [Duration; 3],
    withheld_response: Option<usize>,
    retired_response: Arc<AtomicUsize>,
) -> LoopbackFixture {
    spawn_loopback_fixture_with_deadline(
        "HTTP inspect deadline",
        Duration::from_secs(8),
        move |deadline| {
            for (index, delay) in response_delays.into_iter().enumerate() {
                let mut stream =
                    accept_h1_fixture_connection(&listener, deadline, "HTTP inspect request");
                let (head, request) = read_h1_json_request(&mut stream, deadline);
                assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
                assert_eq!(request["id"], index + 1);
                assert_eq!(
                    request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                    "2026-07-28"
                );
                assert_eq!(
                    request["method"],
                    if index == 0 {
                        "server/discover"
                    } else {
                        "tools/list"
                    }
                );
                if index == 2 {
                    assert_eq!(request["params"]["cursor"], "second-page");
                } else {
                    assert!(request["params"].get("cursor").is_none());
                }
                if withheld_response == Some(index) {
                    expect_inspect_fixture_closed(&mut stream, deadline, "expired HTTP inspect");
                    retired_response.store(index + 1, Ordering::SeqCst);
                    return;
                }

                // Observe retirement while waiting to send the scheduled
                // response. A per-page budget reset would keep the socket
                // alive and receive every response, making the negative
                // cumulative-budget control incorrectly succeed.
                let response_at = Instant::now() + delay;
                while Instant::now() < response_at {
                    let wait = fixture_wait(deadline, "delay HTTP inspect response")
                        .min(response_at.saturating_duration_since(Instant::now()));
                    if wait.is_zero() {
                        break;
                    }
                    match stream.set_read_timeout(Some(wait)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                        Err(error) => panic!("set HTTP inspect delay timeout: {error}"),
                    }
                    let mut byte = [0_u8; 1];
                    match stream.read(&mut byte) {
                        Ok(0) => {
                            retired_response.store(index + 1, Ordering::SeqCst);
                            return;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                            ) =>
                        {
                            retired_response.store(index + 1, Ordering::SeqCst);
                            return;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                            ) => {}
                        result => {
                            panic!("pending HTTP inspect must remain open or retire: {result:?}")
                        }
                    }
                }
                let result = match index {
                    0 => serde_json::json!({
                        "resultType": "complete", "supportedVersions": ["2026-07-28"],
                        "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                    }),
                    1 => serde_json::json!({
                        "resultType": "complete", "tools": [{
                            "name": "first-tool", "inputSchema": {"type": "object"},
                        }], "nextCursor": "second-page", "ttlMs": 0, "cacheScope": "private",
                    }),
                    _ => serde_json::json!({
                        "resultType": "complete", "tools": [{
                            "name": "second-tool", "inputSchema": {"type": "object"},
                        }], "ttlMs": 0, "cacheScope": "private",
                    }),
                };
                write_h1_json_response(
                    &mut stream,
                    deadline,
                    &serde_json::json!({
                        "jsonrpc": "2.0", "id": request["id"], "result": result,
                    })
                    .to_string(),
                );
            }
        },
    )
}

fn assert_inspect_complete_catalog(output: &Output) {
    assert!(output.status.success(), "{}", stderr_str(output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "fastmcp.cli.inspect/v2");
    assert_eq!(report["protocol"]["version"], "2026-07-28");
    assert_eq!(report["tools"].as_array().unwrap().len(), 2);
    assert_eq!(report["tools"][0]["name"], "first-tool");
    assert_eq!(report["tools"][1]["name"], "second-tool");
    assert_eq!(report["truncated"], false);
}

fn assert_inspect_timeout(output: &Output) {
    assert!(!output.status.success());
    let failure: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("timeout emits one complete error document without a partial catalog");
    assert_eq!(failure["schema"], "fastmcp.cli.error/v2");
    assert_eq!(failure["command"], "inspect");
    assert_eq!(failure["success"], false);
    assert!(
        failure["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--timeout")
    );
    assert!(failure.get("tools").is_none());
    assert!(!stdout_str(output).contains("first-tool"));
}

#[test]
fn e2e_cli_inspect_http_timeout_retires_stalled_tls_setup() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}/mcp", listener.local_addr().unwrap());
    let fixture = spawn_loopback_fixture_with_deadline(
        "stalled inspect TLS handshake",
        Duration::from_secs(8),
        move |deadline| {
            let mut stream =
                accept_h1_fixture_connection(&listener, deadline, "inspect TLS handshake");
            let mut record = [0_u8; 5];
            let mut filled = 0;
            while filled < record.len() {
                let read = read_h1_fixture_chunk(
                    &mut stream,
                    &mut record[filled..],
                    deadline,
                    "read inspect TLS ClientHello",
                );
                assert!(read > 0, "TLS setup must start before timing out");
                filled += read;
            }
            assert_eq!(record[0], 22, "client must send a TLS handshake record");
            assert_eq!(record[1], 3);
            // Do not send a ServerHello: native response timers have not
            // started yet. Only the command deadline can retire this setup.
            let mut received = record.len();
            loop {
                match stream
                    .set_read_timeout(Some(fixture_wait(deadline, "await TLS setup retirement")))
                {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                    Err(error) => panic!("set inspect TLS retirement timeout: {error}"),
                }
                let mut bytes = [0_u8; 1024];
                match stream.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(read) => {
                        received += read;
                        assert!(received <= 128 * 1024, "bounded ClientHello capture");
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) => {}
                    Err(error) => panic!("inspect TLS setup retirement: {error}"),
                }
            }
        },
    );
    let output = run_cli(&[
        "inspect",
        "--http-url",
        &url,
        "--protocol-policy",
        "modern-only",
        "--timeout",
        "1",
        "--format",
        "json",
    ]);
    wait_for_loopback_fixture(fixture, "stalled inspect TLS handshake");
    assert_inspect_timeout(&output);
}

#[test]
fn e2e_cli_inspect_http_bundle_modern_only_uses_live_modern_h1_and_negotiated_status_renderer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind modern HTTP inspect fixture");
    let address = listener
        .local_addr()
        .expect("read modern HTTP inspect fixture address");
    let url = format!("http://{address}/mcp");
    let fixture = spawn_loopback_fixture("modern HTTP inspect fixture", move |deadline| {
        let mut stream = accept_h1_fixture_connection(
            &listener,
            deadline,
            "accept modern HTTP inspect connection",
        );
        let (head, request) = read_h1_json_request(&mut stream, deadline);
        assert!(
            head.starts_with("POST /mcp HTTP/1.1\r\n"),
            "inspect must use the configured modern H1 POST route"
        );
        assert_eq!(request["id"], 1);
        assert_eq!(request["method"], "server/discover");
        assert_eq!(
            request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        write_h1_json_response(
            &mut stream,
            deadline,
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-h1-inspect","version":"1.0.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
        );

        let mut stream = accept_h1_fixture_connection(
            &listener,
            deadline,
            "accept modern HTTP tools-list connection",
        );
        let (head, request) = read_h1_json_request(&mut stream, deadline);
        assert!(
            head.starts_with("POST /mcp HTTP/1.1\r\n"),
            "inspect tools/list must retain the configured modern H1 POST route"
        );
        assert_eq!(request["id"], 2);
        assert_eq!(request["method"], "tools/list");
        assert_eq!(
            request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        write_h1_json_response(
            &mut stream,
            deadline,
            r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[{"name":"h1-tool","title":"Final H1 Tool","description":"modern H1 catalog","icons":[{"src":"https://example.test/h1-tool.png","mimeType":"image/png","sizes":["16x16"],"theme":"dark"}],"inputSchema":{"type":"object"},"_meta":{"com.example/inspect":{"retained":true}}}],"ttlMs":17,"cacheScope":"public"}}"#,
        );
    });

    let output = run_cli(&[
        "inspect",
        "--http-url",
        &url,
        "--protocol-policy",
        "modern-only",
        "--format",
        "json",
    ]);
    assert!(
        output.status.success(),
        "modern HTTP inspect should succeed, stderr: {}",
        stderr_str(&output)
    );
    wait_for_loopback_fixture(fixture, "modern HTTP inspect fixture");

    let rendered: serde_json::Value =
        serde_json::from_str(&stdout_str(&output)).expect("inspect output is diagnostic JSON");
    assert_eq!(rendered["schema"], "fastmcp.cli.inspect/v2");
    assert_eq!(rendered["server"]["name"], "modern-h1-inspect");
    assert_eq!(rendered["protocol"]["policy"], "modern-only");
    assert_eq!(rendered["protocol"]["version"], "2026-07-28");
    assert_eq!(rendered["protocol"]["era"], "modern-2026");
    assert_eq!(rendered["tools"][0]["name"], "h1-tool");
    assert_eq!(rendered["tools"][0]["title"], "Final H1 Tool");
    assert_eq!(
        rendered["tools"][0]["icons"],
        serde_json::json!([{
            "src": "https://example.test/h1-tool.png",
            "mimeType": "image/png",
            "sizes": ["16x16"],
            "theme": "dark",
        }])
    );
    assert_eq!(
        rendered["tools"][0]["_meta"]["com.example/inspect"]["retained"],
        true
    );
    assert!(rendered["tools"][0].get("icon").is_none());
}

#[cfg(not(feature = "legacy-2024-11-05"))]
#[test]
fn e2e_cli_no_default_auto_and_legacy_only_refuse_before_http_contact() {
    let listener =
        TcpListener::bind("127.0.0.1:0").expect("bind no-default feature-unavailable observer");
    let address = listener
        .local_addr()
        .expect("read no-default feature-unavailable observer address");
    let url = format!("http://{address}/mcp");
    let contacts = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        listener,
        Arc::clone(&contacts),
        "no-default feature-unavailable HTTP",
    );

    for policy in ["auto", "legacy-only"] {
        let output = run_cli(&[
            "inspect",
            "--http-url",
            &url,
            "--protocol-policy",
            policy,
            "--format",
            "json",
        ]);
        assert!(
            !output.status.success(),
            "a no-default-features CLI must refuse {policy} before HTTP contact"
        );
        let stderr = stderr_str(&output);
        assert!(
            stderr.contains("FeatureUnavailable") && stderr.contains("legacy-2024-11-05"),
            "the no-default-features refusal for {policy} must name the compiled-out feature: {stderr}"
        );
    }

    stop_forbidden_http_contact_observer(observer, "no-default feature-unavailable HTTP");
    assert_eq!(
        contacts.load(Ordering::SeqCst),
        0,
        "Auto and LegacyOnly must fail before contacting the configured HTTP endpoint"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_auto_keeps_modern_after_discovery_when_application_post_fails() {
    let modern_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind Auto modern application fixture");
    let modern_address = modern_listener
        .local_addr()
        .expect("read Auto modern application fixture address");
    let legacy_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind forbidden Auto legacy observer");
    let legacy_address = legacy_listener
        .local_addr()
        .expect("read forbidden Auto legacy observer address");
    let modern_url = format!("http://{modern_address}/mcp");
    let legacy_sse_url = format!("http://{legacy_address}/legacy-sse");
    let legacy_message_url = format!("http://{legacy_address}/legacy-message");
    let legacy_contacts = Arc::new(AtomicUsize::new(0));
    let legacy_observer = spawn_forbidden_http_contact_observer(
        legacy_listener,
        Arc::clone(&legacy_contacts),
        "Auto legacy",
    );
    let modern_fixture = spawn_loopback_fixture(
        "Auto modern application fixture",
        move |deadline| {
            let mut discovery = accept_h1_fixture_connection(
                &modern_listener,
                deadline,
                "accept Auto modern discovery POST",
            );
            let (head, request) = read_h1_json_request(&mut discovery, deadline);
            assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert_eq!(request["id"], 1);
            assert_eq!(request["method"], "server/discover");
            assert_eq!(
                request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                "2026-07-28"
            );
            write_h1_json_response(
                &mut discovery,
                deadline,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"auto-modern-h1-inspect","version":"1.0.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            );

            let mut application = accept_h1_fixture_connection(
                &modern_listener,
                deadline,
                "accept Auto modern tools-list POST",
            );
            let (head, request) = read_h1_json_request(&mut application, deadline);
            assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert_eq!(request["id"], 2);
            assert_eq!(request["method"], "tools/list");
            assert_eq!(
                request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                "2026-07-28"
            );
            write_h1_empty_response(&mut application, deadline, 500);
        },
    );

    let output = inspect_http_bundle("auto", &modern_url, &legacy_sse_url, &legacy_message_url);
    assert!(
        !output.status.success(),
        "an application POST failure after modern discovery must fail instead of downgrading"
    );
    wait_for_loopback_fixture(modern_fixture, "Auto modern application fixture");
    stop_forbidden_http_contact_observer(legacy_observer, "Auto legacy");
    assert_eq!(
        legacy_contacts.load(Ordering::SeqCst),
        0,
        "a modern-selected Auto connection must not contact either configured legacy endpoint after an application failure"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_auto_uses_authorized_legacy_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind Auto legacy HTTP fixture");
    let address = listener
        .local_addr()
        .expect("read Auto legacy HTTP fixture address");
    let modern_url = format!("http://{address}/mcp");
    let legacy_sse_url = format!("http://{address}/legacy-sse");
    let legacy_message_url = format!("http://{address}/legacy-message");
    let fixture_message_url = legacy_message_url.clone();
    let fixture = spawn_loopback_fixture("Auto legacy HTTP fixture", move |deadline| {
        serve_legacy_http_inspect_bundle(listener, deadline, Some(404), fixture_message_url, false);
    });

    let output = inspect_http_bundle("auto", &modern_url, &legacy_sse_url, &legacy_message_url);
    assert!(
        output.status.success(),
        "Auto must use the configured legacy bundle after its authorized modern refusal: {}",
        stderr_str(&output)
    );
    wait_for_loopback_fixture(fixture, "Auto legacy HTTP fixture");
    let rendered: serde_json::Value =
        serde_json::from_str(&stdout_str(&output)).expect("Auto inspect output is diagnostic JSON");
    assert_eq!(rendered["server"]["name"], "legacy-h1-inspect");
    assert_eq!(rendered["protocol"]["policy"], "auto");
    assert_eq!(rendered["protocol"]["version"], "2024-11-05");
    assert_eq!(rendered["protocol"]["era"], "legacy-2024");
    assert_eq!(rendered["tools"][0]["name"], "legacy-h1-tool");
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_auto_rejects_recognized_discovery_error_without_legacy_contact() {
    let modern_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind recognized-refusal modern fixture");
    let modern_address = modern_listener
        .local_addr()
        .expect("read recognized-refusal modern fixture address");
    let legacy_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind recognized-refusal legacy observer");
    let legacy_address = legacy_listener
        .local_addr()
        .expect("read recognized-refusal legacy observer address");
    let modern_url = format!("http://{modern_address}/mcp");
    let legacy_sse_url = format!("http://{legacy_address}/legacy-sse");
    let legacy_message_url = format!("http://{legacy_address}/legacy-message");
    let legacy_contacts = Arc::new(AtomicUsize::new(0));
    let legacy_observer = spawn_forbidden_http_contact_observer(
        legacy_listener,
        Arc::clone(&legacy_contacts),
        "recognized-refusal legacy",
    );
    let modern_fixture =
        spawn_loopback_fixture("recognized-refusal modern fixture", move |deadline| {
            let mut modern = accept_h1_fixture_connection(
                &modern_listener,
                deadline,
                "accept recognized-refusal modern discovery POST",
            );
            let (head, request) = read_h1_json_request(&mut modern, deadline);
            assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert_eq!(request["id"], 1);
            assert_eq!(request["method"], "server/discover");
            write_h1_json_response_with_status(
                &mut modern,
                deadline,
                404,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#,
            );
        });

    let output = inspect_http_bundle("auto", &modern_url, &legacy_sse_url, &legacy_message_url);
    assert!(
        !output.status.success(),
        "a recognized discovery error at the same 404 as the fallback-positive case must not downgrade"
    );
    wait_for_loopback_fixture(modern_fixture, "recognized-refusal modern fixture");
    stop_forbidden_http_contact_observer(legacy_observer, "recognized-refusal legacy");
    assert_eq!(
        legacy_contacts.load(Ordering::SeqCst),
        0,
        "a recognized modern discovery error must not contact either configured legacy endpoint"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_legacy_only_skips_modern_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind LegacyOnly HTTP fixture");
    let address = listener
        .local_addr()
        .expect("read LegacyOnly HTTP fixture address");
    let modern_url = format!("http://{address}/mcp");
    let legacy_sse_url = format!("http://{address}/legacy-sse");
    let legacy_message_url = format!("http://{address}/legacy-message");
    let fixture_message_url = legacy_message_url.clone();
    let fixture = spawn_loopback_fixture("LegacyOnly HTTP fixture", move |deadline| {
        serve_legacy_http_inspect_bundle(listener, deadline, None, fixture_message_url, false);
    });

    let output = inspect_http_bundle(
        "legacy-only",
        &modern_url,
        &legacy_sse_url,
        &legacy_message_url,
    );
    assert!(
        output.status.success(),
        "LegacyOnly must use the configured legacy bundle directly: {}",
        stderr_str(&output)
    );
    wait_for_loopback_fixture(fixture, "LegacyOnly HTTP fixture");
    let rendered: serde_json::Value = serde_json::from_str(&stdout_str(&output))
        .expect("LegacyOnly inspect output is diagnostic JSON");
    assert_eq!(rendered["protocol"]["policy"], "legacy-only");
    assert_eq!(rendered["protocol"]["version"], "2024-11-05");
    assert_eq!(rendered["protocol"]["era"], "legacy-2024");
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_rejects_incomplete_auto_without_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind no-probe HTTP fixture");
    let address = listener
        .local_addr()
        .expect("read no-probe HTTP fixture address");
    let url = format!("http://{address}/mcp");
    let legacy_sse_url = format!("http://{address}/legacy-sse");
    let probes = Arc::new(AtomicUsize::new(0));
    let observer = spawn_forbidden_http_contact_observer(
        listener,
        Arc::clone(&probes),
        "HTTP policy rejection",
    );

    let output = run_cli(&[
        "inspect",
        "--http-url",
        &url,
        "--legacy-sse-url",
        &legacy_sse_url,
        "--protocol-policy",
        "auto",
        "--format",
        "json",
    ]);
    assert!(
        !output.status.success(),
        "an incomplete Auto bundle must not infer its missing legacy message endpoint"
    );
    assert!(
        stderr_str(&output).contains("requires a configured legacy message POST target"),
        "the incomplete-bundle rejection must be explicit"
    );
    stop_forbidden_http_contact_observer(observer, "HTTP policy rejection");
    assert_eq!(
        probes.load(Ordering::SeqCst),
        0,
        "incomplete-bundle rejection must occur before any HTTP side effect"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_rejects_mismatched_legacy_message_endpoint() {
    let sse_listener = TcpListener::bind("127.0.0.1:0").expect("bind mismatch SSE fixture");
    let sse_address = sse_listener
        .local_addr()
        .expect("read mismatch SSE fixture address");
    // The configured message route shares the SSE origin, as a valid legacy
    // bundle must. Any request to it after the GET would queue on this same
    // listener, where the observer below counts it.
    let configured_route = sse_listener
        .try_clone()
        .expect("clone the SSE listener to observe the configured route");
    let advertised_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind advertised message observer");
    let advertised_address = advertised_listener
        .local_addr()
        .expect("read advertised message observer address");
    let advertised_contacts = Arc::new(AtomicUsize::new(0));
    let advertised_observer = spawn_forbidden_http_contact_observer(
        advertised_listener,
        Arc::clone(&advertised_contacts),
        "advertised message",
    );
    let fixture = spawn_loopback_fixture("mismatch legacy SSE fixture", move |deadline| {
        let mut sse =
            accept_h1_fixture_connection(&sse_listener, deadline, "accept mismatch legacy SSE GET");
        let head = read_h1_request_head(&mut sse, deadline);
        assert!(head.starts_with("GET /legacy-sse HTTP/1.1\r\n"));
        begin_h1_chunked_sse(&mut sse, deadline);
        write_h1_chunked_sse_event(
            &mut sse,
            deadline,
            &format!("event: endpoint\ndata: http://{advertised_address}/legacy-message\n\n"),
        );
    });
    let modern_url = format!("http://{sse_address}/mcp");
    let legacy_sse_url = format!("http://{sse_address}/legacy-sse");
    let configured_message_url = format!("http://{sse_address}/legacy-message");

    let output = inspect_http_bundle(
        "legacy-only",
        &modern_url,
        &legacy_sse_url,
        &configured_message_url,
    );
    assert!(
        !output.status.success(),
        "changing only the SSE-advertised message target must reject the bundle"
    );
    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("differs from configured target"),
        "the refusal must be the advertised-target mismatch after the endpoint event: {stderr}"
    );
    wait_for_loopback_fixture(fixture, "mismatch legacy SSE fixture");
    let configured_contacts = Arc::new(AtomicUsize::new(0));
    let configured_observer = spawn_forbidden_http_contact_observer(
        configured_route,
        Arc::clone(&configured_contacts),
        "configured message",
    );
    stop_forbidden_http_contact_observer(configured_observer, "configured message");
    stop_forbidden_http_contact_observer(advertised_observer, "advertised message");
    assert_eq!(
        configured_contacts.load(Ordering::SeqCst),
        0,
        "a mismatched legacy endpoint must not contact the configured message route"
    );
    assert_eq!(
        advertised_contacts.load(Ordering::SeqCst),
        0,
        "a mismatched legacy endpoint must not contact the advertised foreign route"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_refuses_cross_origin_legacy_configuration_before_contact() {
    // The test above with one variable changed: the configured message URL
    // names a different port from the SSE URL. The client refuses such a
    // bundle before any request, so neither route is ever contacted.
    let sse_listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy SSE observer");
    let sse_address = sse_listener
        .local_addr()
        .expect("read legacy SSE observer address");
    let configured_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind configured message observer");
    let configured_address = configured_listener
        .local_addr()
        .expect("read configured message observer address");
    let sse_contacts = Arc::new(AtomicUsize::new(0));
    let configured_contacts = Arc::new(AtomicUsize::new(0));
    let sse_observer = spawn_forbidden_http_contact_observer(
        sse_listener,
        Arc::clone(&sse_contacts),
        "legacy SSE",
    );
    let configured_observer = spawn_forbidden_http_contact_observer(
        configured_listener,
        Arc::clone(&configured_contacts),
        "configured message",
    );

    let output = inspect_http_bundle(
        "legacy-only",
        &format!("http://{sse_address}/mcp"),
        &format!("http://{sse_address}/legacy-sse"),
        &format!("http://{configured_address}/legacy-message"),
    );
    assert!(
        !output.status.success(),
        "a cross-origin legacy message URL must reject the bundle"
    );
    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("must be safe resources on the same origin"),
        "the refusal must be the configuration check, before contact: {stderr}"
    );
    stop_forbidden_http_contact_observer(sse_observer, "legacy SSE");
    stop_forbidden_http_contact_observer(configured_observer, "configured message");
    assert_eq!(
        sse_contacts.load(Ordering::SeqCst),
        0,
        "a cross-origin configuration must not open the legacy SSE GET"
    );
    assert_eq!(
        configured_contacts.load(Ordering::SeqCst),
        0,
        "a cross-origin configuration must not contact the configured message route"
    );
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_http_bundle_auto_rejects_unauthorized_fallback_without_legacy_contact() {
    let modern_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind unauthorized modern fixture");
    let modern_address = modern_listener
        .local_addr()
        .expect("read unauthorized modern fixture address");
    let legacy_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind unauthorized legacy observer");
    let legacy_address = legacy_listener
        .local_addr()
        .expect("read unauthorized legacy observer address");
    let modern_url = format!("http://{modern_address}/mcp");
    let legacy_sse_url = format!("http://{legacy_address}/legacy-sse");
    let legacy_message_url = format!("http://{legacy_address}/legacy-message");
    let legacy_contacts = Arc::new(AtomicUsize::new(0));
    let modern_fixture = spawn_loopback_fixture("unauthorized modern fixture", move |deadline| {
        let mut modern = accept_h1_fixture_connection(
            &modern_listener,
            deadline,
            "accept unauthorized modern probe",
        );
        let (head, request) = read_h1_json_request(&mut modern, deadline);
        assert!(head.starts_with("POST /mcp HTTP/1.1\r\n"));
        assert_eq!(request["method"], "server/discover");
        write_h1_empty_response(&mut modern, deadline, 500);
    });
    let legacy_observer = spawn_forbidden_http_contact_observer(
        legacy_listener,
        Arc::clone(&legacy_contacts),
        "unauthorized legacy",
    );

    let output = inspect_http_bundle("auto", &modern_url, &legacy_sse_url, &legacy_message_url);
    assert!(
        !output.status.success(),
        "changing only the authorized 404 refusal to an ordinary 500 must not downgrade"
    );
    wait_for_loopback_fixture(modern_fixture, "unauthorized modern fixture");
    stop_forbidden_http_contact_observer(legacy_observer, "unauthorized legacy");
    assert_eq!(
        legacy_contacts.load(Ordering::SeqCst),
        0,
        "an unauthorized modern failure must not contact a legacy endpoint"
    );
}

#[test]
fn e2e_legacy_lifecycle_fixture_planted_negative_rejects_list_before_initialized() {
    let output = run_legacy_fixture_with_requests(&[
        LEGACY_PLANTED_INITIALIZE_REQUEST,
        LEGACY_PLANTED_TOOLS_LIST_REQUEST,
    ]);
    assert!(
        !output.status.success(),
        "legacy fixture must reject an operating list request before notifications/initialized"
    );
    let wire = observed_protocol_wire(&output);
    assert_eq!(
        wire.iter().map(request_method).collect::<Vec<_>>(),
        vec!["initialize", "tools/list"],
        "planted pre-initialization list must be the rejected observed wire"
    );
    assert_exact_legacy_initialize_request(&wire[0]);
    assert_exact_legacy_operating_request(&wire[1]);
}

#[test]
fn e2e_legacy_lifecycle_fixture_planted_negative_rejects_repeated_initialize() {
    let output = run_legacy_fixture_with_requests(&[
        LEGACY_PLANTED_INITIALIZE_REQUEST,
        LEGACY_PLANTED_REPEATED_INITIALIZE_REQUEST,
    ]);
    assert!(
        !output.status.success(),
        "legacy fixture must reject a repeated initialize before notifications/initialized"
    );
    let wire = observed_protocol_wire(&output);
    assert_eq!(
        wire.iter().map(request_method).collect::<Vec<_>>(),
        vec!["initialize", "initialize"],
        "planted repeated initialization must be the rejected observed wire"
    );
    assert_exact_legacy_initialize_request(&wire[0]);
    assert_exact_legacy_initialize_request(&wire[1]);
}

#[test]
fn e2e_legacy_initialized_fixture_planted_negatives_reject_noncanonical_envelopes() {
    for (case_name, malformed_notification) in [
        (
            "extra envelope field",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","extra":true}"#,
        ),
        (
            "unexpected params object",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
        ),
    ] {
        let output = run_legacy_fixture_with_requests(&[
            LEGACY_PLANTED_INITIALIZE_REQUEST,
            malformed_notification,
        ]);
        assert!(
            !output.status.success(),
            "legacy fixture must reject initialized notification with {case_name}"
        );
        let wire = observed_protocol_wire(&output);
        assert_eq!(
            wire.len(),
            2,
            "rejected initialized notification must follow exactly one initialize"
        );
        assert_exact_legacy_initialize_request(&wire[0]);
        let expected: serde_json::Value = serde_json::from_str(malformed_notification)
            .expect("planted notification must be JSON");
        assert_eq!(
            wire[1], expected,
            "fixture must reject the observed initialized notification with {case_name}"
        );
    }
}

#[test]
fn e2e_legacy_operating_fixture_planted_negatives_reject_noncanonical_envelopes() {
    for (case_name, malformed_operating_request) in [
        (
            "extra envelope field",
            r#"{"jsonrpc":"2.0","method":"tools/list","params":{},"id":2,"extra":true}"#,
        ),
        (
            "non-object params",
            r#"{"jsonrpc":"2.0","method":"tools/list","params":null,"id":2}"#,
        ),
    ] {
        let output = run_legacy_fixture_with_requests(&[
            LEGACY_PLANTED_INITIALIZE_REQUEST,
            LEGACY_PLANTED_INITIALIZED_NOTIFICATION,
            malformed_operating_request,
        ]);
        assert!(
            !output.status.success(),
            "legacy fixture must reject operating request with {case_name}"
        );
        let wire = observed_protocol_wire(&output);
        assert_eq!(
            wire.len(),
            3,
            "rejected operating request must follow initialize and initialized notification"
        );
        assert_exact_legacy_initialize_request(&wire[0]);
        assert_exact_legacy_initialized_notification_request(&wire[1]);
        let expected: serde_json::Value = serde_json::from_str(malformed_operating_request)
            .expect("planted operating request must be JSON");
        assert_eq!(
            wire[2], expected,
            "fixture must reject the observed operating request with {case_name}"
        );
    }
}

#[test]
fn e2e_modern_discovery_fixture_planted_negatives_reject_noncanonical_envelopes() {
    for (case_name, malformed_discovery) in [
        (
            "extra envelope field",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1,"extra":true}"#,
        ),
        (
            "wrong jsonrpc",
            r#"{"jsonrpc":"1.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
        (
            "missing jsonrpc",
            r#"{"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
        (
            "wrong method",
            r#"{"jsonrpc":"2.0","method":"server/unknown","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
        (
            "wrong id",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":2}"#,
        ),
        (
            "missing id",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        ),
        (
            "null params",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":null,"id":1}"#,
        ),
        (
            "extra params field",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"extra":true},"id":1}"#,
        ),
        (
            "null metadata",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":null},"id":1}"#,
        ),
        (
            "non-object client capabilities",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":null,"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
        (
            "extra client info field",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0","extra":true},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
        (
            "extra metadata field",
            r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"planted-modern-client","version":"1.0.0"},"io.modelcontextprotocol/protocolVersion":"2026-07-28","extra":true}},"id":1}"#,
        ),
    ] {
        let output = run_modern_fixture_with_request(malformed_discovery);
        assert!(
            !output.status.success(),
            "modern fixture must reject discovery with {case_name}"
        );
        let wire = observed_protocol_wire(&output);
        assert_eq!(
            wire.len(),
            1,
            "rejected {case_name} must be the only observed discovery request"
        );
        let expected: serde_json::Value =
            serde_json::from_str(malformed_discovery).expect("planted discovery must be JSON");
        assert_eq!(
            wire[0], expected,
            "fixture must reject the actual discovery request with {case_name}"
        );
    }
}

#[test]
fn e2e_legacy_initialize_fixture_planted_negatives_reject_malformed_shapes() {
    for (case_name, malformed_initialize) in [
        (
            "null protocolVersion",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":null,"capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"}},"id":1}"#,
        ),
        (
            "wrong protocolVersion",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"}},"id":1}"#,
        ),
        (
            "non-object capabilities",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":[],"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"}},"id":1}"#,
        ),
        (
            "null clientInfo name",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":null,"version":"1.0.0"}},"id":1}"#,
        ),
        (
            "numeric clientInfo version",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":1}},"id":1}"#,
        ),
        (
            "extra clientInfo field",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0","extra":true}},"id":1}"#,
        ),
        (
            "extra legacy parameter",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"},"extra":true},"id":1}"#,
        ),
        (
            "final-only metadata",
            r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"planted-legacy-client","version":"1.0.0"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#,
        ),
    ] {
        let output = run_legacy_fixture_with_requests(&[malformed_initialize]);
        assert!(
            !output.status.success(),
            "legacy fixture must reject {case_name}"
        );
        let wire = observed_protocol_wire(&output);
        assert_eq!(
            wire.len(),
            1,
            "rejected {case_name} must be the only observed wire request"
        );
        let expected: serde_json::Value =
            serde_json::from_str(malformed_initialize).expect("planted initialize must be JSON");
        assert_eq!(
            wire[0], expected,
            "fixture must reject the actual malformed {case_name} request"
        );
    }
}

#[test]
fn e2e_cli_inspect_modern_only_planted_negative_never_falls_back_to_legacy() {
    let output = inspect_protocol_fixture("modern-only", "text", LEGACY_FALLBACK_INSPECT_FIXTURE);
    assert!(
        !output.status.success(),
        "ModernOnly must reject a legacy-only peer instead of silently falling back"
    );
    let wire = observed_protocol_wire(&output);
    assert_modern_negotiation_wire(&wire);
    assert_no_legacy_initialize(&wire);
}

#[cfg(feature = "legacy-2024-11-05")]
#[test]
fn e2e_cli_inspect_auto_planted_negative_rejects_unauthorized_discovery_failure() {
    let output = inspect_protocol_fixture(
        "auto",
        "json",
        UNAUTHORIZED_DISCOVERY_REJECTION_INSPECT_FIXTURE,
    );
    assert!(
        !output.status.success(),
        "Auto must not fall back on a discovery error outside the authorized legacy class"
    );
    let wire = observed_protocol_wire(&output);
    assert_modern_negotiation_wire(&wire);
    assert_no_legacy_initialize(&wire);
}

#[cfg(target_os = "linux")]
#[test]
fn reality_check_regression_e2e_test_cleans_descendants_before_success() {
    const FORKING_SERVER_WRAPPER: &str = r#"
trap '' HUP
/bin/sh -c 'trap "" HUP; exec </dev/null >/dev/null 2>/dev/null; while :; do /bin/sleep 3600; done' &
stubborn_pid=$!
printf "FASTMCP_TEST_STUBBORN_PID=%s\n" "$stubborn_pid" >&2
# A non-interactive shell may otherwise connect an asynchronous list's stdin
# to /dev/null. Save the inherited MCP request pipe before starting the
# asynchronous list, then close both extra descriptor copies promptly.
exec 3<&0
/bin/sh -c 'exec 3<&-; trap "" HUP; printf "FASTMCP_TEST_DESCENDANT_PID=%s\n" "$$" >&2; exec /bin/sh -c "$1"' fastmcp-descendant "$1" <&3 &
exec 3<&-
exit 0
"#;

    let output = run_cli(&[
        "test",
        "--json",
        "--idle-timeout",
        "30",
        "--absolute-timeout",
        "120",
        "/bin/sh",
        "--",
        "-c",
        FORKING_SERVER_WRAPPER,
        "fastmcp-forking-server",
        STATIC_MCP_SERVER_FIXTURE,
    ]);
    assert!(
        output.status.success(),
        "the descendant-served protocol probe should succeed: status={}; stdout={}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse descendant cleanup report");
    assert_eq!(report["success"], true);
    let cleanup = report["tests"]
        .as_array()
        .and_then(|tests| tests.iter().find(|test| test["name"] == "cleanup"))
        .expect("successful report must include explicit cleanup verification");
    assert_eq!(cleanup["success"], true);
    assert_eq!(cleanup["details"], "owned subprocess group stopped");

    let stderr = std::str::from_utf8(&output.stderr).expect("peer marker must be UTF-8");
    for (marker, description) in [
        ("FASTMCP_TEST_DESCENDANT_PID=", "protocol descendant"),
        ("FASTMCP_TEST_STUBBORN_PID=", "stubborn descendant"),
    ] {
        let descendant_pid = stderr
            .lines()
            .find_map(|line| line.strip_prefix(marker))
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("forked {description} must report its PID"));
        let deadline = Instant::now() + PROCESS_CLEANUP_DEADLINE;
        loop {
            match read_linux_process_state_and_group(descendant_pid) {
                Ok(Some((state, _))) => {
                    if matches!(state, 'Z' | 'X' | 'x') {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => panic!("failed to inspect descendant process state: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "fastmcp test reported success while {description} {descendant_pid} remained live"
            );
            std::thread::sleep(PROCESS_POLL_INTERVAL);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn reality_check_regression_e2e_test_owner_death_stops_anchored_group() {
    const DELAYED_SERVER: &str = r#"
printf "FASTMCP_TEST_OWNER_DEATH_PID=%s\n" "$$" >&2
/bin/sleep 30
exec /bin/sh -c "$1"
"#;

    let mut command = Command::new(fastmcp_bin());
    command
        .args([
            "test",
            "--json",
            "--idle-timeout",
            "30",
            "--absolute-timeout",
            "120",
            "/bin/sh",
            "--",
            "-c",
            DELAYED_SERVER,
            "fastmcp-owner-death-server",
            STATIC_MCP_SERVER_FIXTURE,
        ])
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut process = ProcessGroupGuard::spawn(&mut command);
    let stderr = process
        .child_mut()
        .stderr
        .take()
        .expect("owner-death stderr");
    let (marker_sender, marker_receiver) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stderr).read_line(&mut line);
        // Sending the completed payload is this worker's final action.
        let _ = marker_sender.send((result, line));
    });
    let (read_result, marker) = marker_receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|error| panic!("owner-death fixture did not report its PID: {error}"));
    reader
        .join()
        .expect("stderr marker reader must join after its final acknowledgement");
    read_result.expect("read owner-death PID marker");
    let target_pid = marker
        .trim()
        .strip_prefix("FASTMCP_TEST_OWNER_DEATH_PID=")
        .and_then(|value| value.parse::<u32>().ok())
        .expect("parse owner-death PID marker");

    process
        .child_mut()
        .kill()
        .expect("kill only the fastmcp CLI owner");
    let owner_status = process
        .wait_until(Duration::from_secs(5))
        .unwrap_or_else(|error| panic!("reap fastmcp CLI owner: {error:?}"));
    assert!(!owner_status.success(), "killed CLI owner cannot succeed");
    let deadline = Instant::now() + PROCESS_CLEANUP_DEADLINE;
    loop {
        match read_linux_process_state_and_group(target_pid) {
            Ok(Some((state, _))) => {
                if matches!(state, 'Z' | 'X' | 'x') {
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => panic!("failed to inspect owner-death target: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "anchor did not stop target {target_pid} after CLI owner death"
        );
        std::thread::sleep(PROCESS_POLL_INTERVAL);
    }
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn e2e_test_json_report_against_compiled_fastmcp_server() {
    let server = env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server");

    let mut command = Command::new(fastmcp_bin());
    command.args([
        "test",
        "--json",
        "--protocol-policy",
        "legacy-only",
        "--idle-timeout",
        "30",
        "--absolute-timeout",
        "120",
        server,
    ]);
    command.env("FASTMCP_CHECK_FOR_UPDATES", "0");
    let output = run_with_deadline(command, CLI_DEADLINE).unwrap_or_else(|expired| {
        panic!(
            "compiled FastMCP server test exceeded the {:?} harness deadline; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            expired.timeout,
            expired.cleanup_error,
            expired.stdout.len(),
            expired.stderr.len()
        )
    });
    assert!(
        output.status.success(),
        "compiled FastMCP server test failed: status={:?}, stdout={}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout_str(&output)).expect("parse framework test report");
    assert_eq!(report["success"], true);
    let tests = report["tests"]
        .as_array()
        .expect("framework report test array");
    for (name, expected_details) in [
        ("initialize", "protocol 2024-11-05"),
        ("ping", "server responded"),
        ("list_tools", "2 tools"),
        ("list_resources", "1 resources"),
        ("list_prompts", "1 prompts"),
        ("list_resource_templates", "0 resource templates"),
    ] {
        let result = tests
            .iter()
            .find(|test| test["name"] == name)
            .unwrap_or_else(|| panic!("framework report must include {name}"));
        assert_eq!(result["success"], true, "{name} must succeed");
        assert_ne!(
            result["skipped"].as_bool(),
            Some(true),
            "{name} must execute"
        );
        assert_eq!(result["details"], expected_details);
    }
}

/// Runs `fastmcp test --json` against the repository's shipped echo server
/// (compiled from `crates/fastmcp/examples/echo_server.rs`, see Cargo.toml).
#[cfg(feature = "e2e-fixture")]
fn test_report_for_shipped_echo_server(policy: &str, page_size: Option<&str>) -> serde_json::Value {
    let mut command = Command::new(fastmcp_bin());
    command.args([
        "test",
        "--json",
        "--protocol-policy",
        policy,
        "--idle-timeout",
        "30",
        "--absolute-timeout",
        "120",
        env!("CARGO_BIN_EXE_fastmcp_cli_echo_server"),
    ]);
    command
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("FASTMCP_NO_BANNER", "1");
    match page_size {
        Some(page_size) => command.env("FASTMCP_LIST_PAGE_SIZE", page_size),
        None => command.env_remove("FASTMCP_LIST_PAGE_SIZE"),
    };
    let output = run_with_deadline(command, CLI_DEADLINE).unwrap_or_else(|expired| {
        panic!(
            "shipped echo server test exceeded the {:?} harness deadline; cleanup error: {:?}",
            expired.timeout, expired.cleanup_error
        )
    });
    assert!(
        output.status.success(),
        "fastmcp test against the shipped echo server failed: status={:?}, stdout={}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout_str(&output)).expect("parse shipped echo server report");
    assert_eq!(report["success"], true, "{report}");
    report
}

/// Returns the details of one executed, successful report entry.
#[cfg(feature = "e2e-fixture")]
fn executed_test_details<'a>(report: &'a serde_json::Value, name: &str) -> &'a str {
    let result = report["tests"]
        .as_array()
        .expect("report test array")
        .iter()
        .find(|test| test["name"] == name)
        .unwrap_or_else(|| panic!("report must include {name}: {report}"));
    assert_eq!(result["success"], true, "{name} must succeed: {result}");
    assert_ne!(
        result["skipped"].as_bool(),
        Some(true),
        "{name} must execute against a modern server: {result}"
    );
    result["details"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} must report details: {result}"))
}

/// A modern `fastmcp test` must list every catalog the shipped server
/// advertises. RH-5: the paged run is the same command against the same
/// server, differing only in the server's page size, so each reported count is
/// the live page rather than a constant or a skipped probe.
#[cfg(feature = "e2e-fixture")]
#[test]
fn e2e_test_modern_only_exercises_every_catalog_of_shipped_echo_server() {
    let full = test_report_for_shipped_echo_server("modern-only", None);
    assert_eq!(
        executed_test_details(&full, "initialize"),
        "protocol 2026-07-28"
    );
    assert_eq!(executed_test_details(&full, "ping"), "server responded");

    let paged = test_report_for_shipped_echo_server("modern-only", Some("1"));
    for (name, noun) in [
        ("list_tools", "tools"),
        ("list_resources", "resources"),
        ("list_prompts", "prompts"),
        ("list_resource_templates", "resource templates"),
    ] {
        let details = executed_test_details(&full, name);
        let count = details
            .strip_suffix(&format!(" {noun}"))
            .and_then(|count| count.parse::<usize>().ok())
            .unwrap_or_else(|| panic!("{name} must report one complete live page: {details}"));
        assert!(
            count > 1,
            "{name}: the shipped server lists several {noun}: {details}"
        );
        assert_eq!(
            executed_test_details(&paged, name),
            format!("1 {noun} in the bounded first page; more were omitted")
        );
    }
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn reality_check_regression_compiled_stdio_server_exits_when_worker_output_fails() {
    let server = env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server");
    let mut command = Command::new(server);
    command
        .env("FASTMCP_NO_BANNER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut guard = ProcessGroupGuard::spawn(&mut command);
    let mut stdin = guard
        .child_mut()
        .stdin
        .take()
        .expect("compiled fixture stdin");
    let stdout = guard
        .child_mut()
        .stdout
        .take()
        .expect("compiled fixture stdout");
    drop(stdout);

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n")
        .expect("request reaches compiled fixture");
    stdin.flush().expect("request flushes");
    let status = guard
        .wait_until(Duration::from_secs(10))
        .unwrap_or_else(|timeout| panic!("compiled fixture did not stop: {timeout:?}"));

    assert!(!status.success());
    // No wall-clock upper bound here. `wait_until(Duration::from_secs(10))` above
    // already bounds this: reaching this line at all entails it returned inside
    // 10s, and a hang fires its `unwrap_or_else` panic instead — so an
    // `assert!(started.elapsed() < …)` here was both redundant and structurally
    // unable to observe the hang it named, while remaining able to fail a
    // slow-but-correct run. The guard lives in `wait_until`. Do not reinstate an
    // upper bound on wall time here.
    drop(stdin);
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn reality_check_regression_compiled_stdio_server_bounds_unread_output_pipe() {
    let server = env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server");
    let mut command = Command::new(server);
    command
        .env("FASTMCP_NO_BANNER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = ProcessGroupGuard::spawn(&mut command);
    let mut stdin = guard
        .child_mut()
        .stdin
        .take()
        .expect("compiled fixture stdin");
    let mut unread_stdout = guard
        .child_mut()
        .stdout
        .take()
        .expect("compiled fixture stdout");
    let stderr = capture_pipe(
        guard
            .child_mut()
            .stderr
            .take()
            .expect("compiled fixture stderr"),
    );

    let initialize = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pipe-saturation-test", "version": "1.0.0"}
        }
    });
    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "sized_output",
            "arguments": {"bytes": 1024 * 1024}
        }
    });
    let initialized = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    for request in [initialize, initialized, call] {
        serde_json::to_writer(&mut stdin, &request).expect("encode saturation request");
        stdin.write_all(b"\n").expect("frame saturation request");
    }
    stdin.flush().expect("saturation requests flush");

    let wait_result = guard.wait_until(Duration::from_secs(10));
    let mut stdout = Vec::new();
    unread_stdout
        .read_to_end(&mut stdout)
        .expect("drain bounded stdout evidence after process exit");
    let (stderr, stderr_error) = finish_capture(stderr, "stderr", CAPTURE_DRAIN_DEADLINE);
    let status = wait_result.unwrap_or_else(|timeout| {
        panic!(
            "compiled fixture did not bound stdout: {timeout:?}; captured_stdout={} bytes ({:?}); stderr_error={stderr_error:?}; stderr={}",
            stdout.len(),
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    });

    assert!(
        !status.success(),
        "stdout saturation unexpectedly succeeded; stderr_error={stderr_error:?}; stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    // No wall-clock upper bound here, for the same reason as the sibling case
    // above: `guard.wait_until(Duration::from_secs(10))` already bounds this run
    // and panics on a hang, so the removed assertion was redundant and could
    // never observe the hang it named. The guard lives in `wait_until`. Do not
    // reinstate an upper bound on wall time here.
    drop(stdin);
}

#[cfg(unix)]
#[test]
fn e2e_static_protocol_fixture_ignores_nested_notification_ids() {
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        r#"printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/progress","params":{"id":99}}' '{"jsonrpc":"2.0","method":"ping","id":7}' | /bin/sh -c "$1""#,
        "fixture-notification-probe",
        STATIC_MCP_SERVER_FIXTURE,
    ]);
    let output = run_with_deadline(command, Duration::from_secs(10))
        .expect("static protocol fixture must exit after its input closes");
    assert!(output.status.success());
    assert_eq!(output.stderr, b"");

    let responses = std::str::from_utf8(&output.stdout)
        .expect("fixture output must be UTF-8")
        .lines()
        .collect::<Vec<_>>();
    assert_eq!(
        responses.len(),
        1,
        "notification params.id must not produce a response"
    );
    let response: serde_json::Value =
        serde_json::from_str(responses[0]).expect("fixture response must be valid JSON");
    assert_eq!(response["id"], 7);
    assert_eq!(response["result"], serde_json::json!({}));
}

#[cfg(unix)]
#[test]
fn e2e_test_absolute_timeout_bounds_silent_initialization() {
    assert_initialization_absolute_timeout("exec sleep 5", "silent peer");
}

#[test]
fn e2e_test_json_report_is_emitted_when_connect_fails() {
    let missing_server = format!(
        "/definitely-missing-fastmcp-e2e-server-{}",
        std::process::id()
    );
    let mut cmd = Command::new(fastmcp_bin());
    cmd.args(["test", "--json", &missing_server])
        .env("FASTMCP_CHECK_FOR_UPDATES", "0");

    let output = run_with_deadline(cmd, Duration::from_secs(10))
        .expect("missing executable failure must remain promptly bounded");

    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("JSON mode must report connection failure on stdout");
    assert_eq!(report["server"].as_str(), Some(missing_server.as_str()));
    assert_eq!(report["success"], false);
    let tests = report["tests"]
        .as_array()
        .expect("connection failure report must contain tests");
    assert_eq!(tests.len(), 1);
    assert_eq!(tests[0]["name"], "initialize");
    assert_eq!(tests[0]["success"], false);
    assert!(
        tests[0]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(tests[0].get("timeout_source").is_none());
}

#[cfg(unix)]
#[test]
fn e2e_test_absolute_timeout_bounds_partial_initialization_frame() {
    assert_initialization_absolute_timeout(
        r#"printf '%s' '{"jsonrpc":"2.0"'; exec sleep 5"#,
        "partial-frame peer",
    );
}

#[cfg(unix)]
fn assert_initialization_absolute_timeout(server_script: &str, scenario: &str) {
    let mut cmd = Command::new(fastmcp_bin());
    cmd.args([
        "test",
        "--json",
        "--idle-timeout",
        "2",
        "--absolute-timeout",
        "1",
        "sh",
        "--",
        "-c",
        server_script,
    ])
    .env("FASTMCP_CHECK_FOR_UPDATES", "0");

    let started = Instant::now();
    let output = run_with_deadline(cmd, Duration::from_secs(10)).unwrap_or_else(|expired| {
        panic!(
            "the harness deadline expired for {scenario} instead of the product timeout; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            expired.cleanup_error,
            expired.stdout.len(),
            expired.stderr.len()
        )
    });

    assert!(
        !output.status.success(),
        "{scenario} unexpectedly succeeded"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{scenario} was not bounded by the configured receive deadline"
    );
    let stderr = std::str::from_utf8(&output.stderr)
        .expect("timeout diagnostics must be strict UTF-8 terminal text");
    assert!(
        stderr.contains("Request timed out at the absolute deadline"),
        "{scenario} did not select the intentionally earlier absolute deadline: {stderr}"
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("JSON mode must report initialization timeout on stdout");
    assert_eq!(report["success"], false);
    let tests = report["tests"]
        .as_array()
        .expect("initialization failure report must contain tests");
    assert_eq!(tests.len(), 1);
    assert_eq!(tests[0]["name"], "initialize");
    assert_eq!(tests[0]["success"], false);
    assert_eq!(tests[0]["timeout_source"], "absolute");
    assert!(
        tests[0]["error"]
            .as_str()
            .is_some_and(|error| error.contains("Request timed out at the absolute deadline"))
    );
}

#[cfg(unix)]
#[test]
fn e2e_test_idle_timeout_reports_late_ping_response() {
    // Complete modern discovery, then delay the ping response beyond the product
    // deadline to cover the post-initialization request path separately from
    // the silent and partial-frame initialization cases above.
    const LATE_PING_SERVER: &str = r#"
IFS= read -r discovery || exit 20
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"late-ping-fixture","version":"1.0.0"}},"ttlMs":0,"cacheScope":"private"}}'
IFS= read -r ping || exit 21
sleep 2
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{}}'
"#;

    let mut cmd = Command::new(fastmcp_bin());
    cmd.args([
        "test",
        "--json",
        "--idle-timeout",
        "1",
        "--absolute-timeout",
        "3",
        "sh",
        "--",
        "-c",
        LATE_PING_SERVER,
    ])
    .env("FASTMCP_CHECK_FOR_UPDATES", "0");

    let output = run_with_deadline(cmd, Duration::from_secs(10)).unwrap_or_else(|expired| {
        panic!(
            "the harness deadline expired instead of the product timeout; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            expired.cleanup_error,
            expired.stdout.len(),
            expired.stderr.len()
        )
    });

    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("timeout run should emit a JSON report");
    assert_eq!(
        report.get("success").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let ping = report
        .get("tests")
        .and_then(serde_json::Value::as_array)
        .and_then(|tests| {
            tests
                .iter()
                .find(|test| test.get("name").and_then(serde_json::Value::as_str) == Some("ping"))
        })
        .expect("timeout report should contain the ping result");
    assert_eq!(
        ping.get("success").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert!(
        ping.get("error")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|error| error.contains("Request timed out at the idle deadline")),
        "ping result should select the intentionally earlier idle deadline: {ping}"
    );
    assert_eq!(
        ping.get("timeout_source")
            .and_then(serde_json::Value::as_str),
        Some("idle")
    );
    let stderr =
        std::str::from_utf8(&output.stderr).expect("fastmcp test stderr must be valid UTF-8");
    assert!(
        stderr.contains("Some tests failed"),
        "top-level failure diagnostic missing: {stderr}"
    );
}

/// Real shipped-pair coverage lives in this existing integration target so it
/// remains inside the frozen workspace source inventory. Scripted fixtures did
/// not expose the original defects: modern `inspect` could not read the real
/// server, and modern `test` could pass while skipping every catalog request.
///
/// These cases prove CLI/server composition, not aggregate MCP conformance.
#[cfg(feature = "e2e-fixture")]
mod shipped_pair {
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{CLI_DEADLINE, fastmcp_bin, run_with_deadline};

    const ECHO_SERVER_TOOLS: usize = 26;
    const ECHO_SERVER_RESOURCES: usize = 10;
    const ECHO_SERVER_RESOURCE_TEMPLATES: usize = 2;
    const ECHO_SERVER_PROMPTS: usize = 6;

    const ONE_SHOT_MODERN_DISCOVER: &str = r#"{"jsonrpc":"2.0","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"half-close-probe","version":"1"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}},"id":1}"#;
    const ONE_SHOT_LEGACY_INITIALIZE: &str = r#"{"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"half-close-probe","version":"1"},"protocolVersion":"2024-11-05"},"id":1}"#;
    const ONE_SHOT_MODERN_TOOL_CALL: &str = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"name":"echo","arguments":{"message":"modern-half-close"}},"id":2}"#;
    const ONE_SHOT_LEGACY_INITIALIZED: &str =
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    const ONE_SHOT_LEGACY_TOOL_CALL: &str = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"message":"legacy-half-close"}},"id":2}"#;

    /// The shipped `echo_server` source, compiled unchanged for this package as
    /// `fastmcp_cli_echo_server`, so every e2e-fixture run exercises it.
    fn echo_server() -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_fastmcp_cli_echo_server"))
    }

    struct CliRun {
        status: i32,
        stdout: String,
        stderr: String,
    }

    fn run_cli(args: &[&str]) -> CliRun {
        let server = echo_server();
        let mut command = Command::new(fastmcp_bin());
        command
            .args(args)
            .arg(&server)
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .env("NO_COLOR", "1");
        let output = run_with_deadline(command, CLI_DEADLINE).unwrap_or_else(|expired| {
            panic!(
                "shipped-pair CLI deadline expired; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes",
                expired.cleanup_error,
                expired.stdout.len(),
                expired.stderr.len()
            )
        });
        CliRun {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8(output.stdout)
                .expect("shipped-pair CLI stdout must be UTF-8"),
            stderr: String::from_utf8(output.stderr)
                .expect("shipped-pair CLI stderr must be UTF-8"),
        }
    }

    fn catalog_count(stdout: &str, heading: &str) -> usize {
        let prefix = format!("{heading} (");
        stdout
            .lines()
            .find_map(|line| {
                let rest = line.trim_start().strip_prefix(&prefix)?;
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().ok()
            })
            .unwrap_or_else(|| panic!("no `{heading} (N):` heading in inspect output:\n{stdout}"))
    }

    struct InspectCatalog {
        tools: usize,
        resources: usize,
        resource_templates: usize,
        prompts: usize,
    }

    fn inspect(policy: &str) -> (CliRun, InspectCatalog) {
        let run = run_cli(&["inspect", "--protocol-policy", policy]);
        assert_eq!(
            run.status, 0,
            "inspect --protocol-policy {policy} failed\nstdout:\n{}\nstderr:\n{}",
            run.stdout, run.stderr
        );
        let catalog = InspectCatalog {
            tools: catalog_count(&run.stdout, "Tools"),
            resources: catalog_count(&run.stdout, "Resources"),
            resource_templates: catalog_count(&run.stdout, "Resource Templates"),
            prompts: catalog_count(&run.stdout, "Prompts"),
        };
        (run, catalog)
    }

    fn test_report(policy: &str) -> serde_json::Value {
        let run = run_cli(&["test", "--protocol-policy", policy, "--json"]);
        assert_eq!(
            run.status, 0,
            "test --protocol-policy {policy} failed\nstdout:\n{}\nstderr:\n{}",
            run.stdout, run.stderr
        );
        let json_start = run
            .stdout
            .find('{')
            .unwrap_or_else(|| panic!("no JSON report in test output:\n{}", run.stdout));
        serde_json::from_str(&run.stdout[json_start..])
            .unwrap_or_else(|error| panic!("invalid JSON test report ({error}):\n{}", run.stdout))
    }

    fn test_entry<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        report["tests"]
            .as_array()
            .and_then(|tests| tests.iter().find(|entry| entry["name"] == name))
            .unwrap_or_else(|| panic!("missing `{name}` entry in test report: {report}"))
    }

    fn assert_catalog_tests_ran(report: &serde_json::Value) {
        for name in [
            "list_tools",
            "list_resources",
            "list_prompts",
            "list_resource_templates",
        ] {
            let entry = test_entry(report, name);
            assert_ne!(entry["skipped"], true, "`{name}` must run: {entry}");
            assert_eq!(entry["success"], true, "`{name}` must pass: {entry}");
        }
    }

    #[test]
    fn cli_inspect_reads_the_shipped_server_catalog_under_every_policy() {
        let (modern, modern_catalog) = inspect("modern-only");
        let (legacy, legacy_catalog) = inspect("legacy-only");
        let (auto, auto_catalog) = inspect("auto");

        assert!(modern.stdout.contains("2026-07-28"));
        assert!(!modern.stdout.contains("2024-11-05"));
        assert!(legacy.stdout.contains("2024-11-05"));
        assert!(!legacy.stdout.contains("2026-07-28"));
        assert!(auto.stdout.contains("2026-07-28"));

        for (policy, catalog) in [
            ("modern-only", &modern_catalog),
            ("legacy-only", &legacy_catalog),
            ("auto", &auto_catalog),
        ] {
            assert_eq!(
                catalog.tools, ECHO_SERVER_TOOLS,
                "{policy} inspect must list every shipped tool"
            );
            assert_eq!(
                catalog.resources, ECHO_SERVER_RESOURCES,
                "{policy} inspect must list every shipped concrete resource"
            );
            assert_eq!(
                catalog.resource_templates, ECHO_SERVER_RESOURCE_TEMPLATES,
                "{policy} inspect must list every shipped resource template"
            );
            assert_eq!(
                catalog.prompts, ECHO_SERVER_PROMPTS,
                "{policy} inspect must list every shipped prompt"
            );
        }

        assert_eq!(modern_catalog.tools, legacy_catalog.tools);
        assert_eq!(modern_catalog.resources, legacy_catalog.resources);
        assert_eq!(
            modern_catalog.resource_templates,
            legacy_catalog.resource_templates
        );
        assert_eq!(modern_catalog.prompts, legacy_catalog.prompts);
        assert_eq!(auto_catalog.tools, modern_catalog.tools);
        assert_eq!(auto_catalog.resources, modern_catalog.resources);
        assert_eq!(
            auto_catalog.resource_templates,
            modern_catalog.resource_templates
        );
        assert_eq!(auto_catalog.prompts, modern_catalog.prompts);
        assert!(modern.stdout.contains("- echo:"));
    }

    #[test]
    fn cli_test_exercises_the_shipped_server_catalog_on_a_modern_session() {
        let report = test_report("modern-only");
        assert_eq!(report["success"], true, "{report}");
        let initialize = test_entry(&report, "initialize");
        assert!(
            initialize["details"]
                .as_str()
                .is_some_and(|details| details.contains("2026-07-28")),
            "modern-only test must negotiate the modern era: {initialize}"
        );
        assert_catalog_tests_ran(&report);
        let tools = test_entry(&report, "list_tools");
        assert!(
            tools["details"]
                .as_str()
                .is_some_and(|details| details.contains(&ECHO_SERVER_TOOLS.to_string())),
            "list_tools must report the shipped tool count: {tools}"
        );
    }

    #[test]
    fn cli_test_exercises_the_shipped_server_catalog_on_a_legacy_session() {
        let report = test_report("legacy-only");
        assert_eq!(report["success"], true, "{report}");
        let initialize = test_entry(&report, "initialize");
        assert!(
            initialize["details"]
                .as_str()
                .is_some_and(|details| details.contains("2024-11-05")),
            "legacy-only test must negotiate the legacy era: {initialize}"
        );
        assert_catalog_tests_ran(&report);
    }

    #[test]
    fn cli_test_auto_selects_modern_and_exercises_the_shipped_catalog() {
        let report = test_report("auto");
        assert_eq!(report["success"], true, "{report}");
        let initialize = test_entry(&report, "initialize");
        assert!(
            initialize["details"]
                .as_str()
                .is_some_and(|details| details.contains("2026-07-28")),
            "Auto must select modern against the shipped Auto server: {initialize}"
        );
        assert_catalog_tests_ran(&report);
        let tools = test_entry(&report, "list_tools");
        assert!(
            tools["details"]
                .as_str()
                .is_some_and(|details| details.contains(&ECHO_SERVER_TOOLS.to_string())),
            "Auto list_tools must report the shipped tool count: {tools}"
        );
    }

    fn run_echo_one_shot(policy: &str, request: &str) -> CliRun {
        let mut child = Command::new(echo_server())
            .env("FASTMCP_PROTOCOL_POLICY", policy)
            .env("FASTMCP_NO_BANNER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("shipped echo server starts");
        let mut stdin = child.stdin.take().expect("echo server stdin is piped");
        stdin
            .write_all(format!("{request}\n").as_bytes())
            .expect("request reaches the echo server");
        drop(stdin);

        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().expect("echo server status is observable") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("echo server did not settle after request ingress reached EOF");
            }
            std::thread::sleep(Duration::from_millis(10));
        };

        let mut stdout = String::new();
        child
            .stdout
            .take()
            .expect("echo server stdout is piped")
            .read_to_string(&mut stdout)
            .expect("echo server stdout is UTF-8");
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .expect("echo server stderr is piped")
            .read_to_string(&mut stderr)
            .expect("echo server stderr is UTF-8");
        CliRun {
            status: status.code().unwrap_or(-1),
            stdout,
            stderr,
        }
    }

    fn response_with_id(stdout: &str, id: i64) -> serde_json::Value {
        stdout
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).expect("response line is JSON")
            })
            .find(|response| response["id"] == id)
            .unwrap_or_else(|| panic!("missing response id {id} in:\n{stdout}"))
    }

    #[test]
    fn echo_server_commits_modern_and_legacy_responses_after_request_ingress_eof() {
        let modern = run_echo_one_shot(
            "modern-only",
            &format!("{ONE_SHOT_MODERN_DISCOVER}\n{ONE_SHOT_MODERN_TOOL_CALL}"),
        );
        assert_eq!(
            modern.status, 0,
            "modern half-close failed\nstdout:\n{}\nstderr:\n{}",
            modern.stdout, modern.stderr
        );
        let modern_response = response_with_id(&modern.stdout, 1);
        assert_eq!(modern_response["result"]["resultType"], "complete");
        assert_eq!(
            modern_response["result"]["supportedVersions"][0],
            "2026-07-28"
        );
        let modern_tool_response = response_with_id(&modern.stdout, 2);
        assert!(
            serde_json::to_string(&modern_tool_response)
                .expect("modern tool response serializes")
                .contains("modern-half-close")
        );

        let legacy = run_echo_one_shot(
            "legacy-only",
            &format!(
                "{ONE_SHOT_LEGACY_INITIALIZE}\n{ONE_SHOT_LEGACY_INITIALIZED}\n{ONE_SHOT_LEGACY_TOOL_CALL}"
            ),
        );
        assert_eq!(
            legacy.status, 0,
            "legacy half-close failed\nstdout:\n{}\nstderr:\n{}",
            legacy.stdout, legacy.stderr
        );
        let legacy_response = response_with_id(&legacy.stdout, 1);
        assert_eq!(legacy_response["result"]["protocolVersion"], "2024-11-05");
        let legacy_tool_response = response_with_id(&legacy.stdout, 2);
        assert!(
            serde_json::to_string(&legacy_tool_response)
                .expect("legacy tool response serializes")
                .contains("legacy-half-close")
        );
    }

    #[test]
    fn echo_server_mid_connection_protocol_mismatch_is_nonzero_without_a_panic() {
        let mismatch = run_echo_one_shot(
            "legacy-only",
            &format!(
                "{ONE_SHOT_LEGACY_INITIALIZE}\n{ONE_SHOT_LEGACY_INITIALIZED}\n{ONE_SHOT_MODERN_TOOL_CALL}"
            ),
        );
        assert_ne!(mismatch.status, 0);
        let response = response_with_id(&mismatch.stdout, 2);
        assert_eq!(response["error"]["code"], -32600);
        assert!(
            !mismatch.stderr.contains("panicked at"),
            "a policy refusal must not become a Rust panic: {}",
            mismatch.stderr
        );
    }
}
