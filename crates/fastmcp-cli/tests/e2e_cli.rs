//! E2E tests for fastmcp CLI command execution.
//!
//! These tests spawn the actual CLI binary and verify:
//! - Exit codes
//! - stdout/stderr output
//! - Command behavior

#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, ExitStatus, Stdio};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex, mpsc};
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
const CLI_DEADLINE: Duration = Duration::from_secs(120);
#[cfg(unix)]
const CAPTURE_DRAIN_DEADLINE: Duration = Duration::from_secs(1);
#[cfg(unix)]
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
#[cfg(unix)]
const PROCESS_CLEANUP_DEADLINE: Duration = Duration::from_secs(2);
#[cfg(unix)]
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
#[cfg(unix)]
const PROCESS_TERM_GRACE: Duration = Duration::from_millis(500);
static TEMP_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
#[path = "support/completion_cli.rs"]
mod completion_cli;
#[cfg(all(unix, feature = "e2e-fixture", feature = "websocket-experimental"))]
#[path = "support/websocket_cli.rs"]
mod websocket_cli;
#[cfg(unix)]
const STATIC_MCP_SERVER_FIXTURE: &str = include_str!("fixtures/static_mcp_server.sh");

#[cfg(not(feature = "websocket-experimental"))]
#[test]
fn websocket_cli_without_feature_refuses_before_contact() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/mcp", listener.local_addr().unwrap());
    for prefix in [
        vec!["inspect", "--format", "json"],
        vec!["test", "--json"],
        vec!["watch", "--tools", "--json"],
        vec!["call", "echo", "--json"],
        vec!["read", "test://status", "--json"],
        vec!["prompt", "greeting", "--json"],
        vec![
            "complete",
            "--prompt",
            "greeting",
            "--argument",
            "name",
            "--value",
            "Al",
            "--json",
        ],
    ] {
        let mut arguments = prefix;
        arguments.extend([
            "--websocket-url",
            &endpoint,
            "--protocol-policy",
            "modern-only",
        ]);
        let output = run_cli(&arguments);
        assert!(!output.status.success());
        let diagnostics = format!("{}{}", stdout_str(&output), stderr_str(&output));
        assert!(diagnostics.contains("FeatureUnavailable"), "{diagnostics}");
        assert!(
            diagnostics.contains("websocket-experimental"),
            "{diagnostics}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[cfg(all(feature = "tasks", not(feature = "websocket-experimental")))]
#[test]
fn websocket_tasks_cli_without_feature_refuses_before_contact() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/mcp", listener.local_addr().unwrap());
    for prefix in [
        vec!["tasks", "get", "uncontacted-task"],
        vec!["tasks", "watch", "uncontacted-task"],
        vec!["tasks", "cancel", "uncontacted-task"],
        vec![
            "tasks",
            "update",
            "uncontacted-task",
            "--input-file",
            "/no-input-read",
        ],
    ] {
        let mut arguments = prefix;
        arguments.extend(["--websocket-url", &endpoint, "--json"]);
        let output = run_cli(&arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostics = stderr_str(&output);
        assert!(diagnostics.contains("FeatureUnavailable"), "{diagnostics}");
        assert!(
            diagnostics.contains("websocket-experimental"),
            "{diagnostics}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[cfg(all(feature = "websocket-experimental", not(feature = "legacy-2024-11-05")))]
#[test]
fn websocket_cli_unavailable_legacy_policies_refuse_before_contact() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/mcp", listener.local_addr().unwrap());
    for policy in ["auto", "legacy-only"] {
        for prefix in [
            vec!["inspect", "--format", "json"],
            vec!["test", "--json"],
            vec!["call", "echo", "--json"],
            vec!["read", "test://status", "--json"],
            vec!["prompt", "greeting", "--json"],
            vec![
                "complete",
                "--prompt",
                "greeting",
                "--argument",
                "name",
                "--value",
                "Al",
                "--json",
            ],
        ] {
            let mut arguments = prefix;
            arguments.extend(["--websocket-url", &endpoint, "--protocol-policy", policy]);
            let output = run_cli(&arguments);
            assert!(!output.status.success());
            let diagnostics = format!("{}{}", stdout_str(&output), stderr_str(&output));
            assert!(diagnostics.contains("FeatureUnavailable"), "{diagnostics}");
            assert!(diagnostics.contains("legacy-2024-11-05"), "{diagnostics}");
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
}

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before Unix epoch")
            .as_nanos();
        let sequence = TEMP_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        // Unix CLI security checks require a trusted sticky ancestor. Build farms may
        // rewrite TMPDIR beneath a shared non-sticky mirror, so positive fixtures use
        // the platform's standard sticky temporary root instead.
        #[cfg(unix)]
        let temp_root = std::fs::canonicalize("/tmp")
            .expect("resolve the sticky test temporary directory without symlinks");
        #[cfg(not(unix))]
        let temp_root = std::fs::canonicalize(std::env::temp_dir())
            .expect("resolve the test temporary directory without symlink components");
        let path = temp_root.join(format!(
            "fastmcp-cli-{prefix}-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("create temp directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("secure temp directory permissions");
        }
        Self { path }
    }
}

impl AsRef<Path> for TestTempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for TestTempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

/// Path to the compiled binary (in debug or release mode).
fn get_binary_path() -> String {
    // Use cargo-built binary path
    env!("CARGO_BIN_EXE_fastmcp").to_string()
}

#[cfg(unix)]
#[derive(Debug)]
struct DeadlineExceeded {
    timeout: Duration,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    cleanup_error: Option<String>,
}

#[cfg(unix)]
struct ProcessGroupGuard {
    child: Option<Child>,
    #[cfg(unix)]
    process_group_id: u32,
    owns_process_group: bool,
    armed: bool,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    fn spawn(command: &mut Command) -> Self {
        configure_process_group(command);
        let child = command.spawn().expect("spawn command");
        #[cfg(unix)]
        let process_group_id = child.id();
        Self {
            child: Some(child),
            #[cfg(unix)]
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

    #[cfg(unix)]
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

        // The leader is deliberately left unreaped until every group signal
        // has completed. A live or zombie unreaped leader pins its numeric
        // PGID, so the fresh membership checks below cannot refer to a reused
        // process group.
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

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Err(error) = self.kill_and_reap() {
            eprintln!("fastmcp CLI test harness cleanup failed: {error}");
        }
        if self.child.is_some() {
            eprintln!(
                "fastmcp CLI test harness retained an unreaped child; aborting after cleanup failure"
            );
            std::process::abort();
        }
    }
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    command.process_group(0);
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

#[cfg(unix)]
struct PipeCapture {
    completion: mpsc::Receiver<CaptureOutcome>,
    retained: Arc<Mutex<Vec<u8>>>,
}

#[cfg(unix)]
struct CaptureOutcome {
    truncated: bool,
    read_error: Option<String>,
}

#[cfg(unix)]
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

#[cfg(unix)]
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
            // Safe Rust cannot cancel a blocked read held open by a detached
            // descendant, but the shared buffer preserves evidence so far.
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

#[cfg(unix)]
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

#[cfg(unix)]
fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

#[cfg(unix)]
fn run_command(command: Command) -> Output {
    run_with_deadline(command, CLI_DEADLINE).unwrap_or_else(|expired| {
        panic!(
            "command exceeded the {:?} harness deadline; cleanup error: {:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            expired.timeout,
            expired.cleanup_error,
            expired.stdout.len(),
            expired.stderr.len()
        )
    })
}

#[cfg(not(unix))]
fn run_command(mut command: Command) -> Output {
    command.output().expect("run CLI command")
}

/// Helper to run the CLI and capture output.
fn run_cli(args: &[&str]) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        .args(args)
        // Keep E2E output deterministic: no network checks and no "update available" noise.
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env_remove("CLINE_MCP_SETTINGS_PATH")
        .env_remove("CLINE_DATA_DIR")
        .env_remove("CLINE_DIR");
    run_command(command)
}

#[cfg(unix)]
fn fixture_server_args<'a>(prefix: &[&'a str], after_server: &[&'a str]) -> Vec<&'a str> {
    let mut args = Vec::with_capacity(prefix.len() + after_server.len() + 4);
    args.extend_from_slice(prefix);
    args.push("/bin/sh");
    args.extend_from_slice(after_server);
    // The same fixture bytes remain usable when RCH reuses this test binary
    // after retiring its original compilation checkout.
    args.extend_from_slice(&["--", "-c", STATIC_MCP_SERVER_FIXTURE]);
    args
}

struct IsolatedCliEnvironment {
    home: std::path::PathBuf,
    xdg_config: std::path::PathBuf,
    xdg_data: std::path::PathBuf,
    xdg_cache: std::path::PathBuf,
    project: std::path::PathBuf,
    _root: TestTempDir,
}

impl IsolatedCliEnvironment {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(label);
        let environment = Self {
            home: root.join("home"),
            xdg_config: root.join("xdg-config"),
            xdg_data: root.join("xdg-data"),
            xdg_cache: root.join("xdg-cache"),
            project: root.join("project"),
            _root: root,
        };
        for directory in [
            &environment.home,
            &environment.xdg_config,
            &environment.xdg_data,
            &environment.xdg_cache,
            &environment.project,
        ] {
            std::fs::create_dir_all(directory).expect("create isolated CLI directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;

                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                    .expect("secure isolated CLI directory permissions");
            }
        }
        environment
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(get_binary_path());
        command
            .args(args)
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_CACHE_HOME", &self.xdg_cache)
            .env("APPDATA", self.home.join("AppData/Roaming"))
            .env("LOCALAPPDATA", self.home.join("AppData/Local"))
            .env_remove("CLINE_MCP_SETTINGS_PATH")
            .env_remove("CLINE_DATA_DIR")
            .env_remove("CLINE_DIR")
            .current_dir(&self.project);
        run_command(command)
    }
}

/// Helper to get stdout as string.
fn stdout_str(output: &Output) -> String {
    std::str::from_utf8(&output.stdout)
        .expect("fastmcp CLI stdout must be valid UTF-8")
        .to_owned()
}

/// Helper to get stderr as string.
fn stderr_str(output: &Output) -> String {
    std::str::from_utf8(&output.stderr)
        .expect("fastmcp CLI stderr must be valid UTF-8")
        .to_owned()
}

#[cfg(unix)]
fn inspect_fixture_server(format: &str) -> Output {
    run_cli(&fixture_server_args(&["inspect", "-f", format], &[]))
}

#[cfg(unix)]
fn inspect_json_stdout(output: &Output) -> serde_json::Value {
    let stdout = stdout_str(output);
    serde_json::from_str(&stdout).expect("inspect output should be valid JSON")
}

// =============================================================================
// Help Command Tests
// =============================================================================

#[test]
fn e2e_cli_help_shows_usage() {
    let output = run_cli(&["--help"]);

    assert!(output.status.success(), "help should exit 0");

    let stdout = stdout_str(&output);
    assert!(stdout.contains("fastmcp"), "Should mention fastmcp");
    assert!(stdout.contains("run"), "Should list run command");
    assert!(stdout.contains("inspect"), "Should list inspect command");
    assert!(stdout.contains("install"), "Should list install command");
    assert!(stdout.contains("list"), "Should list list command");
    assert!(stdout.contains("test"), "Should list test command");
    assert!(stdout.contains("dev"), "Should list dev command");
    assert!(
        stdout.contains("MCP 2026-07-28") && stdout.contains("2024-11-05"),
        "help should disclose the unverified target and current protocol version"
    );
}

#[test]
fn e2e_cli_run_help() {
    let output = run_cli(&["run", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("Run an MCP server"));
    assert!(stdout.contains("--cwd"));
    assert!(stdout.contains("--env"));
}

#[test]
fn e2e_cli_inspect_help() {
    let output = run_cli(&["inspect", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("Inspect"));
    assert!(stdout.contains("--format"));
    assert!(stdout.contains("--output"));
}

#[test]
fn e2e_cli_install_help() {
    let output = run_cli(&["install", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("Install"));
    assert!(stdout.contains("--target"));
    assert!(stdout.contains("--cwd"));
    assert!(stdout.contains("--dry-run"));
}

#[test]
fn e2e_cli_list_help() {
    let output = run_cli(&["list", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("List"));
    assert!(stdout.contains("--target"));
    assert!(stdout.contains("--format"));
}

#[test]
fn e2e_cli_test_help() {
    let output = run_cli(&["test", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("Test"));
    assert!(stdout.contains("--idle-timeout"));
    assert!(stdout.contains("--absolute-timeout"));
    assert!(!stdout.contains("  --timeout"));
    assert!(stdout.contains("[default: 30]"));
    assert!(stdout.contains("[default: 120]"));
    assert!(stdout.contains("--verbose"));
    let normalized = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normalized.contains("Per-request idle timeout in seconds (1-300)."));
    assert!(normalized.contains("Non-resettable per-request absolute timeout in seconds (1-900)."));
    assert!(normalized.contains("Starts when initialization or a later MCP request is committed."));
    assert!(normalized.contains("The current connectivity probes do not attach progress tokens"));
    assert!(normalized.contains("peer traffic does not reset their idle timers."));
    assert!(normalized.contains("It does not bound the whole CLI or subprocess lifetime."));
    assert!(normalized.contains(
        "Tests negotiation, liveness, and advertised capability catalogs over stdio, explicit HTTP endpoints, or WebSocket connections."
    ));
    assert!(normalized.contains("Subprocess testing also verifies cleanup and is Unix-only."));
    assert!(stdout.contains("--http-url"));
    assert!(stdout.contains("--websocket-url"));
    assert!(normalized.contains(
        "HTTP and WebSocket also bound the whole connection handshake and each probe, including time spent connecting before request commitment."
    ));
    assert!(
        normalized.contains(
            "On Unix child stdio, the request timers bound silent and partial-frame reads;"
        )
    );
    assert!(normalized.contains("blocking child-stdin writes cannot be preempted"));
}

#[test]
fn e2e_cli_dev_help() {
    let output = run_cli(&["dev", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("development mode"));
    assert!(stdout.contains("--reload-dir"));
    assert!(stdout.contains("--reload-pattern"));
    assert!(!stdout.contains("--host"));
    assert!(!stdout.contains("--port"));
    assert!(!stdout.contains("--transport"));
}

// =============================================================================
// Version Command Tests
// =============================================================================

#[test]
fn e2e_cli_version() {
    let output = run_cli(&["--version"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    // Version output should contain the binary name and version
    assert!(stdout.contains("fastmcp") || stdout.contains("0."));
}

// =============================================================================
// Exit Code Tests
// =============================================================================

#[test]
fn e2e_cli_no_args_fails() {
    let output = run_cli(&[]);

    // No subcommand should fail with non-zero exit
    assert!(!output.status.success());

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("Usage") || stderr.contains("error") || stderr.contains("USAGE"),
        "Should show usage hint: {stderr}"
    );
}

#[test]
fn e2e_cli_invalid_subcommand_fails() {
    let output = run_cli(&["not-a-command"]);

    assert!(!output.status.success());

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("not-a-command") || stderr.contains("error"),
        "Should mention invalid command"
    );
}

#[test]
fn e2e_cli_run_missing_server_fails() {
    let output = run_cli(&["run"]);

    assert!(!output.status.success());

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("required") || stderr.contains("<SERVER>"),
        "Should indicate missing required arg"
    );
}

// =============================================================================
// Run Command Execution Tests (bd-23x)
// =============================================================================

#[cfg(unix)]
#[test]
fn e2e_cli_run_propagates_exit_code() {
    let output = run_cli(&["run", "sh", "--", "-c", "exit 42"]);

    assert_eq!(
        output.status.code(),
        Some(42),
        "expected exit code propagation"
    );

    // The child process is responsible for its own stderr; we should not add an extra
    // wrapper error line for normal non-zero exits.
    assert!(
        !stderr_str(&output).contains("Error:"),
        "unexpected wrapper error output: {}",
        stderr_str(&output)
    );
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_inherits_stdout_and_stderr() {
    let output = run_cli(&[
        "run",
        "sh",
        "--",
        "-c",
        "echo RUN_STDOUT; echo RUN_STDERR 1>&2",
    ]);

    assert!(output.status.success());
    assert!(stdout_str(&output).contains("RUN_STDOUT"));
    assert!(stderr_str(&output).contains("RUN_STDERR"));
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_respects_cwd() {
    let dir = TestTempDir::new("run-cwd");

    let output = run_cli(&[
        "run",
        "-C",
        dir.to_str().expect("cwd utf-8"),
        "sh",
        "--",
        "-c",
        "pwd",
    ]);

    assert!(output.status.success());

    let expected = std::fs::canonicalize(&dir).expect("canonicalize temp cwd");
    assert_eq!(stdout_str(&output).trim(), expected.to_str().unwrap());
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_distinguishes_blank_commands_from_empty_arguments() {
    let workspace = TestTempDir::new("run-arguments");
    let launch = |server: &str| {
        let mut command = Command::new(get_binary_path());
        command
            .env_clear()
            .env("PATH", workspace.as_os_str())
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .args([
                "run",
                server,
                "--",
                "-c",
                r#"printf '%s:%s:%s' "$#" "$1" "$2""#,
                "review",
                "",
                "Montréal office",
            ]);
        run_command(command)
    };

    let valid = launch("/bin/sh");
    assert!(valid.status.success(), "{}", stderr_str(&valid));
    assert_eq!(stdout_str(&valid), "2::Montréal office");
    let invalid = launch(" \t");
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(stderr_str(&invalid).contains("Invalid stdio command"));
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_sets_env_vars_and_rejects_invalid_format() {
    let launch = |assignment: &str| {
        run_cli(&[
            "run",
            "-e",
            assignment,
            "/bin/sh",
            "--",
            "-c",
            r#"printf 'ok:%s' "$MCP_PROJECT""#,
        ])
    };
    let output = launch("MCP_PROJECT=Montréal office/phase=2");
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert_eq!(stdout_str(&output), "ok:Montréal office/phase=2");

    let output = launch("MCP_PROJECT");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "invalid input launched the child");
    assert!(
        stderr_str(&output).contains("expected KEY=VALUE"),
        "expected invalid env var error, got: {}",
        stderr_str(&output)
    );
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_passes_each_enabled_protocol_policy_to_the_child() {
    #[cfg(feature = "legacy-2024-11-05")]
    let policies = ["modern-only", "auto", "legacy-only"];
    #[cfg(not(feature = "legacy-2024-11-05"))]
    let policies = ["modern-only"];

    for policy in policies {
        let output = run_cli(&[
            "run",
            "--protocol-policy",
            policy,
            "-e",
            "FASTMCP_CLI_POLICY_E2E_MARKER=run-child",
            "sh",
            "--",
            "-c",
            "printf '%s:%s\\n' \"$FASTMCP_PROTOCOL_POLICY\" \"$FASTMCP_CLI_POLICY_E2E_MARKER\"",
        ]);

        assert!(
            output.status.success(),
            "run must launch a child for {policy}: {}",
            stderr_str(&output)
        );
        assert_eq!(
            stdout_str(&output).trim(),
            format!("{policy}:run-child"),
            "run must provide the selected policy as the child's authoritative environment value"
        );
    }
}

#[cfg(unix)]
#[test]
fn e2e_cli_run_rh5_reserved_protocol_policy_override_does_not_spawn_the_child() {
    let positive = run_cli(&[
        "run",
        "--protocol-policy",
        "modern-only",
        "-e",
        "FASTMCP_CLI_POLICY_E2E_MARKER=run-child",
        "sh",
        "--",
        "-c",
        "printf '%s:%s\\n' \"$FASTMCP_PROTOCOL_POLICY\" \"$FASTMCP_CLI_POLICY_E2E_MARKER\"",
    ]);
    assert!(positive.status.success());
    assert_eq!(stdout_str(&positive).trim(), "modern-only:run-child");

    // RH-5: adding only the caller-controlled reserved policy assignment
    // must reject before the otherwise identical child can mutate its marker.
    let negative = run_cli(&[
        "run",
        "--protocol-policy",
        "modern-only",
        "-e",
        "FASTMCP_CLI_POLICY_E2E_MARKER=run-child",
        "-e",
        "FASTMCP_PROTOCOL_POLICY=legacy-only",
        "sh",
        "--",
        "-c",
        "printf '%s:%s\\n' \"$FASTMCP_PROTOCOL_POLICY\" \"$FASTMCP_CLI_POLICY_E2E_MARKER\"",
    ]);
    assert!(!negative.status.success());
    assert!(
        !stdout_str(&negative).contains("run-child"),
        "the rejected override must leave the child marker unchanged by preventing spawn"
    );
    assert!(
        stderr_str(&negative)
            .contains("FASTMCP_PROTOCOL_POLICY is controlled by --protocol-policy"),
        "the rejected override must report the reserved policy boundary"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_dev_rejects_invalid_environment_assignment_before_spawn() {
    let output = run_cli(&["dev", "--no-reload", "-e", "NOT_A_PAIR", "/bin/true"]);

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("expected KEY=VALUE"));
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_dev_passes_each_enabled_protocol_policy_to_the_child() {
    #[cfg(feature = "legacy-2024-11-05")]
    let policies = ["modern-only", "auto", "legacy-only"];
    #[cfg(not(feature = "legacy-2024-11-05"))]
    let policies = ["modern-only"];

    for policy in policies {
        let output = run_cli(&[
            "dev",
            "--no-reload",
            "--protocol-policy",
            policy,
            "-e",
            "FASTMCP_CLI_POLICY_E2E_MARKER=dev-child",
            "/usr/bin/env",
        ]);

        assert!(
            output.status.success(),
            "dev must launch a child for {policy}: {}",
            stderr_str(&output)
        );
        let stdout = stdout_str(&output);
        assert!(
            stdout
                .lines()
                .any(|line| line == format!("FASTMCP_PROTOCOL_POLICY={policy}")),
            "dev must provide the selected policy as the child's authoritative environment value: {stdout}"
        );
        assert!(
            stdout
                .lines()
                .any(|line| line == "FASTMCP_CLI_POLICY_E2E_MARKER=dev-child"),
            "dev must run the child that observes its inherited environment: {stdout}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_dev_rh5_reserved_protocol_policy_override_does_not_spawn_the_child() {
    let positive = run_cli(&[
        "dev",
        "--no-reload",
        "--protocol-policy",
        "modern-only",
        "-e",
        "FASTMCP_CLI_POLICY_E2E_MARKER=dev-child",
        "/usr/bin/env",
    ]);
    assert!(positive.status.success());
    assert!(
        stdout_str(&positive)
            .lines()
            .any(|line| line == "FASTMCP_CLI_POLICY_E2E_MARKER=dev-child")
    );

    // RH-5: adding only the caller-controlled reserved policy assignment
    // must reject before the otherwise identical child can mutate its marker.
    let negative = run_cli(&[
        "dev",
        "--no-reload",
        "--protocol-policy",
        "modern-only",
        "-e",
        "FASTMCP_CLI_POLICY_E2E_MARKER=dev-child",
        "-e",
        "FASTMCP_PROTOCOL_POLICY=legacy-only",
        "/usr/bin/env",
    ]);
    assert!(!negative.status.success());
    assert!(
        !stdout_str(&negative).contains("FASTMCP_CLI_POLICY_E2E_MARKER=dev-child"),
        "the rejected override must leave the child marker unchanged by preventing spawn"
    );
    assert!(
        stderr_str(&negative)
            .contains("FASTMCP_PROTOCOL_POLICY is controlled by --protocol-policy"),
        "the rejected override must report the reserved policy boundary"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_cli_dev_rejects_missing_reload_directory() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time before Unix epoch")
        .as_nanos();
    let missing = format!("fastmcp-missing-watch-root-{}-{nonce}", std::process::id());
    let output = run_cli(&["dev", "--reload-dir", &missing, "/bin/true"]);

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("Failed to resolve reload directory"));
}

#[test]
fn e2e_cli_inspect_missing_server_fails() {
    let output = run_cli(&["inspect"]);

    assert!(!output.status.success());
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_text_lists_server_capabilities_and_items() {
    let output = inspect_fixture_server("text");
    assert!(
        output.status.success(),
        "inspect text should succeed, stderr: {}",
        stderr_str(&output)
    );

    let stdout = stdout_str(&output);
    assert!(stdout.contains("Server: echo-server v1.0.0"));
    assert!(stdout.contains("Protocol: policy=auto version=2024-11-05 era=legacy-2024"));
    assert!(stdout.contains("Capabilities: tools=true resources=true prompts=true"));

    assert!(stdout.contains("Tools (4):"));
    assert!(stdout.contains("  - echo: Echo the input message back."));
    assert!(stdout.contains("  - add: Calculate the sum of two numbers"));
    assert!(stdout.contains("  - reverse: Reverse a string."));
    assert!(stdout.contains("  - word_count: Count the number of words in text"));

    assert!(stdout.contains("Resources (2):"));
    assert!(stdout.contains("  - info://server"));
    assert!(stdout.contains("  - info://time"));

    assert!(stdout.contains("Prompts (2):"));
    assert!(stdout.contains("  - greeting: Generate a friendly greeting"));
    assert!(stdout.contains("  - review_code: A code review prompt."));
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_json_lists_tools_resources_and_prompts() {
    let output = inspect_fixture_server("json");
    assert!(
        output.status.success(),
        "inspect json should succeed, stderr: {}",
        stderr_str(&output)
    );

    let json = inspect_json_stdout(&output);

    assert_eq!(json["server"]["name"], "echo-server");
    assert_eq!(json["server"]["version"], "1.0.0");
    assert_eq!(json["protocol"]["policy"], "auto");
    assert_eq!(json["protocol"]["version"], "2024-11-05");
    assert_eq!(json["protocol"]["era"], "legacy-2024");
    assert_eq!(json["capabilities"]["tools"], true);
    assert_eq!(json["capabilities"]["resources"], true);
    assert_eq!(json["capabilities"]["prompts"], true);

    let tools = json["tools"]
        .as_array()
        .expect("tools should be an array in inspect json");
    assert!(tools.iter().any(|tool| tool["name"] == "echo"));
    assert!(tools.iter().any(|tool| tool["name"] == "add"));
    assert!(tools.iter().any(|tool| tool["name"] == "reverse"));
    assert!(tools.iter().any(|tool| tool["name"] == "word_count"));

    let resources = json["resources"]
        .as_array()
        .expect("resources should be an array in inspect json");
    assert!(
        resources
            .iter()
            .any(|resource| resource["uri"] == "info://server")
    );
    assert!(
        resources
            .iter()
            .any(|resource| resource["uri"] == "info://time")
    );

    let prompts = json["prompts"]
        .as_array()
        .expect("prompts should be an array in inspect json");
    assert!(prompts.iter().any(|prompt| prompt["name"] == "greeting"));
    assert!(prompts.iter().any(|prompt| prompt["name"] == "review_code"));
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_closed_stdout_exits_nonzero() {
    let mut command = Command::new(get_binary_path());
    command
        .args(fixture_server_args(&["inspect", "-f", "json"], &[]))
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut process = ProcessGroupGuard::spawn(&mut command);
    drop(
        process
            .child_mut()
            .stdout
            .take()
            .expect("inspect stdout pipe"),
    );
    let stderr = capture_pipe(
        process
            .child_mut()
            .stderr
            .take()
            .expect("inspect stderr pipe"),
    );

    let deadline = Instant::now()
        .checked_add(CLI_DEADLINE)
        .unwrap_or_else(Instant::now);
    let (stderr, capture_error) = finish_capture(stderr, "stderr", remaining(deadline));
    if let Some(error) = capture_error {
        let cleanup_error = process.kill_and_reap().err();
        panic!(
            "failed to drain closed-stdout inspect stderr: {error}; cleanup error: {cleanup_error:?}"
        );
    }
    let status = process
        .wait_until(remaining(deadline))
        .unwrap_or_else(|expired| {
            panic!(
                "closed-stdout inspect exceeded the {:?} deadline; cleanup error: {:?}",
                expired.timeout, expired.cleanup_error
            )
        });
    let output = Output {
        status,
        stdout: Vec::new(),
        stderr,
    };
    assert!(!output.status.success());
    assert_eq!(stdout_str(&output), "");
    assert!(
        stderr_str(&output).contains("Failed to write inspect output to stdout"),
        "closed stdout should reach the top-level error path; stderr: {}",
        stderr_str(&output)
    );
}

/// Runs `fastmcp inspect -f json` against the repository's shipped echo server
/// (compiled from `crates/fastmcp/examples/echo_server.rs`, see Cargo.toml).
/// `server_policy` reaches the server through the inherited environment.
#[cfg(all(unix, feature = "e2e-fixture"))]
fn inspect_shipped_echo_server(cli_policy: &str, server_policy: &str) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        // Both executables use absolute paths. Never let a developer's
        // filesystem root, task store or catalog overrides reach the child.
        .env_clear()
        .args([
            "inspect",
            "-f",
            "json",
            "--protocol-policy",
            cli_policy,
            env!("CARGO_BIN_EXE_fastmcp_cli_echo_server"),
        ])
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("FASTMCP_PROTOCOL_POLICY", server_policy)
        .env("FASTMCP_NO_BANNER", "1");
    run_command(command)
}

#[cfg(all(unix, feature = "e2e-fixture"))]
fn assert_shipped_echo_server_catalog(json: &serde_json::Value) {
    fn members<'a>(json: &'a serde_json::Value, list: &str, key: &str) -> Vec<&'a str> {
        json[list]
            .as_array()
            .unwrap_or_else(|| panic!("inspect json must carry a {list} array: {json}"))
            .iter()
            .map(|item| item[key].as_str().expect("catalog member is a string"))
            .collect()
    }

    assert_eq!(json["server"]["name"], "echo-server", "{json}");
    let tools = members(json, "tools", "name");
    for tool in ["echo", "add", "word_count"] {
        assert!(tools.contains(&tool), "missing tool {tool}: {tools:?}");
    }
    let resources = members(json, "resources", "uri");
    for uri in ["info://server", "info://time"] {
        assert!(
            resources.contains(&uri),
            "missing resource {uri}: {resources:?}"
        );
    }
    let templates = members(json, "resource_templates", "uriTemplate");
    for template in ["note://{name}", "memo://{name}"] {
        assert!(
            templates.contains(&template),
            "missing template {template}: {templates:?}"
        );
    }
    let prompts = members(json, "prompts", "name");
    assert!(prompts.contains(&"greeting"), "missing prompt: {prompts:?}");
}

#[cfg(all(unix, feature = "e2e-fixture"))]
#[test]
fn e2e_cli_inspect_shipped_echo_server_modern_only_reports_live_catalog() {
    let output = inspect_shipped_echo_server("modern-only", "auto");
    assert!(
        output.status.success(),
        "modern-only inspect of the shipped echo server failed: status={:?}, stderr={}",
        output.status.code(),
        stderr_str(&output)
    );
    let json = inspect_json_stdout(&output);
    assert_eq!(json["protocol"]["policy"], "modern-only", "{json}");
    assert_eq!(json["protocol"]["version"], "2026-07-28", "{json}");
    assert_eq!(json["protocol"]["era"], "modern-2026", "{json}");
    assert_shipped_echo_server_catalog(&json);
}

#[cfg(all(unix, feature = "e2e-fixture", feature = "legacy-2024-11-05"))]
#[test]
fn e2e_cli_inspect_shipped_echo_server_auto_selects_modern() {
    let output = inspect_shipped_echo_server("auto", "auto");
    assert!(
        output.status.success(),
        "auto inspect of the shipped echo server failed: status={:?}, stderr={}",
        output.status.code(),
        stderr_str(&output)
    );
    let json = inspect_json_stdout(&output);
    assert_eq!(json["protocol"]["policy"], "auto", "{json}");
    assert_eq!(json["protocol"]["era"], "modern-2026", "{json}");
    assert_shipped_echo_server_catalog(&json);
}

/// RH-5 pair: the same legacy-only shipped server is inspectable under `auto`,
/// so the `modern-only` refusal below is the policy, not a harness failure.
#[cfg(all(unix, feature = "e2e-fixture", feature = "legacy-2024-11-05"))]
#[test]
fn e2e_cli_inspect_modern_only_refuses_legacy_only_shipped_echo_server() {
    let control = inspect_shipped_echo_server("auto", "legacy-only");
    assert!(
        control.status.success(),
        "auto inspect of a legacy-only shipped echo server failed: stderr={}",
        stderr_str(&control)
    );
    let json = inspect_json_stdout(&control);
    assert_eq!(json["protocol"]["era"], "legacy-2024", "{json}");
    assert_shipped_echo_server_catalog(&json);

    let refused = inspect_shipped_echo_server("modern-only", "legacy-only");
    assert!(
        !refused.status.success(),
        "modern-only must not downgrade to a legacy-only server: stdout={}",
        stdout_str(&refused)
    );
    let refused_json = inspect_json_stdout(&refused);
    assert_eq!(
        refused_json["schema"], "fastmcp.cli.error/v2",
        "{refused_json}"
    );
    assert_eq!(refused_json["command"], "inspect", "{refused_json}");
    assert_eq!(refused_json["success"], false, "{refused_json}");
    for key in ["server", "tools", "resources", "prompts"] {
        assert!(
            refused_json.get(key).is_none(),
            "a refused negotiation reports no catalog ({key}): {refused_json}"
        );
    }
}

/// Proves `bd-ofskn` end-to-end across real subprocess termination:
/// `echo_server --task-store-dir <dir>` persists a created Task via
/// `FileFinalTaskStore`, refuses unreauthorized wire access on restart without
/// mutating disk state (`RH-5`), serves and cancels the recovered Task after
/// explicit `FASTMCP_TASK_STORE_REAUTHORIZE=1` host review, and fails closed
/// without deleting stale staging files when `state.v1.json` is tampered.
#[cfg(all(unix, feature = "e2e-fixture", feature = "tasks"))]
#[test]
fn e2e_cli_durable_echo_server_task_survives_process_restart_and_enforces_reauthorization() {
    let root = TestTempDir::new("durable-echo-restart");
    let store_dir = root.join("task-store");
    let store_dir_str = store_dir.to_str().expect("temp store path is UTF-8");
    let echo_exe = env!("CARGO_BIN_EXE_fastmcp_cli_echo_server");

    let run_against_echo = |args: &[&str], reauthorize: bool| -> Output {
        let mut command = Command::new(get_binary_path());
        command
            .env_clear()
            .args(args)
            .args([
                "--server",
                echo_exe,
                "--server-arg",
                "--task-store-dir",
                "--server-arg",
                store_dir_str,
                "--json",
                "--timeout",
                "10",
            ])
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .env("FASTMCP_PROTOCOL_POLICY", "modern-only")
            .env("FASTMCP_NO_BANNER", "1");
        if reauthorize {
            command.env("FASTMCP_TASK_STORE_REAUTHORIZE", "1");
        }
        run_command(command)
    };

    // 1. Process #1: create one durable Task via the shipped CLI + echo_server;
    //    the stdio echo_server process terminates when the command exits.
    let created = run_against_echo(
        &[
            "call",
            "durable_task",
            "--accept-task",
            "--protocol-policy",
            "modern-only",
            "--arguments",
            "{}",
        ],
        false,
    );
    assert!(
        created.status.success(),
        "durable_task creation via echo_server failed: status={:?}, stdout={}, stderr={}",
        created.status.code(),
        stdout_str(&created),
        stderr_str(&created)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap_or_else(|e| {
        panic!(
            "call --accept-task --json must emit valid JSON: {e}; stdout={}",
            stdout_str(&created)
        )
    });
    let task_id = receipt["taskId"]
        .as_str()
        .unwrap_or_else(|| panic!("expected taskId in durable task receipt: {receipt}"))
        .to_owned();
    assert!(!task_id.is_empty(), "taskId must be non-empty: {receipt}");

    let state_path = store_dir.join("state.v1.json");
    let state_bytes_after_create = std::fs::read(&state_path).unwrap_or_else(|e| {
        panic!(
            "echo_server --task-store-dir must persist {}: {e}",
            state_path.display()
        )
    });
    let envelope: serde_json::Value =
        serde_json::from_slice(&state_bytes_after_create).expect("valid durable envelope JSON");
    assert_eq!(envelope["magic"], "FASTMCP_FINAL_TASKS_V1");
    assert_eq!(envelope["format_version"], 1);
    assert!(
        envelope["payload_json"]
            .as_str()
            .is_some_and(|payload| payload.contains(&task_id)),
        "persisted durable envelope must retain created taskId {task_id}"
    );

    // 2. Process #2 (Planted Negative, RH-5): restart echo_server WITHOUT
    //    FASTMCP_TASK_STORE_REAUTHORIZE=1 -> wire access MUST fail closed and
    //    leave committed task state intact (re-checking on a second refused
    //    restart guarantees byte-identical state.v1.json even if process #1
    //    exited while a worker lease was active and needed one-time fencing).
    let unreauthorized_first = run_against_echo(&["tasks", "get", &task_id], false);
    assert!(
        !unreauthorized_first.status.success(),
        "unreauthorized restart must refuse wire tasks/get; stdout={}, stderr={}",
        stdout_str(&unreauthorized_first),
        stderr_str(&unreauthorized_first)
    );
    let state_bytes_after_unauth =
        std::fs::read(&state_path).expect("state.v1.json remains readable");
    let unreauthorized_second = run_against_echo(&["tasks", "get", &task_id], false);
    assert!(
        !unreauthorized_second.status.success(),
        "repeated unreauthorized restart must still refuse wire tasks/get; stdout={}, stderr={}",
        stdout_str(&unreauthorized_second),
        stderr_str(&unreauthorized_second)
    );
    assert_eq!(
        std::fs::read(&state_path).expect("state.v1.json remains readable"),
        state_bytes_after_unauth,
        "refused unreauthorized wire access must not mutate persisted state.v1.json"
    );

    // 3. Process #3 (Positive): restart echo_server WITH explicit host
    //    reauthorization -> recovered Task is served intact across restart.
    let recovered = run_against_echo(&["tasks", "get", &task_id], true);
    assert!(
        recovered.status.success(),
        "reauthorized echo_server restart must serve recovered task {task_id}: stderr={}",
        stderr_str(&recovered)
    );
    let recovered_doc: serde_json::Value = serde_json::from_slice(&recovered.stdout)
        .unwrap_or_else(|e| {
            panic!(
                "tasks get --json must emit valid JSON: {e}; stdout={}",
                stdout_str(&recovered)
            )
        });
    assert_eq!(recovered_doc["event"], "snapshot", "{recovered_doc}");
    assert_eq!(
        recovered_doc["data"]["taskId"], task_id,
        "recovered snapshot must preserve exact taskId: {recovered_doc}"
    );
    let status = recovered_doc["data"]["status"]
        .as_str()
        .expect("recovered task status is string");
    assert!(
        matches!(status, "working" | "input_required"),
        "expected live non-terminal status after restart, got {status}: {recovered_doc}"
    );

    // 4. Process #4 (Positive durable mutation across restart): cancel the
    //    recovered Task on a fresh process and verify cancellation persists.
    let cancelled = run_against_echo(&["tasks", "cancel", &task_id], true);
    assert!(
        cancelled.status.success(),
        "reauthorized cancel of recovered task {task_id} failed: stderr={}",
        stderr_str(&cancelled)
    );
    let cancelled_doc: serde_json::Value =
        serde_json::from_slice(&cancelled.stdout).expect("cancel JSON document");
    assert_eq!(
        cancelled_doc["event"], "cancellation-acknowledged",
        "{cancelled_doc}"
    );

    let after_cancel = run_against_echo(&["tasks", "get", &task_id], true);
    assert!(
        after_cancel.status.success(),
        "post-cancel restart get failed: stderr={}",
        stderr_str(&after_cancel)
    );
    let after_cancel_doc: serde_json::Value =
        serde_json::from_slice(&after_cancel.stdout).expect("post-cancel snapshot JSON");
    assert_eq!(
        after_cancel_doc["data"]["taskId"], task_id,
        "{after_cancel_doc}"
    );
    assert_eq!(
        after_cancel_doc["data"]["status"], "cancelled",
        "cancellation intent must persist across server restart: {after_cancel_doc}"
    );

    // 5. Process #5 (Planted Negative, RH-5): tamper state.v1.json alongside a
    //    regular stale staging file -> server startup MUST fail closed cleanly
    //    without unlinking the stale staging file or modifying state.v1.json.
    let tamper_orphan = store_dir.join("state.v1.tmp.99999.keep");
    std::fs::write(&tamper_orphan, b"preserve-on-corrupt-open").unwrap();
    let mut tampered = std::fs::read(&state_path).unwrap();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    std::fs::write(&state_path, &tampered).unwrap();

    let tampered_run = run_against_echo(&["tasks", "get", &task_id], true);
    assert!(
        !tampered_run.status.success(),
        "tampered state.v1.json must refuse startup and tasks/get; stdout={}",
        stdout_str(&tampered_run)
    );
    assert_eq!(
        std::fs::read(&tamper_orphan).expect("orphan staging file remains intact"),
        b"preserve-on-corrupt-open",
        "failed corrupt recovery must not delete stale staging files"
    );
    assert_eq!(
        std::fs::read(&state_path).expect("tampered state file remains intact"),
        tampered,
        "failed corrupt recovery must not modify state.v1.json"
    );
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_rejects_schema_misleading_mcp_format_alias() {
    let output = run_cli(&["inspect", "-f", "mcp", "echo-server"]);

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("text, json"));
}

#[cfg(unix)]
fn assert_inspect_error_no_catalog(output: &Output) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(1));
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON failure document");
    assert_eq!(document["schema"], "fastmcp.cli.error/v2");
    assert_eq!(document["command"], "inspect");
    assert_eq!(document["success"], false);
    assert_eq!(document["exitCode"], 1);
    for flag in ["redacted", "sanitized", "truncated"] {
        assert!(document[flag].is_boolean(), "missing boolean {flag}");
    }
    let error = &document["error"];
    assert_eq!(error["category"], "commandFailed");
    assert!(error["code"].is_i64());
    let message = error.get("message").expect("missing error message field");
    if document["truncated"] == true {
        assert!(message.is_null());
    } else {
        assert!(message.is_string());
    }
    assert_eq!(error.as_object().unwrap().len(), 3);
    for key in [
        "server",
        "protocol",
        "capabilities",
        "tools",
        "resources",
        "resource_templates",
        "prompts",
    ] {
        assert!(
            document.get(key).is_none(),
            "error document must not expose {key}"
        );
    }
    assert_eq!(document.as_object().unwrap().len(), 8);
    document
}

#[cfg(unix)]
fn assert_inspect_destination_error(output: &Output, reason: &str) {
    let document = assert_inspect_error_no_catalog(output);
    assert_eq!(document["error"]["code"], -32602);
    assert_eq!(document["truncated"], false);
    assert!(
        document["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(reason))
    );
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_file_writes_payload() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let output_dir = TestTempDir::new("inspect-output");
    let output_path = output_dir.join("inspect-output.json");
    std::fs::write(&output_path, b"{}\n").expect("seed existing inspect output");
    std::fs::set_permissions(&output_path, std::fs::Permissions::from_mode(0o640))
        .expect("set inspect output mode");
    let seeded_metadata = std::fs::metadata(&output_path).expect("inspect seeded output");

    let output = run_cli(&fixture_server_args(
        &[
            "inspect",
            "-f",
            "json",
            "-o",
            output_path
                .to_str()
                .expect("temp output path should be valid utf-8"),
        ],
        &[],
    ));

    assert!(
        output.status.success(),
        "inspect with output file should succeed, stderr: {}",
        stderr_str(&output)
    );
    assert!(
        output.stdout.is_empty(),
        "file success must leave stdout empty"
    );

    let contents = std::fs::read_to_string(&output_path)
        .expect("inspect --output should create and populate output file");
    let json: serde_json::Value =
        serde_json::from_str(&contents).expect("output file should contain valid json");
    assert_eq!(json["server"]["name"], "echo-server");
    assert!(
        json["tools"]
            .as_array()
            .is_some_and(|tools| !tools.is_empty())
    );
    let first_bytes = std::fs::read(&output_path).expect("read first inspect output");
    let first_metadata = std::fs::metadata(&output_path).expect("inspect first output metadata");
    assert_eq!(first_metadata.permissions().mode() & 0o777, 0o640);
    assert_eq!(first_metadata.uid(), seeded_metadata.uid());
    assert_eq!(first_metadata.gid(), seeded_metadata.gid());

    // Zero orphan staging/backup siblings may remain in the output directory.
    let entries: Vec<_> = std::fs::read_dir(&output_dir.path)
        .expect("read inspect output directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(
        entries,
        vec![std::ffi::OsString::from("inspect-output.json")],
        "inspect --output must not leave orphan staging files behind"
    );

    let second = run_cli(&fixture_server_args(
        &[
            "inspect",
            "-f",
            "json",
            "-o",
            output_path
                .to_str()
                .expect("temp output path should be valid utf-8"),
        ],
        &[],
    ));
    assert!(
        second.status.success(),
        "idempotent inspect with output file should succeed, stderr: {}",
        stderr_str(&second)
    );
    assert!(second.stdout.is_empty(), "no-op must leave stdout empty");
    let second_metadata =
        std::fs::metadata(&output_path).expect("inspect idempotent output metadata");
    assert_eq!(
        std::fs::read(&output_path).expect("read idempotent inspect output"),
        first_bytes
    );
    assert_eq!(second_metadata.ino(), first_metadata.ino());
    assert_eq!(second_metadata.permissions().mode() & 0o777, 0o640);
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_file_read_only_noop_and_refusal() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let directory = TestTempDir::new("inspect-read-only");
    let path = directory.join("output.json");
    let inspect = |format: &str| {
        run_cli(&fixture_server_args(
            &["inspect", "-f", format, "-o", path.to_str().unwrap()],
            &[],
        ))
    };
    assert!(inspect("json").status.success());
    let original = std::fs::read(&path).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(document["server"]["name"], "echo-server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let before = path.symlink_metadata().unwrap();
    for format in ["json", "text"] {
        let output = inspect(format);
        if format == "json" {
            assert!(output.status.success());
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(stderr_str(&output).contains("read-only"));
        }
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let after = path.symlink_metadata().unwrap();
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        assert_eq!(after.mode() & 0o777, 0o400);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_file_refuses_fifo_without_a_writer() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let directory = TestTempDir::new("inspect-output-fifo");
    let path = directory.join("output.json");
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let before = path.symlink_metadata().unwrap();
    for format in ["json", "text"] {
        let output = run_cli(&fixture_server_args(
            &["inspect", "-f", format, "-o", path.to_str().unwrap()],
            &[],
        ));
        assert_eq!(output.status.code(), Some(1));
        if format == "json" {
            assert_inspect_destination_error(&output, "regular file");
        } else {
            assert!(output.stdout.is_empty());
        }
        assert!(stderr_str(&output).contains("regular file"));
        let after = path.symlink_metadata().unwrap();
        assert!(after.file_type().is_fifo());
        assert_eq!(after.dev(), before.dev());
        assert_eq!(after.ino(), before.ino());
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_refuses_a_linked_ancestor_before_creation() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let directory = TestTempDir::new("inspect-linked-parent");
    let direct = directory.join("real");
    let link = directory.join("link");
    std::fs::create_dir(&direct).unwrap();
    std::fs::set_permissions(&direct, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&direct, &link).unwrap();
    let inspect = |parent: &Path, format: &str| {
        let path = parent.join("nested/output.json");
        run_cli(&fixture_server_args(
            &["inspect", "-f", format, "-o", path.to_str().unwrap()],
            &[],
        ))
    };
    for format in ["json", "text"] {
        let output = inspect(&link, format);
        assert_eq!(output.status.code(), Some(1));
        if format == "json" {
            assert_inspect_destination_error(&output, "non-symlink");
        } else {
            assert!(output.stdout.is_empty());
        }
        assert!(stderr_str(&output).contains("non-symlink"));
        assert_eq!(std::fs::read_link(&link).unwrap(), direct);
        assert_eq!(std::fs::read_dir(&direct).unwrap().count(), 0);
    }
    let output = inspect(&direct, "json");
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    let bytes = std::fs::read(direct.join("nested/output.json")).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["server"]["name"], "echo-server");
    assert_eq!(std::fs::read_dir(direct.join("nested")).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_file_refuses_symlink_target() {
    use std::os::unix::fs::symlink;

    let output_dir = TestTempDir::new("inspect-output-symlink");
    let real_target = output_dir.join("real-target.json");
    let seeded = b"{\"sentinel\":\"unchanged\"}\n";
    std::fs::write(&real_target, seeded).expect("seed real target file");
    let link_path = output_dir.join("inspect-link.json");
    symlink(&real_target, &link_path).expect("create symlink target");

    let output = run_cli(&fixture_server_args(
        &[
            "inspect",
            "-f",
            "json",
            "-o",
            link_path
                .to_str()
                .expect("symlink output path should be valid utf-8"),
        ],
        &[],
    ));

    assert_inspect_destination_error(&output, "symbolic link");
    let stderr = stderr_str(&output);
    assert!(
        stderr.to_ascii_lowercase().contains("symbolic link"),
        "expected symlink refusal diagnostic, got: {stderr}"
    );
    assert!(
        std::fs::symlink_metadata(&link_path)
            .expect("inspect symlink metadata")
            .file_type()
            .is_symlink(),
        "refused symlink must remain a symlink"
    );
    assert_eq!(
        std::fs::read(&real_target).expect("read real target after symlink refusal"),
        seeded,
        "symlink target bytes must remain untouched on refusal"
    );
    let mut entries: Vec<_> = std::fs::read_dir(&output_dir.path)
        .expect("list symlink test directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        vec![
            "inspect-link.json".to_owned(),
            "real-target.json".to_owned(),
        ],
        "symlink refusal must not leave staging files behind"
    );
}

#[cfg(unix)]
#[test]
fn e2e_cli_inspect_output_file_preserves_existing_on_failed_inspect() {
    use std::os::unix::fs::MetadataExt as _;

    let output_dir = TestTempDir::new("inspect-output-fail");
    let output_path = output_dir.join("existing.json");
    let missing = output_dir.join("workspace-server");
    let seeded = b"{\"previous\":\"preserved\"}\n";
    std::fs::write(&output_path, seeded).expect("seed existing inspect output");
    let before = std::fs::metadata(&output_path).expect("inspect seeded metadata");

    let output = run_cli(&[
        "inspect",
        "-f",
        "json",
        "-o",
        output_path
            .to_str()
            .expect("output path should be valid utf-8"),
        missing.to_str().expect("UTF-8 workspace server path"),
    ]);

    assert_inspect_error_no_catalog(&output);
    let after = std::fs::metadata(&output_path).expect("inspect preserved metadata");
    assert_eq!(
        std::fs::read(&output_path).expect("read preserved inspect output"),
        seeded,
        "failed inspect must not overwrite or truncate existing --output file"
    );
    assert_eq!(
        after.ino(),
        before.ino(),
        "failed inspect must leave existing --output inode untouched"
    );
}

#[test]
fn e2e_cli_inspect_unreachable_server_fails_with_error() {
    let workspace = TestTempDir::new("inspect-missing");
    let missing = workspace.join("workspace-server");
    let output = run_cli(&["inspect", missing.to_str().expect("UTF-8 workspace path")]);

    assert!(!output.status.success());

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("Failed to spawn subprocess")
            || stderr.contains("No such file")
            || stderr.contains("not found"),
        "inspect unreachable server should explain spawn failure; stderr: {stderr}"
    );
}

#[test]
fn e2e_cli_install_missing_args_fails() {
    let output = run_cli(&["install"]);

    assert!(!output.status.success());
}

#[test]
fn e2e_cli_test_missing_server_fails() {
    let output = run_cli(&["test"]);

    assert!(!output.status.success());
}

#[test]
fn e2e_cli_dev_missing_target_fails() {
    let output = run_cli(&["dev"]);

    assert!(!output.status.success());
}

// =============================================================================
// Invalid Option Tests
// =============================================================================

#[test]
fn e2e_cli_inspect_invalid_format_fails() {
    let output = run_cli(&["inspect", "-f", "invalid", "./server"]);

    assert!(!output.status.success());

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("invalid") || stderr.contains("error"),
        "Should reject invalid format"
    );
}

#[test]
fn e2e_cli_list_invalid_format_fails() {
    let output = run_cli(&["list", "-f", "invalid"]);

    assert!(!output.status.success());
}

#[test]
fn e2e_cli_dev_removed_network_options_fail() {
    for option in ["--host", "--port", "--transport"] {
        let output = run_cli(&["dev", option, "unused", "."]);
        assert!(
            !output.status.success(),
            "removed option {option} must be rejected"
        );
    }
}

#[test]
fn e2e_cli_test_removed_single_timeout_option_fails() {
    let output = run_cli(&["test", "--timeout", "30", "./server"]);

    assert!(
        !output.status.success(),
        "removed --timeout option must not remain as an alias"
    );
    assert!(
        stderr_str(&output).contains("--timeout"),
        "clap should identify the removed option"
    );
}

#[test]
fn e2e_cli_install_invalid_target_fails() {
    let output = run_cli(&["install", "-t", "invalid", "name", "./server"]);

    assert!(!output.status.success());
}

// =============================================================================
// Install Dry-Run Tests
// =============================================================================

#[test]
fn e2e_cli_install_dry_run_outputs_config() {
    let environment = IsolatedCliEnvironment::new("install-preview-claude");
    let output = environment.run(&[
        "install",
        "--dry-run",
        "my-test-server",
        "/path/to/server",
        "--",
        "--config",
        "config.json",
    ]);

    assert!(output.status.success());
    let stdout = stdout_str(&output);
    let (_, snippet) = stdout.split_once("\n\n").expect("Claude preview");
    let preview: serde_json::Value = serde_json::from_str(snippet).unwrap();
    let entry = &preview["mcpServers"]["my-test-server"];
    assert_eq!(entry["command"], "/path/to/server");
    assert_eq!(entry["type"], "stdio");
    assert_eq!(
        entry["args"],
        serde_json::json!(["--<option>", "<redacted>"])
    );
}

#[test]
fn e2e_cli_install_dry_run_cursor() {
    let environment = IsolatedCliEnvironment::new("install-preview-cursor");
    let output = environment.run(&[
        "install",
        "--dry-run",
        "-t",
        "cursor",
        "test-server",
        "/bin/server",
    ]);

    assert!(output.status.success());
    let stdout = stdout_str(&output);
    let (_, snippet) = stdout.split_once("\n\n").expect("Cursor preview");
    let preview: serde_json::Value = serde_json::from_str(snippet).unwrap();
    let entry = &preview["mcpServers"]["test-server"];
    assert_eq!(entry["command"], "/bin/server");
    assert_eq!(entry["type"], "stdio");
    assert!(entry.get("transport").is_none());
}

#[test]
fn e2e_cli_install_dry_run_cline() {
    let environment = IsolatedCliEnvironment::new("install-preview-cline");
    let output = environment.run(&[
        "install",
        "--dry-run",
        "-t",
        "cline",
        "test-server",
        "/bin/server",
    ]);

    assert!(output.status.success());
    let stdout = stdout_str(&output);
    assert!(stdout.contains("Cline settings"));
    let (_, snippet) = stdout.split_once("\n\n").expect("Cline preview");
    let preview: serde_json::Value = serde_json::from_str(snippet).expect("parse Cline preview");
    let entry = &preview["mcpServers"]["test-server"];
    assert_eq!(entry["transport"]["type"], "stdio");
    assert_eq!(entry["transport"]["command"], "/bin/server");
    assert!(entry.get("command").is_none());
    assert!(preview.get("cline.mcpServers").is_none());
}

// =============================================================================
// List Command Tests
// =============================================================================

#[test]
fn e2e_cli_list_default() {
    let environment = IsolatedCliEnvironment::new("list-default");
    let output = environment.run(&["list"]);

    assert!(
        output.status.success(),
        "isolated list should succeed, stderr: {}",
        stderr_str(&output)
    );
    assert!(
        stdout_str(&output).contains("No configured servers found."),
        "isolated list should report an empty registry, stdout: {}",
        stdout_str(&output)
    );
}

#[test]
fn e2e_cli_list_json_format() {
    let environment = IsolatedCliEnvironment::new("list-json");
    std::fs::write(
        environment.project.join("mcp.json"),
        r#"{"servers":{"isolated-server":{"command":"fixture-command","args":["--safe"],"env":{"TOKEN":"secret"},"cwd":"/srv/fixture"}}}"#,
    )
    .expect("write isolated project config");

    let output = environment.run(&["list", "-f", "json"]);
    assert!(
        output.status.success(),
        "isolated JSON list should succeed, stderr: {}",
        stderr_str(&output)
    );

    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("list JSON should parse");
    let root = document
        .as_object()
        .expect("list JSON root should be an object");
    assert_eq!(
        root.len(),
        5,
        "list JSON should expose its schema, servers, and mutation metadata"
    );
    assert_eq!(root["schema"], "fastmcp.cli.list/v1");
    assert_eq!(
        root.get("redacted").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        root.get("sanitized").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        root.get("truncated").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let servers = root
        .get("servers")
        .and_then(serde_json::Value::as_array)
        .expect("list JSON should contain a servers array");
    assert_eq!(
        servers.len(),
        1,
        "fixture should produce exactly one server"
    );

    let server = servers[0]
        .as_object()
        .expect("each list JSON server should be an object");
    assert!(server.get("name").is_some_and(serde_json::Value::is_string));
    assert!(
        server
            .get("source")
            .is_some_and(serde_json::Value::is_string)
    );
    assert!(
        server
            .get("command")
            .is_some_and(serde_json::Value::is_string)
    );
    assert!(server.get("args").is_some_and(serde_json::Value::is_array));
    assert!(server.get("env").is_some_and(serde_json::Value::is_object));
    assert!(server.get("cwd").is_some_and(serde_json::Value::is_string));
    assert!(
        server
            .get("enabled")
            .is_some_and(serde_json::Value::is_boolean)
    );
    assert_eq!(
        server.get("name").and_then(serde_json::Value::as_str),
        Some("isolated-server")
    );
    assert_eq!(
        server.get("source").and_then(serde_json::Value::as_str),
        Some("Project (mcp.json)")
    );
    assert_eq!(
        server.get("command").and_then(serde_json::Value::as_str),
        Some("fixture-command")
    );
    assert_eq!(server.get("args"), Some(&serde_json::json!(["--<option>"])));
    assert_eq!(
        server
            .get("env")
            .and_then(|environment| environment.get("TOKEN"))
            .and_then(serde_json::Value::as_str),
        Some("<redacted>")
    );
    assert_eq!(
        server.get("enabled").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        server.get("cwd").and_then(serde_json::Value::as_str),
        Some("/srv/fixture")
    );
}

#[test]
fn e2e_cli_list_validates_remote_credentials_with_url_userinfo() {
    const SECRET: &str = "CLI_LIST_REMOTE_CREDENTIAL_CANARY";
    let environment = IsolatedCliEnvironment::new("list-remote-userinfo");
    let config_path = environment.project.join("remote.json");
    let accepted = serde_json::json!({
        "type": "http",
        "url": format!("https://user:{SECRET}@remote.example.test/mcp"),
        "headers": {"X-Test": SECRET},
        "auth": {"token": SECRET},
        "oauth": {"accessToken": SECRET},
    });
    let list = |entry: &serde_json::Value| {
        let config = serde_json::json!({"mcpServers": {"remote": entry}});
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        environment.run(&[
            "list",
            "--config",
            config_path.to_str().unwrap(),
            "--format",
            "json",
        ])
    };

    let output = list(&accepted);
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(!stdout_str(&output).contains(SECRET));
    assert!(output.stderr.is_empty());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let servers = document["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0]["name"], "remote");
    assert_eq!(servers[0]["transport"], "streamable-http");
    assert_eq!(
        servers[0]["endpoint"],
        "https://remote.example.test/<redacted-route>"
    );
    assert_eq!(servers[0]["credentials_configured"], true);
    assert_eq!(document["redacted"], true);

    for (field, malformed) in [
        ("headers", serde_json::json!({"X-Test": [SECRET]})),
        ("auth", serde_json::json!([SECRET])),
        ("oauth", serde_json::json!(SECRET)),
    ] {
        let mut rejected = accepted.clone();
        rejected[field] = malformed;
        let output = list(&rejected);
        assert!(!output.status.success(), "accepted malformed {field}");
        assert!(output.stdout.is_empty(), "emitted partial list for {field}");
        let diagnostics = stderr_str(&output);
        assert!(
            diagnostics.contains("schema validation failed"),
            "{diagnostics}"
        );
        assert!(!diagnostics.contains(SECRET));
    }
}

#[test]
fn e2e_cli_list_machine_formats_preserve_exact_strings_and_redact_secrets() {
    const NAME: &str = "名前 \\n\n\t\u{1b}\u{202e}";
    const COMMAND: &str = "実行\\literal\n\t";
    const CWD: &str = "/srv/東京\\literal\n\t";
    const SECRET: &str = "LIST_MACHINE_SECRET_CANARY";
    let environment = IsolatedCliEnvironment::new("list-machine-exact");
    let config = serde_json::json!({
        "servers": {
            NAME: {
                "command": COMMAND,
                "args": ["--", SECRET],
                "env": {"\n": SECRET, "\\x0A": SECRET, "名前": SECRET},
                "cwd": CWD,
            },
        },
    });
    std::fs::write(
        environment.project.join("mcp.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .expect("write exact-string project config");

    for format in ["json", "yaml"] {
        let output = environment.run(&["list", "-f", format]);
        assert!(output.status.success(), "{format}: {}", stderr_str(&output));
        let document: serde_json::Value = if format == "json" {
            serde_json::from_slice(&output.stdout).expect("list JSON parses")
        } else {
            serde_yaml::from_slice(&output.stdout).expect("list YAML parses")
        };
        assert_eq!(document["schema"], "fastmcp.cli.list/v1");
        assert_eq!(document["servers"].as_array().unwrap().len(), 1);
        let server = &document["servers"][0];
        assert_eq!(server["name"], NAME);
        assert_eq!(server["command"], COMMAND);
        assert_eq!(server["cwd"], CWD);
        assert_eq!(server["args"], serde_json::json!(["--", "<redacted>"]));
        assert_eq!(server["env"].as_object().unwrap().len(), 3);
        for key in ["\n", "\\x0A", "名前"] {
            assert_eq!(server["env"][key], "<redacted>");
        }
        assert_eq!(document["redacted"], true);
        assert_eq!(document["sanitized"], false);
        assert_eq!(document["truncated"], false);
        for text in [stdout_str(&output), stderr_str(&output)] {
            assert!(!text.contains(SECRET));
            assert!(!text.contains('\u{1b}'));
        }
    }
}

// =============================================================================
// Concurrent Execution Tests
// =============================================================================

#[test]
fn e2e_cli_concurrent_help() {
    use std::thread;

    // Launch multiple help commands concurrently
    let handles: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(|| {
                let output = run_cli(&["--help"]);
                assert!(output.status.success());
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("Thread should not panic");
    }
}

// =============================================================================
// Environment Variable Tests
// =============================================================================

#[test]
fn e2e_cli_run_env_parsing() {
    // Just verify the argument parsing works (won't actually run server)
    let output = run_cli(&["run", "--help"]);

    let stdout = stdout_str(&output);
    assert!(stdout.contains("-e") || stdout.contains("--env"));
}

// =============================================================================
// Output Format Tests
// =============================================================================

#[test]
fn e2e_cli_test_json_option() {
    let output = run_cli(&["test", "--help"]);

    assert!(output.status.success());

    let stdout = stdout_str(&output);
    assert!(stdout.contains("--json"), "Should support --json output");
}

#[test]
fn cli_http_bearer_file_grammar() {
    let read_help = |args: &[&str]| {
        let mut command = Command::new(get_binary_path());
        command
            .args(args)
            .env("NO_COLOR", "1")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("FORCE_COLOR");
        run_command(command)
    };
    let help = read_help(&["inspect", "--help"]);
    assert!(help.status.success());
    assert!(
        stdout_str(&help).contains("--bearer-token-file <PATH>"),
        "{}",
        stdout_str(&help)
    );
    let missing_http = run_cli(&["inspect", "--bearer-token-file", "token.txt"]);
    assert!(!missing_http.status.success());
    assert!(stderr_str(&missing_http).contains("--http-url"));
    #[cfg(feature = "tasks")]
    {
        let help = read_help(&["tasks", "get", "--help"]);
        assert!(help.status.success());
        assert!(
            stdout_str(&help).contains("--bearer-token-file <PATH>"),
            "{}",
            stdout_str(&help)
        );
        let missing_http = run_cli(&[
            "tasks",
            "get",
            "task-id",
            "--bearer-token-file",
            "token.txt",
        ]);
        assert!(!missing_http.status.success());
        assert!(stderr_str(&missing_http).contains("--http-url"));
    }
}

#[cfg(unix)]
#[test]
fn cli_http_bearer_file_refuses_invalid_inputs_before_contact() {
    let root = TestTempDir::new("bearer-file-admission");
    let path = root.join("credential-path-canary");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let https = format!("https://{address}/mcp");
    let invoke = |endpoint: &str, file: &Path| {
        let mut command = Command::new(get_binary_path());
        command
            .args([
                "inspect",
                "--protocol-policy",
                "modern-only",
                "--http-url",
                endpoint,
                "--bearer-token-file",
            ])
            .arg(file);
        let result = run_with_deadline(command, Duration::from_secs(3))
            .expect("invalid credential admission must not wait for network traffic");
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!stderr_str(&result).contains("credential-path-canary"));
        assert!(!stderr_str(&result).contains("credential-content-canary"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        result
    };
    std::fs::write(&path, "credential-content-canary\n").unwrap();
    let cleartext = invoke(&format!("http://{address}/mcp"), &path);
    assert!(stderr_str(&cleartext).contains("requires an HTTPS --http-url"));
    for (index, bytes) in [
        Vec::new(),
        b"\n".to_vec(),
        b"credential-content-canary\nsecond-line".to_vec(),
        b"credential-content-canary\r".to_vec(),
        b"Bearer credential-content-canary".to_vec(),
        b"credential-content-canary\0".to_vec(),
        "credential-content-canary\u{009b}".as_bytes().to_vec(),
        vec![0xff],
        vec![b'x'; 16 * 1024 + 1],
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&path, &bytes).unwrap();
        let result = invoke(&https, &path);
        assert!(stderr_str(&result).contains("readable regular UTF-8 token file"));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::write(root.join(format!("case-{index}.stderr")), &result.stderr).unwrap();
    }
    invoke(&https, &root.join("missing"));
    invoke(&https, &root);
}

#[cfg(unix)]
#[test]
fn cli_http_bearer_file_refuses_fifo_without_blocking() {
    let root = TestTempDir::new("bearer-fifo");
    let fifo = root.join("token.fifo");
    let created = Command::new("mkfifo").arg(&fifo).output().unwrap();
    assert!(created.status.success(), "{}", stderr_str(&created));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = Command::new(get_binary_path());
    command
        .args([
            "inspect",
            "--protocol-policy",
            "modern-only",
            "--http-url",
            &format!("https://{}/mcp", listener.local_addr().unwrap()),
            "--bearer-token-file",
        ])
        .arg(&fifo);
    let result = run_with_deadline(command, Duration::from_secs(3))
        .expect("a FIFO with no writer must not block credential admission");
    assert!(!result.status.success());
    assert!(stderr_str(&result).contains("readable regular UTF-8 token file"));
    assert!(result.stdout.is_empty());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    use std::os::unix::fs::FileTypeExt as _;
    assert!(
        std::fs::symlink_metadata(fifo)
            .unwrap()
            .file_type()
            .is_fifo()
    );
}

#[cfg(not(feature = "tasks"))]
#[test]
fn cli_02_feature_off_is_actionable_and_absent_from_help() {
    let help = run_cli(&["--help"]);
    assert!(help.status.success());
    assert!(!stdout_str(&help).contains("tasks Get, watch"));
    let disabled = run_cli(&["tasks", "get", "task-1"]);
    assert!(!disabled.status.success());
    assert!(disabled.stdout.is_empty());
    assert!(stderr_str(&disabled).contains("--features tasks"));
}

#[cfg(feature = "tasks")]
#[test]
fn cli_02_a_planted_negative() {
    for id in [
        String::new(),
        "x".repeat(1025),
        "unsafe\u{1b}[2J".to_owned(),
    ] {
        let output = run_cli(&["tasks", "get", &id, "--server", "/must-not-be-spawned"]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(stderr_str(&output).contains("task ID must contain"));
        assert!(!stderr_str(&output).contains("unsafe"));
    }
    for removed in ["list", "submit", "result", "stats"] {
        let mut command = Command::new(get_binary_path());
        command
            .args(["tasks", removed, "--help"])
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .env("NO_COLOR", "1")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("FORCE_COLOR");
        let output = run_command(command);
        assert!(
            !output.status.success(),
            "removed custom task command: {removed}; stderr: {}",
            stderr_str(&output)
        );
        assert!(
            stderr_str(&output).contains(&format!("unrecognized subcommand '{removed}'")),
            "removed spelling must fail command recognition: {removed}; stderr: {}",
            stderr_str(&output)
        );
    }
}

/// Actual TLS termination and bearer admission in front of the compiled
/// framework fixture. This does not claim native server auth qualification.
#[cfg(all(unix, feature = "e2e-fixture", feature = "native-tls-roots"))]
mod authenticated_http {
    use super::*;
    use serde_json::Value;

    pub(super) struct TlsProxy {
        pub(super) root: TestTempDir,
        pub(super) token: String,
        pub(super) endpoint: String,
        process: ProcessGroupGuard,
    }

    fn openssl(root: &Path, label: &str, arguments: &[&str]) {
        let mut command = Command::new("openssl");
        command.current_dir(root).args(arguments);
        let output = run_command(command);
        std::fs::write(root.join(format!("openssl-{label}.stdout")), &output.stdout).unwrap();
        std::fs::write(root.join(format!("openssl-{label}.stderr")), &output.stderr).unwrap();
        assert!(
            output.status.success(),
            "openssl {label}: {}",
            stderr_str(&output)
        );
    }

    fn wait_for_text(path: &Path, text: &str) {
        let start = Instant::now();
        while !std::fs::read_to_string(path).is_ok_and(|value| value.contains(text)) {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "readiness missing: {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn framework_http(root: &Path) -> (ProcessGroupGuard, String) {
        let ready = root.join("backend.ready");
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"));
        command
            .arg("--http-ready")
            .arg(&ready)
            .stdout(std::fs::File::create(root.join("backend.stdout")).unwrap())
            .stderr(std::fs::File::create(root.join("backend.stderr")).unwrap());
        let process = ProcessGroupGuard::spawn(&mut command);
        wait_for_text(&ready, "http://");
        (process, std::fs::read_to_string(ready).unwrap())
    }

    impl TlsProxy {
        pub(super) fn new(backend: &str) -> Self {
            let root = TestTempDir::new("bearer-tls");
            std::fs::create_dir(root.join("empty-roots")).unwrap();
            std::fs::write(root.join("leaf.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
            openssl(
                &root,
                "ca",
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    "ca.key",
                    "-out",
                    "ca.pem",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=FastMCP CLI ephemeral CA",
                ],
            );
            openssl(
                &root,
                "leaf",
                &[
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    "leaf.key",
                    "-out",
                    "leaf.csr",
                    "-subj",
                    "/CN=localhost",
                ],
            );
            openssl(
                &root,
                "sign",
                &[
                    "x509",
                    "-req",
                    "-in",
                    "leaf.csr",
                    "-CA",
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
                    "-CAcreateserial",
                    "-out",
                    "leaf.pem",
                    "-days",
                    "1",
                    "-extfile",
                    "leaf.ext",
                ],
            );
            let token = format!("cli-bearer-{}", root.file_name().unwrap().to_string_lossy());
            std::fs::write(root.join("token.txt"), format!("{token}\r\n")).unwrap();
            let mut command = Command::new("python3");
            command
                .arg("-c")
                .arg(TLS_PROXY)
                .current_dir(&root)
                .env("CLI_TLS_BACKEND", backend)
                .env("CLI_TLS_TOKEN", &token)
                .stdout(std::fs::File::create(root.join("proxy.stdout")).unwrap())
                .stderr(std::fs::File::create(root.join("proxy.stderr")).unwrap());
            let process = ProcessGroupGuard::spawn(&mut command);
            wait_for_text(&root.join("ready"), "https://");
            let endpoint = std::fs::read_to_string(root.join("ready")).unwrap();
            println!("CLI TLS observations retained at {}", root.display());
            Self {
                root,
                token,
                endpoint,
                process,
            }
        }

        pub(super) fn command(&self, arguments: &[&str]) -> Command {
            let mut command = Command::new(get_binary_path());
            command
                .args(arguments)
                .args(["--http-url", &self.endpoint, "--bearer-token-file"])
                .arg(self.root.join("token.txt"))
                .env("SSL_CERT_FILE", self.root.join("ca.pem"))
                .env("SSL_CERT_DIR", self.root.join("empty-roots"));
            command
        }

        pub(super) fn run(&self, label: &str, arguments: &[&str]) -> Output {
            let output = run_command(self.command(arguments));
            std::fs::write(self.root.join(format!("{label}.stdout")), &output.stdout).unwrap();
            std::fs::write(self.root.join(format!("{label}.stderr")), &output.stderr).unwrap();
            assert!(!stdout_str(&output).contains(&self.token));
            assert!(!stderr_str(&output).contains(&self.token));
            output
        }

        pub(super) fn observations(&self) -> Vec<Value> {
            let path = self.root.join("requests.jsonl");
            if !path.exists() {
                return Vec::new();
            }
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        pub(super) fn stop(&mut self) {
            self.process
                .kill_and_reap()
                .expect("TLS proxy process group cleanup");
        }
    }

    const INSPECT: &[&str] = &[
        "inspect",
        "--protocol-policy",
        "modern-only",
        "--format",
        "json",
    ];

    fn assert_catalog(output: &Output) {
        assert!(output.status.success(), "{}", stderr_str(output));
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["server"]["name"], "fastmcp-cli-e2e-server");
        assert_eq!(document["protocol"]["version"], "2026-07-28");
        assert!(
            document["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "echo")
        );
        assert!(
            document["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|resource| resource["uri"] == "test://status")
        );
        assert!(
            document["prompts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|prompt| prompt["name"] == "greeting")
        );
    }

    #[test]
    fn cli_http_bearer_file_positive() {
        let root = TestTempDir::new("bearer-inspect");
        let (mut backend, endpoint) = framework_http(&root);
        let mut proxy = TlsProxy::new(&endpoint);
        assert_catalog(&proxy.run("inspect", INSPECT));
        let rows = proxy.observations();
        assert!(rows.len() >= 4);
        assert!(rows.iter().all(|row| row["authorized"] == true
            && row["forwarded"] == true
            && row["path"] == "/mcp"));
        for method in [
            "server/discover",
            "tools/list",
            "resources/list",
            "prompts/list",
        ] {
            assert!(rows.iter().any(|row| row["method"] == method));
        }
        proxy.stop();
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }

    #[test]
    fn cli_http_bearer_file_planted_negative() {
        let root = TestTempDir::new("bearer-inspect-negative");
        let (mut backend, endpoint) = framework_http(&root);
        let mut proxy = TlsProxy::new(&endpoint);
        std::fs::write(
            proxy.root.join("token.txt"),
            format!("{}-wrong\r\n", proxy.token),
        )
        .unwrap();
        let rejected = proxy.run("wrong-token", INSPECT);
        assert!(!rejected.status.success());
        assert_inspect_error_no_catalog(&rejected);
        let rows = proxy.observations();
        assert_eq!(rows.len(), 1, "no authenticated fallback or retry");
        assert_eq!(rows[0]["authorized"], false);
        assert_eq!(rows[0]["forwarded"], false);
        // Change only the token bytes in the same file; the same CLI now reads the catalog.
        std::fs::write(proxy.root.join("token.txt"), format!("{}\r\n", proxy.token)).unwrap();
        assert_catalog(&proxy.run("correct-token", INSPECT));
        assert!(
            proxy.observations()[1..]
                .iter()
                .all(|row| row["forwarded"] == true)
        );
        proxy.stop();
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }

    #[test]
    fn cli_http_bearer_file_untrusted_ca() {
        let root = TestTempDir::new("bearer-inspect-ca");
        let (mut backend, endpoint) = framework_http(&root);
        let mut proxy = TlsProxy::new(&endpoint);
        openssl(
            &proxy.root,
            "untrusted",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "untrusted.key",
                "-out",
                "untrusted.pem",
                "-days",
                "1",
                "-subj",
                "/CN=Unrelated CLI CA",
            ],
        );
        let mut command = proxy.command(INSPECT);
        command.env("SSL_CERT_FILE", proxy.root.join("untrusted.pem"));
        let rejected = run_command(command);
        std::fs::write(proxy.root.join("untrusted.stderr"), &rejected.stderr).unwrap();
        assert!(!rejected.status.success());
        assert_inspect_error_no_catalog(&rejected);
        assert!(!stdout_str(&rejected).contains(&proxy.token));
        assert!(!stderr_str(&rejected).contains(&proxy.token));
        assert!(
            proxy.observations().is_empty(),
            "untrusted TLS cannot reach HTTP admission"
        );
        assert_catalog(&proxy.run("trusted", INSPECT));
        proxy.stop();
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }

    #[test]
    fn cli_http_bearer_file_reflected_error_is_redacted() {
        let root = TestTempDir::new("bearer-inspect-reflection");
        let (mut backend, endpoint) = framework_http(&root);
        let mut proxy = TlsProxy::new(&endpoint);
        assert_catalog(&proxy.run("ordinary", INSPECT));
        let before = proxy.observations().len();
        std::fs::write(proxy.root.join("reflect-error"), "enabled").unwrap();
        let rejected = proxy.run("reflected", INSPECT);
        assert!(!rejected.status.success());
        let document = assert_inspect_error_no_catalog(&rejected);
        assert!(
            document["error"]["message"]
                .as_str()
                .is_some_and(|msg| msg.contains("payload withheld")),
            "reflected error message must be withheld"
        );
        assert!(stderr_str(&rejected).contains("payload withheld"));
        let rows = proxy.observations();
        assert_eq!(rows.len(), before + 1);
        assert_eq!(rows[before]["authorized"], true);
        assert_eq!(rows[before]["forwarded"], false);
        proxy.stop();
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }

    const TLS_PROXY: &str = r"
import http.client, http.server, json, os, pathlib, ssl, threading, urllib.parse
backend = urllib.parse.urlsplit(os.environ['CLI_TLS_BACKEND'])
log_lock = threading.Lock()
class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        assert 0 < length <= 1048576
        body = self.rfile.read(length)
        request = json.loads(body)
        authorized = self.headers.get('Authorization') == 'Bearer ' + os.environ['CLI_TLS_TOKEN']
        reflect = pathlib.Path('reflect-error').exists()
        with log_lock:
            with open('requests.jsonl', 'a') as log:
                log.write(json.dumps({'method':request.get('method'), 'path':self.path, 'authorized':authorized, 'forwarded':authorized and not reflect})+'\n')
        if not authorized:
            self.respond(401, b'Unauthorized', 'text/plain')
            return
        if reflect:
            payload = {'jsonrpc':'2.0','id':request['id'],'error':{'code':-32603,'message':os.environ['CLI_TLS_TOKEN']}}
            self.respond(200, json.dumps(payload).encode(), 'application/json')
            return
        connection = http.client.HTTPConnection(backend.hostname, backend.port, timeout=30)
        try:
            headers = {key:value for key,value in self.headers.items() if key.lower() not in ['host','connection','authorization']}
            connection.request('POST', self.path, body, headers)
            response = connection.getresponse()
            self.send_response(response.status)
            for key,value in response.getheaders():
                if key.lower() not in ['connection','content-length','transfer-encoding']:
                    self.send_header(key,value)
            self.send_header('Transfer-Encoding','chunked')
            self.end_headers()
            while True:
                chunk = response.read1(65536)
                if not chunk: break
                self.wfile.write(('%x\r\n' % len(chunk)).encode()+chunk+b'\r\n')
                self.wfile.flush()
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            connection.close()
    def respond(self, status, body, content_type):
        self.send_response(status)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
server = http.server.ThreadingHTTPServer(('127.0.0.1',0),Proxy)
server.daemon_threads = True
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('leaf.pem','leaf.key')
server.socket = context.wrap_socket(server.socket,server_side=True)
pathlib.Path('ready').write_text('https://127.0.0.1:%d/mcp' % server.server_port)
server.serve_forever()
";
}

#[cfg(all(unix, feature = "tasks", feature = "e2e-fixture"))]
mod task_commands {
    use super::*;
    use serde_json::{Value, json};

    struct TaskFixture {
        root: TestTempDir,
        task: Value,
    }

    impl TaskFixture {
        fn new(input_required: bool) -> Self {
            Self::new_with_status(if input_required {
                "input_required"
            } else {
                "working"
            })
        }

        fn new_with_status(status: &str) -> Self {
            let root = TestTempDir::new("official-tasks");
            let task_id = format!("task-{}", root.file_name().unwrap().to_string_lossy());
            let mut task = json!({
                "taskId": task_id,
                "status": status,
                "statusMessage": "[bold]work\u{1b}[2J\nAuthorization: Bearer test-secret-123",
                "createdAt": "2026-07-28T12:00:00.000Z",
                "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
                "ttlMs": null,
            });
            if status == "input_required" {
                task["inputRequests"] = json!({"roots": {"method": "roots/list"}});
            } else if status == "completed" {
                task["result"] = json!({"content": []});
            } else if status == "failed" {
                task["error"] = json!({"code": -32603, "message": "task execution failed"});
            }
            std::fs::write(root.join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();
            Self { root, task }
        }

        fn id(&self) -> &str {
            self.task["taskId"].as_str().unwrap()
        }

        fn stdio(&self, action: &str, extra: &[&str]) -> Output {
            self.stdio_for(self.id(), action, extra)
        }

        fn stdio_for(&self, task_id: &str, action: &str, extra: &[&str]) -> Output {
            let mut command = Command::new(get_binary_path());
            command
                .args([
                    "tasks",
                    action,
                    task_id,
                    "--server",
                    env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"),
                    "--server-arg",
                ])
                .arg(self.root.join("task.json"))
                .arg("--server-arg")
                .arg(self.root.join("changed.json"))
                .args(extra);
            run_command(command)
        }

        fn http(&self) -> (ProcessGroupGuard, String) {
            let mut command = Command::new(env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"));
            command
                .arg(self.root.join("task.json"))
                .arg(self.root.join("changed.json"))
                .arg(self.root.join("ready"))
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(self.root.join("server.stderr")).unwrap());
            let process = ProcessGroupGuard::spawn(&mut command);
            wait_for_file(&self.root.join("ready"), "http://");
            let endpoint = std::fs::read_to_string(self.root.join("ready")).unwrap();
            (process, endpoint)
        }

        fn with_supervisor(self, scenario: &str) -> Self {
            std::fs::write(self.root.join(format!("transition_to_{scenario}")), b"").unwrap();
            self
        }

        fn spawn_http_watch(
            &self,
            endpoint: &str,
            tag: &str,
            extra: &[&str],
        ) -> (ProcessGroupGuard, PathBuf, PathBuf) {
            let stdout_path = self.root.join(format!("watch_{tag}.stdout"));
            let stderr_path = self.root.join(format!("watch_{tag}.stderr"));
            let mut command = Command::new(get_binary_path());
            command
                .args([
                    "tasks",
                    "watch",
                    self.id(),
                    "--http-url",
                    endpoint,
                    "--json",
                ])
                .args(extra)
                .stdout(std::fs::File::create(&stdout_path).unwrap())
                .stderr(std::fs::File::create(&stderr_path).unwrap());
            let watch = ProcessGroupGuard::spawn(&mut command);
            wait_for_file(&stdout_path, "watch-acknowledged");
            (watch, stdout_path, stderr_path)
        }

        fn send_roots_update(&self, endpoint: &str) -> Value {
            let input = self.root.join("input.json");
            std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
            document(&run_cli(&[
                "tasks",
                "update",
                self.id(),
                "--http-url",
                endpoint,
                "--json",
                "--input-file",
                input.to_str().unwrap(),
            ]))
        }

        fn spawn_stdio_watch(
            &self,
            tag: &str,
            extra: &[&str],
        ) -> (ProcessGroupGuard, PathBuf, PathBuf) {
            let stdout_path = self.root.join(format!("watch_stdio_{tag}.stdout"));
            let stderr_path = self.root.join(format!("watch_stdio_{tag}.stderr"));
            let mut command = Command::new(get_binary_path());
            command
                .args([
                    "tasks",
                    "watch",
                    self.id(),
                    "--server",
                    env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"),
                    "--server-arg",
                ])
                .arg(self.root.join("task.json"))
                .arg("--server-arg")
                .arg(self.root.join("changed.json"))
                .args(["--json"])
                .args(extra)
                .stdout(std::fs::File::create(&stdout_path).unwrap())
                .stderr(std::fs::File::create(&stderr_path).unwrap());
            let watch = ProcessGroupGuard::spawn(&mut command);
            wait_for_file(&stdout_path, "watch-acknowledged");
            std::fs::write(self.root.join("watch_ready"), b"").unwrap();
            (watch, stdout_path, stderr_path)
        }
    }

    struct WatchReconnectProxy {
        endpoint: String,
        process: ProcessGroupGuard,
    }

    impl WatchReconnectProxy {
        fn new(backend: &str) -> Self {
            Self::new_with_foreign_second_ack(backend, false)
        }

        fn new_with_foreign_second_ack(backend: &str, foreign_second_ack: bool) -> Self {
            let root = TestTempDir::new("task-watch-reconnect");
            let mut command = Command::new("python3");
            command
                .arg("-c")
                .arg(WATCH_RECONNECT_PROXY)
                .current_dir(&root)
                .env("CLI_WATCH_BACKEND", backend)
                .env(
                    "CLI_WATCH_FOREIGN_SECOND_ACK",
                    if foreign_second_ack { "1" } else { "0" },
                )
                .stdout(std::fs::File::create(root.join("proxy.stdout")).unwrap())
                .stderr(std::fs::File::create(root.join("proxy.stderr")).unwrap());
            let process = ProcessGroupGuard::spawn(&mut command);
            wait_for_file(&root.join("ready"), "http://");
            let endpoint = std::fs::read_to_string(root.join("ready")).unwrap();
            Self { endpoint, process }
        }

        fn stop(&mut self) {
            self.process
                .kill_and_reap()
                .expect("watch reconnect proxy process group cleanup");
        }
    }

    struct TaskTimeoutProxy {
        root: TestTempDir,
        endpoint: String,
        process: ProcessGroupGuard,
    }

    impl TaskTimeoutProxy {
        fn new(backend: &str, delay: Duration) -> Self {
            let root = TestTempDir::new("task-timeout");
            let mut command = Command::new("python3");
            command
                .arg("-c")
                .arg(TASK_TIMEOUT_PROXY)
                .current_dir(&root)
                .env("CLI_TASK_TIMEOUT_BACKEND", backend)
                .env("CLI_TASK_TIMEOUT_DELAY_MS", delay.as_millis().to_string())
                .stdout(std::fs::File::create(root.join("proxy.stdout")).unwrap())
                .stderr(std::fs::File::create(root.join("proxy.stderr")).unwrap());
            let process = ProcessGroupGuard::spawn(&mut command);
            wait_for_file(&root.join("ready"), "http://");
            let endpoint = std::fs::read_to_string(root.join("ready")).unwrap();
            Self {
                root,
                endpoint,
                process,
            }
        }

        fn was_update_forwarded(&self) -> bool {
            self.root.join("update-forwarded").exists()
        }

        fn stop(&mut self) {
            self.process
                .kill_and_reap()
                .expect("task timeout proxy process group cleanup");
        }
    }

    const WATCH_RECONNECT_PROXY: &str = r"
import http.client, http.server, json, os, pathlib, threading, urllib.parse
backend = urllib.parse.urlsplit(os.environ['CLI_WATCH_BACKEND'])
first_listen_lock = threading.Lock()
listen_count = 0
MAX_SSE_BUFFER_BYTES = 1048576

class SseReader:
    def __init__(self, response):
        self.response = response
        self.buffer = bytearray()
    def next_event(self):
        while True:
            boundaries = []
            for marker in [b'\r\n\r\n', b'\n\n', b'\r\r']:
                offset = self.buffer.find(marker)
                if offset >= 0:
                    boundaries.append((offset, len(marker)))
            if boundaries:
                offset, marker_length = min(boundaries)
                end = offset + marker_length
                event = bytes(self.buffer[:end])
                del self.buffer[:end]
                return event
            chunk = self.response.read1(65536)
            if not chunk:
                return None
            self.buffer.extend(chunk)
            if len(self.buffer) > MAX_SSE_BUFFER_BYTES:
                raise RuntimeError('SSE acknowledgement exceeded the 1MB bound')

def event_payload(event):
    data_lines = []
    for line in event.splitlines():
        if line.startswith(b'data:'):
            value = line[5:]
            if value.startswith(b' '):
                value = value[1:]
            data_lines.append(value)
    if not data_lines:
        return None
    try:
        return json.loads(b'\n'.join(data_lines))
    except (TypeError, ValueError):
        return None

def is_correlated_ack(event, request_id):
    payload = event_payload(event)
    if (not isinstance(payload, dict)
            or payload.get('method') != 'notifications/subscriptions/acknowledged'):
        return False
    params = payload.get('params')
    if not isinstance(params, dict):
        return False
    metadata = params.get('_meta')
    return (isinstance(metadata, dict)
            and metadata.get('io.modelcontextprotocol/subscriptionId') == request_id)

class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def do_POST(self):
        global listen_count
        length = int(self.headers['Content-Length'])
        assert 0 < length <= 1048576
        body = self.rfile.read(length)
        request = json.loads(body)
        with first_listen_lock:
            listen = request.get('method') == 'subscriptions/listen'
            if listen:
                listen_count += 1
            inject_terminal = listen and listen_count == 1
            foreign_second_ack = (
                listen
                and listen_count == 2
                and os.environ.get('CLI_WATCH_FOREIGN_SECOND_ACK') == '1'
            )
        connection = http.client.HTTPConnection(backend.hostname, backend.port, timeout=30)
        try:
            headers = {
                key: value
                for key, value in self.headers.items()
                if key.lower() not in ['host', 'connection']
            }
            connection.request('POST', self.path, body, headers)
            response = connection.getresponse()
            self.send_response(response.status)
            for key,value in response.getheaders():
                if key.lower() not in ['connection','content-length','transfer-encoding']:
                    self.send_header(key,value)
            self.send_header('Transfer-Encoding','chunked')
            self.end_headers()
            if inject_terminal or foreign_second_ack:
                reader = SseReader(response)
                while True:
                    event = reader.next_event()
                    if event is None:
                        raise RuntimeError(
                            'backend ended before the correlated watch acknowledgement'
                        )
                    if is_correlated_ack(event, request['id']):
                        if foreign_second_ack:
                            payload = event_payload(event)
                            payload['params']['_meta']['io.modelcontextprotocol/subscriptionId'] = (
                                request['id'] + 1
                                if isinstance(request['id'], int)
                                else 'foreign-'+str(request['id'])
                            )
                            event = (
                                'data: '
                                + json.dumps(payload, separators=(',', ':'))
                                + '\n\n'
                            ).encode()
                        self.wfile.write(('%x\r\n' % len(event)).encode()+event+b'\r\n')
                        self.wfile.flush()
                        break
                    self.wfile.write(('%x\r\n' % len(event)).encode()+event+b'\r\n')
                    self.wfile.flush()
                if inject_terminal:
                    terminal = {
                    'jsonrpc':'2.0',
                    'id':request['id'],
                    'result':{
                        'resultType':'complete',
                        '_meta':{'io.modelcontextprotocol/subscriptionId':request['id']}
                    }
                    }
                    data = ('data: '+json.dumps(terminal, separators=(',',':'))+'\n\n').encode()
                    self.wfile.write(('%x\r\n' % len(data)).encode()+data+b'\r\n0\r\n\r\n')
                    self.wfile.flush()
                    pathlib.Path('first-listen-injected').write_text('terminal-response')
                else:
                    if reader.buffer:
                        remainder = bytes(reader.buffer)
                        self.wfile.write(('%x\r\n' % len(remainder)).encode()+remainder+b'\r\n')
                        self.wfile.flush()
                        reader.buffer.clear()
                    while True:
                        chunk = response.read1(65536)
                        if not chunk: break
                        self.wfile.write(('%x\r\n' % len(chunk)).encode()+chunk+b'\r\n')
                        self.wfile.flush()
                    self.wfile.write(b'0\r\n\r\n')
                    self.wfile.flush()
            else:
                while True:
                    chunk = response.read1(65536)
                    if not chunk: break
                    self.wfile.write(('%x\r\n' % len(chunk)).encode()+chunk+b'\r\n')
                    self.wfile.flush()
                self.wfile.write(b'0\r\n\r\n')
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            connection.close()

server = http.server.ThreadingHTTPServer(('127.0.0.1',0),Proxy)
server.daemon_threads = True
pathlib.Path('ready').write_text('http://127.0.0.1:%d/mcp' % server.server_port)
server.serve_forever()
";

    const TASK_TIMEOUT_PROXY: &str = r"
import http.client, http.server, json, os, pathlib, socket, time, urllib.parse
backend = urllib.parse.urlsplit(os.environ['CLI_TASK_TIMEOUT_BACKEND'])
delay = int(os.environ['CLI_TASK_TIMEOUT_DELAY_MS']) / 1000

class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        assert 0 < length <= 1048576
        body = self.rfile.read(length)
        request = json.loads(body)
        if request.get('method') == 'tasks/update':
            time.sleep(delay)
            pathlib.Path('update-settled').write_text('settled')
            self.connection.setblocking(False)
            try:
                client_closed = False
                try:
                    if self.connection.recv(1, socket.MSG_PEEK) == b'':
                        client_closed = True
                except (ConnectionResetError, BrokenPipeError):
                    client_closed = True
                except BlockingIOError:
                    pass
            finally:
                self.connection.setblocking(True)
            if client_closed:
                pathlib.Path('update-decided').write_text('closed')
                return
            pathlib.Path('update-forwarded').write_text('1')
            pathlib.Path('update-decided').write_text('forwarded')
        connection = http.client.HTTPConnection(backend.hostname, backend.port, timeout=30)
        try:
            headers = {
                key: value
                for key, value in self.headers.items()
                if key.lower() not in ['host', 'connection']
            }
            connection.request('POST', self.path, body, headers)
            response = connection.getresponse()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ['connection', 'content-length', 'transfer-encoding']:
                    self.send_header(key, value)
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            while True:
                chunk = response.read1(65536)
                if not chunk:
                    break
                self.wfile.write(('%x\r\n' % len(chunk)).encode() + chunk + b'\r\n')
                self.wfile.flush()
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            connection.close()

server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
server.daemon_threads = True
pathlib.Path('ready').write_text('http://127.0.0.1:%d/mcp' % server.server_port)
server.serve_forever()
";

    fn read_json_lines(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn wait_for_file_with_timeout(path: &Path, text: &str, timeout: Duration) {
        let started = Instant::now();
        loop {
            if std::fs::read_to_string(path).is_ok_and(|value| value.contains(text)) {
                return;
            }
            assert!(
                started.elapsed() < timeout,
                "timed out waiting for {text} in {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_initial_terminal(output: &Output, expected_status: &str) {
        assert!(output.status.success(), "{}", stderr_str(output));
        let events: Vec<Value> = stdout_str(output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"]["status"], expected_status);
        assert_eq!(events[1]["event"], "watch-ended");
        assert_eq!(events[1]["data"]["reason"], "task-terminal");
        assert_eq!(events[1]["data"]["updates"], 0);
    }

    fn assert_streamed_terminal(
        mut watch: ProcessGroupGuard,
        stdout_path: &Path,
        initial_status: &str,
        expected_status: &str,
    ) {
        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("streamed terminal watch exits promptly without timeout");
        assert!(
            status.success(),
            "streamed watch failed with {status}: {}",
            std::fs::read_to_string(stdout_path.with_extension("stderr"))
                .expect("watch stderr is retained")
        );
        let events = read_json_lines(stdout_path);
        assert!(events.len() >= 4);
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"]["status"], initial_status);
        assert_eq!(events[1]["event"], "watch-acknowledged");
        let last_update = events
            .iter()
            .rev()
            .find(|e| e["event"] == "task-updated")
            .unwrap();
        assert_eq!(last_update["data"]["status"], expected_status);
        let update_count = events
            .iter()
            .filter(|e| e["event"] == "task-updated")
            .count() as u64;
        assert!(update_count >= 1);
        let end_event = events.last().unwrap();
        assert_eq!(end_event["event"], "watch-ended");
        assert_eq!(end_event["data"]["reason"], "task-terminal");
        assert_eq!(end_event["data"]["updates"], update_count);
    }

    fn wait_for_file(path: &Path, text: &str) {
        let started = Instant::now();
        loop {
            if std::fs::read_to_string(path).is_ok_and(|value| value.contains(text)) {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "timed out waiting for {text} in {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_for_file_occurrences(path: &Path, text: &str, minimum: usize) {
        let started = Instant::now();
        loop {
            if std::fs::read_to_string(path)
                .is_ok_and(|value| value.matches(text).count() >= minimum)
            {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "timed out waiting for {minimum} occurrences of {text} in {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn document(output: &Output) -> Value {
        assert!(
            output.status.success(),
            "CLI failed: {}",
            stderr_str(output)
        );
        serde_json::from_slice(&output.stdout).expect("one exact JSON document")
    }

    #[test]
    fn cli_02_a_positive() {
        let fixture = TaskFixture::new(false);
        let output = fixture.stdio("get", &["--json"]);
        let result = document(&output);
        assert_eq!(result["event"], "snapshot");
        assert_eq!(result["data"], fixture.task);
        assert_eq!(result["extension"], "io.modelcontextprotocol/tasks");
        assert_eq!(result["maturityAtPin"], "experimental");
        assert_eq!(result["support"], "provisional");
        assert!(!output.stdout.contains(&0x1b));
        let human = fixture.stdio("get", &[]);
        assert!(human.status.success(), "{}", stderr_str(&human));
        let text = stdout_str(&human);
        assert!(text.contains("working"));
        assert!(text.contains(fixture.id()));
        assert!(!text.contains("test-secret-123"));
        assert!(!human.stdout.contains(&0x1b));
        assert_eq!(text.lines().count(), 1);
        let help = run_cli(&["--help"]);
        assert!(help.status.success(), "{}", stderr_str(&help));
        assert!(stdout_str(&help).contains("tasks"));
    }

    #[test]
    fn cli_02_b_positive() {
        let fixture = TaskFixture::new(true);
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let output = fixture.stdio(
            "update",
            &["--json", "--input-file", input.to_str().unwrap()],
        );
        assert_eq!(document(&output)["event"], "update-acknowledged");
        let changed: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("changed.json")).unwrap())
                .unwrap();
        assert_eq!(changed["taskId"], fixture.task["taskId"]);
        assert_eq!(changed["status"], "working");
        assert!(changed.get("inputRequests").is_none());
    }

    #[cfg(target_os = "linux")]
    fn assert_stdio_task_descendant_cleanup(wrong_task: bool) {
        const WRAPPER: &str = r#"
set -eu
/bin/sh -c '
trap "" HUP INT TERM
printf "%s\n" "$$" > "$1"
while :; do /bin/sleep 3600; done
' fastmcp-task-descendant "$1" >"$1.stdout" 2>"$1.stderr" &
while [ ! -f "$2" ]; do /bin/sleep 0.01; done
shift 2
exec "$@"
"#;
        let fixture = TaskFixture::new(true);
        let task_path = fixture.root.join("task.json");
        let original = std::fs::read(&task_path).unwrap();
        let changed_path = fixture.root.join("changed.json");
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let descendant_path = fixture.root.join("descendant.pid");
        let release_path = fixture.root.join("release-server");
        let stdout_path = fixture.root.join("update.stdout");
        let stderr_path = fixture.root.join("update.stderr");
        // Only the requested ID changes. Both invocations launch the same
        // real framework server and answer the same pending roots request.
        let requested_id = if wrong_task {
            format!("{}-unknown", fixture.id())
        } else {
            fixture.id().to_owned()
        };
        let mut command = Command::new(get_binary_path());
        command.args([
            "tasks",
            "update",
            &requested_id,
            "--json",
            "--input-file",
            input.to_str().unwrap(),
            "--server",
            "/bin/sh",
        ]);
        for argument in [
            "-c",
            WRAPPER,
            "fastmcp-task-wrapper",
            descendant_path.to_str().unwrap(),
            release_path.to_str().unwrap(),
            env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"),
            task_path.to_str().unwrap(),
            changed_path.to_str().unwrap(),
        ] {
            command.arg("--server-arg").arg(argument);
        }
        command
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap());
        let mut process = ProcessGroupGuard::spawn(&mut command);
        wait_for_file(&descendant_path, "\n");
        let descendant_pid = std::fs::read_to_string(&descendant_path)
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        let (state, descendant_group) = read_linux_process_state_and_group(descendant_pid)
            .expect("inspect descendant before server initialization")
            .expect("descendant must be present before server initialization");
        assert!(!matches!(state, 'Z' | 'X' | 'x'));
        assert_eq!(std::fs::read(&task_path).unwrap(), original);
        assert!(!changed_path.exists());
        std::fs::write(&release_path, b"start").unwrap();

        // Keep the exact CLI child unreaped while inspecting its descendant.
        // wait_until and kill_and_reap stop the harness group and could hide
        // the production leak if called before this liveness assertion.
        let deadline = Instant::now() + Duration::from_secs(15);
        while !process
            .child_is_zombie("inspect CLI before descendant cleanup assertion")
            .unwrap()
        {
            assert!(
                Instant::now() < deadline,
                "Tasks update failed to exit: {}",
                std::fs::read_to_string(&stderr_path).unwrap()
            );
            std::thread::sleep(PROCESS_POLL_INTERVAL);
        }
        let descendant = read_linux_process_state_and_group(descendant_pid)
            .expect("inspect descendant after CLI exit and before harness cleanup");
        assert!(
            descendant.is_none_or(|(state, _)| matches!(state, 'Z' | 'X' | 'x')),
            "Tasks update exited with descendant {descendant_pid} still live: {descendant:?}"
        );
        assert!(
            !process_group_has_live_member(descendant_group)
                .expect("inspect entire descendant group before harness cleanup"),
            "Tasks update exited with live members in descendant group {descendant_group}"
        );
        let status = process
            .kill_and_reap()
            .expect("cleanup and reap CLI after independent liveness assertion")
            .expect("exited CLI must return its status");
        let output = Output {
            status,
            stdout: std::fs::read(&stdout_path).unwrap(),
            stderr: std::fs::read(&stderr_path).unwrap(),
        };
        if wrong_task {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(stderr_str(&output).contains("Task not found"));
            assert!(
                !stderr_str(&output).contains("client cleanup also failed:"),
                "wrong-task rejection reported unverified cleanup: {}",
                stderr_str(&output)
            );
            assert_eq!(std::fs::read(&task_path).unwrap(), original);
            assert!(!changed_path.exists());
            let peer_error: Value = serde_json::from_slice(
                &std::fs::read(changed_path.with_extension("error.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(peer_error["message"], "Task not found");
            assert_eq!(peer_error["data"]["exit_code"], 0);
        } else {
            assert_eq!(document(&output)["event"], "update-acknowledged");
            let changed: Value =
                serde_json::from_slice(&std::fs::read(&changed_path).unwrap()).unwrap();
            assert_eq!(changed["taskId"], fixture.task["taskId"]);
            assert_eq!(changed["status"], "working");
            assert!(changed.get("inputRequests").is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_02_b_stdio_update_stops_descendants_before_success() {
        assert_stdio_task_descendant_cleanup(false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_02_b_stdio_wrong_task_stops_descendants_without_mutation() {
        assert_stdio_task_descendant_cleanup(true);
    }

    fn assert_task_input_response_id_admission(responses: &str, accepted: bool) {
        let fixture = TaskFixture::new(true);
        let task_path = fixture.root.join("task.json");
        let task_bytes = std::fs::read(&task_path).unwrap();
        let changed_path = fixture.root.join("changed.json");
        let input = fixture.root.join("input.json");
        std::fs::write(&input, responses).unwrap();
        let (mut process, endpoint) = fixture.http();
        let get_args = [
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ];
        let before = run_cli(&get_args);
        assert_eq!(document(&before)["data"], fixture.task);
        assert!(!changed_path.exists());
        let output = run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
            "--input-file",
            input.to_str().unwrap(),
        ]);
        let after = run_cli(&get_args);
        let after_task = document(&after)["data"].clone();
        if !accepted {
            assert!(!output.status.success(), "ambiguous response was admitted");
            assert!(output.stdout.is_empty());
            assert!(stderr_str(&output).contains("--input-file must be a readable regular JSON"));
            assert!(!stderr_str(&output).contains(responses));
            assert!(!stderr_str(&output).contains(input.to_str().unwrap()));
            assert_eq!(after_task, fixture.task);
            assert_eq!(after.stdout, before.stdout);
            assert_eq!(std::fs::read(&task_path).unwrap(), task_bytes);
            assert!(!changed_path.exists());
        } else {
            assert_eq!(document(&output)["event"], "update-acknowledged");
            assert_eq!(after_task["taskId"], fixture.task["taskId"]);
            assert_eq!(after_task["status"], "working");
            assert!(after_task.get("inputRequests").is_none());
            let changed: Value =
                serde_json::from_slice(&std::fs::read(&changed_path).unwrap()).unwrap();
            assert_eq!(changed, after_task);
        }
        process.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_update_unique_response_id_succeeds() {
        assert_task_input_response_id_admission(r#"{"roots":{"roots":[]}}"#, true);
    }

    #[test]
    fn cli_02_b_update_duplicate_response_id_rejects_without_mutation() {
        assert_task_input_response_id_admission(
            r#"{"roots":{"roots":[]},"roots":{"roots":[]}}"#,
            false,
        );
    }

    #[test]
    fn cli_02_b_update_reserved_response_rejects_without_mutation() {
        assert_task_input_response_id_admission(
            r#"{"roots":{"roots":{"\u0024serde_json::private::RawValue":"[]"}}}"#,
            false,
        );
    }

    #[cfg(target_os = "linux")]
    fn assert_task_input_file_lease_admission(write_lease: bool) {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;

        const LEASE_HOLDER: &str = r"
import fcntl, json, os, pathlib, signal, sys
root = pathlib.Path(sys.argv[1])
fd = os.open(root / 'leased-input-canary.json', os.O_RDONLY | os.O_CLOEXEC)
def lease_break(signum, frame):
    (root / 'lease-break.json').write_text(json.dumps({
        'pid': os.getpid(), 'sigio': signum == signal.SIGIO
    }))
signal.signal(signal.SIGIO, lease_break)
kind = fcntl.F_WRLCK if sys.argv[2] == 'write' else fcntl.F_RDLCK
fcntl.fcntl(fd, fcntl.F_SETLEASE, kind)
observed = fcntl.fcntl(fd, fcntl.F_GETLEASE)
assert observed == kind
metadata = os.fstat(fd)
(root / 'lease-ready.json').write_text(json.dumps({
    'pid': os.getpid(), 'readLease': observed == fcntl.F_RDLCK,
    'writeLease': observed == fcntl.F_WRLCK,
    'inode': metadata.st_ino, 'device': metadata.st_dev,
    'breakSeconds': int(pathlib.Path('/proc/sys/fs/lease-break-time').read_text()),
    'ready': True
}))
assert sys.stdin.buffer.readline() == b'release\n'
fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
assert fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_UNLCK
os.close(fd)
(root / 'lease-released').write_text('released')
";

        let fixture = TaskFixture::new(true);
        let task_path = fixture.root.join("task.json");
        let original_task_bytes = std::fs::read(&task_path).unwrap();
        let changed_path = fixture.root.join("changed.json");
        let input = fixture.root.join("leased-input-canary.json");
        let responses = r#"{"roots":{"roots":[{"uri":"file:///leased-input-content-canary"}]}}"#;
        std::fs::write(&input, responses).unwrap();
        let input_metadata = std::fs::metadata(&input).unwrap();
        let (mut server, endpoint) = fixture.http();
        let get_args = [
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ];
        let before = run_cli(&get_args);
        assert_eq!(document(&before)["data"], fixture.task);
        assert!(!changed_path.exists());

        // Both cases lease the same regular JSON input. Only the kernel lease
        // kind changes: a read lease permits our read; a write lease conflicts.
        let mut helper_command = Command::new("python3");
        helper_command
            .arg("-c")
            .arg(LEASE_HOLDER)
            .arg(fixture.root.as_ref())
            .arg(if write_lease { "write" } else { "read" })
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(fixture.root.join("lease.stderr")).unwrap());
        let mut holder = ProcessGroupGuard::spawn(&mut helper_command);
        let mut release = holder.child_mut().stdin.take().unwrap();
        let ready_path = fixture.root.join("lease-ready.json");
        wait_for_file(&ready_path, "\"ready\": true");
        let ready: Value = serde_json::from_slice(&std::fs::read(&ready_path).unwrap()).unwrap();
        assert_eq!(ready["pid"], holder.child_mut().id());
        assert_eq!(ready["readLease"], !write_lease);
        assert_eq!(ready["writeLease"], write_lease);
        assert_eq!(ready["inode"], input_metadata.ino());
        assert_eq!(ready["device"], input_metadata.dev());
        assert!(
            ready["breakSeconds"].as_u64().unwrap() >= 10,
            "kernel lease must outlive the CLI guard; unavailable lease proof is a failure"
        );
        assert!(
            !holder
                .child_is_zombie("lease holder must remain alive")
                .unwrap()
        );

        let update_command = || {
            let mut command = Command::new(get_binary_path());
            command
                .args([
                    "tasks",
                    "update",
                    fixture.id(),
                    "--http-url",
                    &endpoint,
                    "--json",
                    "--timeout",
                    "1",
                    "--input-file",
                ])
                .arg(&input);
            command
        };
        let assert_working = || {
            let after = run_cli(&get_args);
            let task = document(&after)["data"].clone();
            assert_eq!(task["taskId"], fixture.task["taskId"]);
            assert_eq!(task["status"], "working");
            assert!(task.get("inputRequests").is_none());
            let changed: Value =
                serde_json::from_slice(&std::fs::read(&changed_path).unwrap()).unwrap();
            assert_eq!(changed, task);
        };
        // A guard timeout returns Err after cleanup and cannot pass this test.
        // The independent lease holder is still alive and unreleased when the
        // actual CLI exits; releasing it cannot manufacture bounded success.
        let output = run_with_deadline(update_command(), Duration::from_secs(3))
            .expect("Tasks input admission must exit naturally while the lease remains held");
        assert!(
            !holder
                .child_is_zombie("lease holder outlives CLI exit")
                .unwrap()
        );
        assert!(!fixture.root.join("lease-released").exists());
        let break_path = fixture.root.join("lease-break.json");
        if write_lease {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let stderr = stderr_str(&output);
            assert!(stderr.contains("--input-file must be a readable regular JSON"));
            assert!(!stderr.contains("leased-input-canary"));
            assert!(!stderr.contains("leased-input-content-canary"));
            wait_for_file(&break_path, "\"sigio\": true");
            let notification: Value =
                serde_json::from_slice(&std::fs::read(&break_path).unwrap()).unwrap();
            assert_eq!(notification["pid"], holder.child_mut().id());
            assert_eq!(notification["sigio"], true);
            let after = run_cli(&get_args);
            assert_eq!(document(&after)["data"], fixture.task);
            assert_eq!(after.stdout, before.stdout);
            assert_eq!(std::fs::read(&task_path).unwrap(), original_task_bytes);
            assert!(!changed_path.exists());
        } else {
            assert_eq!(document(&output)["event"], "update-acknowledged");
            assert!(
                !break_path.exists(),
                "read-open must not break a read lease"
            );
            assert_working();
        }

        release.write_all(b"release\n").unwrap();
        drop(release);
        let status = holder
            .wait_until(Duration::from_secs(3))
            .expect("lease holder must release and exit normally");
        assert!(status.success());
        assert_eq!(
            std::fs::read(fixture.root.join("lease-released")).unwrap(),
            b"released"
        );
        assert_eq!(std::fs::read(&input).unwrap(), responses.as_bytes());
        if write_lease {
            // The rejected attempt leaves the same real task and input usable.
            let retry = run_with_deadline(update_command(), Duration::from_secs(3))
                .expect("same valid input must succeed after explicit lease release");
            assert_eq!(document(&retry)["event"], "update-acknowledged");
            assert_working();
        }
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_02_b_update_read_leased_input_succeeds() {
        assert_task_input_file_lease_admission(false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_02_b_update_write_leased_input_rejects_without_mutation() {
        assert_task_input_file_lease_admission(true);
    }

    fn assert_task_stdout_deadline(drain_stdout: bool) {
        let mut fixture = TaskFixture::new_with_status("completed");
        let message = "x".repeat(512 * 1024);
        fixture.task["statusMessage"] = json!(message);
        let task_path = fixture.root.join("task.json");
        let task_bytes = serde_json::to_vec(&fixture.task).unwrap();
        std::fs::write(&task_path, &task_bytes).unwrap();
        let (mut server, endpoint) = fixture.http();
        let get_args = [
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ];
        let before = run_cli(&get_args);
        assert_eq!(document(&before)["data"], fixture.task);
        let mut command = Command::new(get_binary_path());
        command
            .args([
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--timeout",
                "2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = Instant::now();
        let mut watch = ProcessGroupGuard::spawn(&mut command);
        let mut unread_stdout = Some(watch.child_mut().stdout.take().unwrap());
        // The only changed dimension is whether the same stdout pipe is
        // drained while the CLI runs. Retain the negative's read end open.
        let stdout_capture = if drain_stdout {
            unread_stdout.take().map(capture_pipe)
        } else {
            None
        };
        let stderr_capture = capture_pipe(watch.child_mut().stderr.take().unwrap());
        let wait_result = watch.wait_until(Duration::from_secs(8));
        let elapsed = started.elapsed();
        let stdout_capture =
            stdout_capture.unwrap_or_else(|| capture_pipe(unread_stdout.take().unwrap()));
        let (stdout, stdout_error) =
            finish_capture(stdout_capture, "stdout", CAPTURE_DRAIN_DEADLINE);
        let (stderr, stderr_error) =
            finish_capture(stderr_capture, "stderr", CAPTURE_DRAIN_DEADLINE);
        assert!(stdout_error.is_none(), "{stdout_error:?}");
        assert!(stderr_error.is_none(), "{stderr_error:?}");
        let status = wait_result.unwrap_or_else(|timeout| {
            panic!(
                "task watch exceeded its output deadline: {timeout:?}; captured_stdout={} bytes; stderr={}",
                stdout.len(),
                String::from_utf8_lossy(&stderr)
            )
        });
        let output = Output {
            status,
            stdout,
            stderr,
        };
        assert!(elapsed < Duration::from_secs(8));
        if drain_stdout {
            assert!(output.status.success(), "{}", stderr_str(&output));
            let rows = stdout_str(&output)
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["event"], "snapshot");
            assert_eq!(rows[0]["data"], fixture.task);
            assert_eq!(rows[0]["data"]["statusMessage"], message);
            assert_eq!(rows[1]["event"], "watch-ended");
            assert_eq!(rows[1]["data"]["reason"], "task-terminal");
            assert_eq!(rows[1]["data"]["updates"], 0);
        } else {
            assert!(!output.status.success());
            assert!(stderr_str(&output).contains("task output reached --timeout"));
            // A committed prefix smaller than the payload, followed by the
            // output-specific timeout, proves this open pipe actually filled.
            assert!(output.stdout.starts_with(br#"{"event":"snapshot""#));
            assert!(output.stdout.len() < message.len());
            assert!(!output.stdout.contains(&b'\n'));
            assert!(!stdout_str(&output).contains("watch-ended"));
        }
        let after = run_cli(&get_args);
        assert_eq!(document(&after)["data"], fixture.task);
        assert_eq!(after.stdout, before.stdout);
        assert_eq!(std::fs::read(&task_path).unwrap(), task_bytes);
        assert!(!fixture.root.join("changed.json").exists());
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_drained_stdout_preserves_large_terminal_snapshot() {
        assert_task_stdout_deadline(true);
    }

    #[test]
    fn cli_02_b_http_watch_unread_stdout_exits_within_deadline() {
        assert_task_stdout_deadline(false);
    }

    #[test]
    fn cli_02_a_completed_result_json_preserves_numeric_values() {
        let fixture = TaskFixture::new(false);
        let mut completed = fixture.task.clone();
        completed["status"] = json!("completed");
        let base = serde_json::to_string(&completed).unwrap();
        let raw_result = r#"{"content":[],"structuredContent":{"decimal":1.2300,"large":9007199254740993,"negativeZero":-0}}"#;
        let wire = format!(
            "{},\"result\":{raw_result}}}",
            base.strip_suffix('}').unwrap()
        );
        std::fs::write(fixture.root.join("task.json"), wire).unwrap();
        let output = fixture.stdio("get", &["--json"]);
        let result = document(&output);
        assert_eq!(result["data"]["status"], "completed");
        assert_eq!(
            result["data"]["result"],
            serde_json::from_str::<Value>(raw_result).unwrap()
        );
        assert!(stdout_str(&output).contains("\"decimal\":1.2300"));
        assert!(stdout_str(&output).contains("\"large\":9007199254740993"));
    }

    #[test]
    fn cli_02_b_planted_negative() {
        let fixture = TaskFixture::new(true);
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"action":"cancel"}}"#).unwrap();
        let (mut process, endpoint) = fixture.http();
        let before = run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ]);
        assert_eq!(document(&before)["data"], fixture.task);
        let output = run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
            "--input-file",
            input.to_str().unwrap(),
        ]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let unchanged = run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ]);
        assert_eq!(document(&unchanged)["data"], fixture.task);
        assert_eq!(unchanged.stdout, before.stdout);
        assert!(!fixture.root.join("changed.json").exists());

        // Change only the response kind, keeping the same task, server,
        // endpoint, input path, command, and negotiated extension. The same
        // public path must now admit the update and change the real store.
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let admitted = run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
            "--input-file",
            input.to_str().unwrap(),
        ]);
        assert_eq!(document(&admitted)["event"], "update-acknowledged");
        let changed: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("changed.json")).unwrap())
                .unwrap();
        assert_eq!(changed["taskId"], fixture.task["taskId"]);
        assert_eq!(changed["status"], "working");
        assert!(changed.get("inputRequests").is_none());
        process.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_live_watch_update_cancel_and_wrong_id() {
        let fixture = TaskFixture::new(true);
        let (mut server, endpoint) = fixture.http();
        let output_path = fixture.root.join("watch.stdout");
        let mut command = Command::new(get_binary_path());
        command
            .args([
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--max-events",
                "1",
                "--timeout",
                "20",
            ])
            .stdout(std::fs::File::create(&output_path).unwrap())
            .stderr(std::fs::File::create(fixture.root.join("watch.stderr")).unwrap());
        let mut watch = ProcessGroupGuard::spawn(&mut command);
        wait_for_file(&output_path, "watch-acknowledged");
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let update = document(&run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
            "--input-file",
            input.to_str().unwrap(),
        ]));
        assert_eq!(update["event"], "update-acknowledged");
        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("bounded watch exits after update");
        assert!(status.success());
        let events: Vec<Value> = std::fs::read_to_string(output_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["data"], fixture.task);
        assert_eq!(events[2]["event"], "task-updated");
        assert_eq!(events[2]["data"]["taskId"], fixture.task["taskId"]);
        assert_eq!(events[2]["data"]["status"], "working");
        assert_eq!(events[3]["data"]["reason"], "max-events");
        let cancel = document(&run_cli(&[
            "tasks",
            "cancel",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ]));
        assert_eq!(cancel["event"], "cancellation-acknowledged");
        assert!(cancel["data"].get("status").is_none());
        let wrong_id = format!("{}-wrong", fixture.id());
        let wrong = run_cli(&["tasks", "get", &wrong_id, "--http-url", &endpoint, "--json"]);
        assert!(!wrong.status.success());
        assert!(wrong.stdout.is_empty());
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_update_within_timeout_succeeds() {
        let fixture = TaskFixture::new(true);
        let (mut server, endpoint) = fixture.http();
        let mut proxy = TaskTimeoutProxy::new(&endpoint, Duration::from_secs(31));
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let output = run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
            "--timeout",
            "35",
            "--input-file",
            input.to_str().unwrap(),
        ]);
        assert_eq!(document(&output)["event"], "update-acknowledged");
        let changed: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("changed.json")).unwrap())
                .unwrap();
        assert_eq!(changed["taskId"], fixture.task["taskId"]);
        assert_eq!(changed["status"], "working");
        assert!(changed.get("inputRequests").is_none());
        assert!(proxy.was_update_forwarded());
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_update_timeout_fails_without_mutation() {
        let fixture = TaskFixture::new(true);
        let original = std::fs::read(fixture.root.join("task.json")).unwrap();
        let (mut server, endpoint) = fixture.http();
        let mut proxy = TaskTimeoutProxy::new(&endpoint, Duration::from_secs(31));
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let before = run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
        ]);
        assert_eq!(document(&before)["data"], fixture.task);
        let output = run_cli(&[
            "tasks",
            "update",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
            "--timeout",
            "30",
            "--input-file",
            input.to_str().unwrap(),
        ]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = stderr_str(&output);
        assert!(
            stderr.contains("timed out") || stderr.contains("--timeout"),
            "timeout refusal must be visible: {stderr}"
        );
        wait_for_file_with_timeout(
            &proxy.root.join("update-decided"),
            "closed",
            Duration::from_secs(35),
        );
        assert!(!proxy.was_update_forwarded());
        assert_eq!(
            std::fs::read(fixture.root.join("task.json")).unwrap(),
            original
        );
        assert!(!fixture.root.join("changed.json").exists());
        let unchanged = run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
        ]);
        assert_eq!(unchanged.stdout, before.stdout);
        assert_eq!(document(&unchanged)["data"], fixture.task);
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[cfg(feature = "native-tls-roots")]
    #[test]
    fn cli_02_b_authenticated_http_watch_update_cancel() {
        let fixture = TaskFixture::new(true);
        let (mut server, endpoint) = fixture.http();
        let mut proxy = super::authenticated_http::TlsProxy::new(&endpoint);
        let snapshot = proxy.run("get", &["tasks", "get", fixture.id(), "--json"]);
        assert_eq!(document(&snapshot)["data"], fixture.task);

        let output_path = proxy.root.join("watch.stdout");
        let error_path = proxy.root.join("watch.stderr");
        let mut command = proxy.command(&[
            "tasks",
            "watch",
            fixture.id(),
            "--json",
            "--max-events",
            "1",
            "--timeout",
            "20",
        ]);
        command
            .stdout(std::fs::File::create(&output_path).unwrap())
            .stderr(std::fs::File::create(&error_path).unwrap());
        let mut watch = ProcessGroupGuard::spawn(&mut command);
        wait_for_file(&output_path, "watch-acknowledged");
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let update = proxy.run(
            "update",
            &[
                "tasks",
                "update",
                fixture.id(),
                "--json",
                "--input-file",
                input.to_str().unwrap(),
            ],
        );
        assert_eq!(document(&update)["event"], "update-acknowledged");
        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("bounded authenticated watch exits after update");
        assert!(status.success());
        let stdout = std::fs::read_to_string(output_path).unwrap();
        let stderr = std::fs::read_to_string(error_path).unwrap();
        assert!(!stdout.contains(&proxy.token));
        assert!(!stderr.contains(&proxy.token));
        let events: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["data"], fixture.task);
        assert_eq!(events[2]["event"], "task-updated");
        assert_eq!(events[2]["data"]["taskId"], fixture.task["taskId"]);
        assert_eq!(events[2]["data"]["status"], "working");
        assert_eq!(events[3]["data"]["reason"], "max-events");
        let changed: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("changed.json")).unwrap())
                .unwrap();
        assert_eq!(changed["taskId"], fixture.task["taskId"]);
        assert_eq!(changed["status"], "working");
        assert!(changed.get("inputRequests").is_none());
        let cancel = proxy.run("cancel", &["tasks", "cancel", fixture.id(), "--json"]);
        let cancel = document(&cancel);
        assert_eq!(cancel["event"], "cancellation-acknowledged");
        assert!(cancel["data"].get("status").is_none());
        let observations = proxy.observations();
        assert!(
            observations
                .iter()
                .all(|row| row["authorized"] == true && row["forwarded"] == true)
        );
        for method in [
            "server/discover",
            "tasks/get",
            "subscriptions/listen",
            "tasks/update",
            "tasks/cancel",
        ] {
            assert!(
                observations.iter().any(|row| row["method"] == method),
                "missing authenticated {method}"
            );
        }
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[cfg(feature = "native-tls-roots")]
    #[test]
    fn cli_02_b_authenticated_http_planted_negative() {
        let fixture = TaskFixture::new(true);
        let original = std::fs::read(fixture.root.join("task.json")).unwrap();
        let (mut server, endpoint) = fixture.http();
        let mut proxy = super::authenticated_http::TlsProxy::new(&endpoint);
        let input = fixture.root.join("input.json");
        std::fs::write(&input, r#"{"roots":{"roots":[]}}"#).unwrap();
        let args = [
            "tasks",
            "update",
            fixture.id(),
            "--json",
            "--input-file",
            input.to_str().unwrap(),
        ];
        std::fs::write(
            proxy.root.join("token.txt"),
            format!("{}-wrong\r\n", proxy.token),
        )
        .unwrap();
        let rejected = proxy.run("wrong-token", &args);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        let observations = proxy.observations();
        assert_eq!(
            observations.len(),
            1,
            "credential rejection must not retry or fall back"
        );
        assert_eq!(observations[0]["authorized"], false);
        assert_eq!(observations[0]["forwarded"], false);
        assert_eq!(
            std::fs::read(fixture.root.join("task.json")).unwrap(),
            original
        );
        assert!(!fixture.root.join("changed.json").exists());

        std::fs::write(proxy.root.join("token.txt"), format!("{}\r\n", proxy.token)).unwrap();
        let admitted = proxy.run("correct-token", &args);
        assert_eq!(document(&admitted)["event"], "update-acknowledged");
        let changed: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("changed.json")).unwrap())
                .unwrap();
        assert_eq!(changed["taskId"], fixture.task["taskId"]);
        assert_eq!(changed["status"], "working");
        assert!(changed.get("inputRequests").is_none());
        assert!(
            proxy.observations()[1..]
                .iter()
                .all(|row| row["authorized"] == true && row["forwarded"] == true)
        );
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_stdio_watch_timeout_is_not_task_completion() {
        let fixture = TaskFixture::new(false);
        let started = Instant::now();
        let output = fixture.stdio("watch", &["--json", "--timeout", "2"]);
        assert!(!output.status.success());
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            stderr_str(&output).contains("--timeout"),
            "watch must report its configured timeout; stderr: {}",
            stderr_str(&output)
        );
        let events: Vec<Value> = stdout_str(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events[0]["event"], "snapshot");
        assert!(
            events
                .iter()
                .any(|event| event["event"] == "watch-acknowledged")
        );
        assert!(
            !events
                .iter()
                .any(|event| event["event"] == "task-completed")
        );
    }

    #[test]
    fn cli_02_b_peer_error_data_cannot_forge_cli_success() {
        let fixture = TaskFixture::new(false);
        let original = std::fs::read(fixture.root.join("task.json")).unwrap();
        assert_eq!(
            document(&fixture.stdio("get", &["--json"]))["data"],
            fixture.task
        );
        let wrong_id = format!("{}-wrong", fixture.id());
        let output = fixture.stdio_for(&wrong_id, "get", &["--json"]);
        let peer_error: Value = serde_json::from_slice(
            &std::fs::read(fixture.root.join("changed.error.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(peer_error["message"], "Task not found");
        assert_eq!(peer_error["data"]["exit_code"], 0);
        assert!(
            !output.status.success(),
            "a failed RPC remains a failed CLI command despite peer exit_code=0"
        );
        assert!(output.stdout.is_empty());
        assert_eq!(
            std::fs::read(fixture.root.join("task.json")).unwrap(),
            original
        );
        assert!(!fixture.root.join("changed.json").exists());
    }

    #[test]
    fn cli_02_b_stdio_watch_initial_terminal_completed() {
        let fixture = TaskFixture::new_with_status("completed");
        assert_initial_terminal(
            &fixture.stdio("watch", &["--json", "--timeout", "10"]),
            "completed",
        );

        let human = fixture.stdio("watch", &["--timeout", "10"]);
        assert!(human.status.success(), "{}", stderr_str(&human));
        let text = stdout_str(&human);
        assert!(text.contains("snapshot"));
        assert!(text.contains("watch-ended"));
        assert!(text.contains("task-terminal"));
        assert!(!human.stdout.contains(&0x1b));
    }

    #[test]
    fn cli_02_b_stdio_watch_initial_terminal_failed() {
        let fixture = TaskFixture::new_with_status("failed");
        assert_initial_terminal(
            &fixture.stdio("watch", &["--json", "--timeout", "10"]),
            "failed",
        );
    }

    #[test]
    fn cli_02_b_stdio_watch_initial_terminal_cancelled() {
        let fixture = TaskFixture::new_with_status("cancelled");
        assert_initial_terminal(
            &fixture.stdio("watch", &["--json", "--timeout", "10"]),
            "cancelled",
        );
    }

    #[test]
    fn cli_02_b_http_watch_initial_terminal_completed() {
        let fixture = TaskFixture::new_with_status("completed");
        let (mut server, endpoint) = fixture.http();
        let output = run_cli(&[
            "tasks",
            "watch",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
            "--timeout",
            "10",
        ]);
        assert_initial_terminal(&output, "completed");
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_streamed_cancelled() {
        let fixture = TaskFixture::new(true);
        let (mut server, endpoint) = fixture.http();
        let (watch, stdout_path, _) =
            fixture.spawn_http_watch(&endpoint, "cancelled", &["--timeout", "20"]);
        let cancel = document(&run_cli(&[
            "tasks",
            "cancel",
            fixture.id(),
            "--http-url",
            &endpoint,
            "--json",
        ]));
        assert_eq!(cancel["event"], "cancellation-acknowledged");
        assert_streamed_terminal(watch, &stdout_path, "input_required", "cancelled");
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_streamed_completed() {
        let fixture = TaskFixture::new(true).with_supervisor("completed");
        let (mut server, endpoint) = fixture.http();
        let (watch, stdout_path, _) =
            fixture.spawn_http_watch(&endpoint, "completed", &["--timeout", "20"]);
        let update = fixture.send_roots_update(&endpoint);
        assert_eq!(update["event"], "update-acknowledged");
        assert_streamed_terminal(watch, &stdout_path, "input_required", "completed");
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_streamed_failed() {
        let fixture = TaskFixture::new(true).with_supervisor("failed");
        let (mut server, endpoint) = fixture.http();
        let (watch, stdout_path, _) =
            fixture.spawn_http_watch(&endpoint, "failed", &["--timeout", "20"]);
        let update = fixture.send_roots_update(&endpoint);
        assert_eq!(update["event"], "update-acknowledged");
        assert_streamed_terminal(watch, &stdout_path, "input_required", "failed");
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_stdio_watch_streamed_terminal() {
        for expected_status in ["completed", "failed"] {
            let fixture = TaskFixture::new(false).with_supervisor(expected_status);
            let (watch, stdout_path, _) =
                fixture.spawn_stdio_watch(expected_status, &["--timeout", "20"]);
            assert_streamed_terminal(watch, &stdout_path, "working", expected_status);
        }
    }

    #[test]
    fn cli_02_b_watch_nonterminal_keeps_watching_planted_negative() {
        let fixture = TaskFixture::new(true);
        let (mut server, endpoint) = fixture.http();
        let (mut watch, stdout_path, stderr_path) = fixture.spawn_http_watch(
            &endpoint,
            "nonterminal",
            &["--timeout", "2", "--max-events", "100"],
        );
        let update = fixture.send_roots_update(&endpoint);
        assert_eq!(update["event"], "update-acknowledged");

        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("watch completes after timeout expires");
        assert!(
            !status.success(),
            "watch on nonterminal update must not exit with success"
        );
        let stderr = std::fs::read_to_string(stderr_path).unwrap();
        assert!(
            stderr.contains("--timeout"),
            "stderr must report timeout expiration: {stderr}"
        );

        let events = read_json_lines(&stdout_path);
        assert!(events.len() >= 3);
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[1]["event"], "watch-acknowledged");
        assert_eq!(events[2]["event"], "task-updated");
        assert_eq!(events[2]["data"]["status"], "working");
        assert!(
            !events.iter().any(|e| {
                e.get("data").and_then(|d| d.get("reason")) == Some(&json!("task-terminal"))
            }),
            "nonterminal working update must not emit task-terminal watch-ended event"
        );
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_reconnects_after_terminal_response_and_receives_terminal_update() {
        let fixture = TaskFixture::new(true).with_supervisor("completed");
        let (mut server, backend_endpoint) = fixture.http();
        let mut proxy = WatchReconnectProxy::new(&backend_endpoint);
        let (mut watch, stdout_path, stderr_path) = fixture.spawn_http_watch(
            &proxy.endpoint,
            "reconnect-complete",
            &["--timeout", "20", "--max-events", "100"],
        );
        wait_for_file_occurrences(&stdout_path, "watch-acknowledged", 2);
        wait_for_file(&stdout_path, "watch-reconnected");
        let update = fixture.send_roots_update(&proxy.endpoint);
        assert_eq!(update["event"], "update-acknowledged");

        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("reconnected watch exits after the real terminal update");
        assert!(
            status.success(),
            "reconnected watch failed: {}",
            std::fs::read_to_string(&stderr_path).unwrap()
        );
        let events = read_json_lines(&stdout_path);
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"]["status"], "input_required");
        assert_eq!(events[1]["event"], "watch-acknowledged");
        assert_eq!(events[2]["event"], "watch-acknowledged");
        assert_eq!(events[3]["event"], "watch-reconnected");
        assert_eq!(events[3]["data"]["attempt"], 1);
        let update_event = events
            .iter()
            .rev()
            .find(|event| event["event"] == "task-updated")
            .expect("the final task update is observed after successful reconnection");
        assert_eq!(update_event["data"]["status"], "completed");
        let end_event = events.last().unwrap();
        assert_eq!(end_event["event"], "watch-ended");
        assert_eq!(end_event["data"]["reason"], "task-terminal");
        assert!(!std::fs::read(&stdout_path).unwrap().contains(&0x1b));
        assert_eq!(
            events[0]["data"]["statusMessage"], fixture.task["statusMessage"],
            "JSON snapshots preserve exact task text while escaping terminal controls"
        );
        assert_eq!(
            events[3]["data"]["task"]["statusMessage"], fixture.task["statusMessage"],
            "reconnect JSON preserves the same task text contract"
        );
        assert!(
            !std::fs::read_to_string(&stderr_path)
                .unwrap()
                .contains("test-secret-123"),
            "diagnostics must not expose task credential text"
        );
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_reconnect_timeout_preserves_nonterminal_state() {
        let fixture = TaskFixture::new(true).with_supervisor("completed");
        let (mut server, backend_endpoint) = fixture.http();
        let mut proxy = WatchReconnectProxy::new(&backend_endpoint);
        let (mut watch, stdout_path, stderr_path) = fixture.spawn_http_watch(
            &proxy.endpoint,
            "reconnect-timeout",
            &["--timeout", "2", "--max-events", "100"],
        );
        wait_for_file(&stdout_path, "watch-reconnected");

        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("nonterminal reconnect eventually reaches the total timeout");
        assert!(!status.success(), "unknown completion must fail closed");
        let stderr = std::fs::read_to_string(&stderr_path).unwrap();
        assert!(
            stderr.contains("--timeout"),
            "timeout diagnostic missing: {stderr}"
        );
        let events = read_json_lines(&stdout_path);
        assert!(
            events
                .iter()
                .any(|event| event["event"] == "watch-reconnected")
        );
        assert!(!events.iter().any(|event| {
            event["event"] == "watch-ended" && event["data"]["reason"] == "task-terminal"
        }));
        let unchanged = run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
        ]);
        let unchanged = document(&unchanged);
        assert_eq!(unchanged["data"]["status"], "input_required");
        assert_eq!(unchanged["data"], fixture.task);
        assert!(!fixture.root.join("changed.json").exists());
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    #[test]
    fn cli_02_b_http_watch_reconnect_foreign_ack_rejects_without_reconnected() {
        let fixture = TaskFixture::new(true).with_supervisor("completed");
        let (mut server, backend_endpoint) = fixture.http();
        let mut proxy = WatchReconnectProxy::new_with_foreign_second_ack(&backend_endpoint, true);
        let (mut watch, stdout_path, stderr_path) = fixture.spawn_http_watch(
            &proxy.endpoint,
            "reconnect-foreign-ack",
            &["--timeout", "10", "--max-events", "100"],
        );

        let status = watch
            .wait_until(Duration::from_secs(10))
            .expect("foreign acknowledgement rejection exits promptly");
        assert!(
            !status.success(),
            "foreign acknowledgement must fail closed"
        );
        assert!(!std::fs::read_to_string(&stderr_path).unwrap().is_empty());
        let events = read_json_lines(&stdout_path);
        assert!(
            !events
                .iter()
                .any(|event| event["event"] == "watch-reconnected")
        );
        assert!(!events.iter().any(|event| {
            event["event"] == "watch-ended" && event["data"]["reason"] == "task-terminal"
        }));
        let unchanged = document(&run_cli(&[
            "tasks",
            "get",
            fixture.id(),
            "--http-url",
            &proxy.endpoint,
            "--json",
        ]));
        assert_eq!(unchanged["data"]["status"], "input_required");
        assert_eq!(unchanged["data"], fixture.task);
        assert!(!fixture.root.join("changed.json").exists());
        proxy.stop();
        server.kill_and_reap().expect("HTTP server cleanup");
    }

    fn check_watch_snapshot_admission_gap(http: bool, complete: bool) {
        let fixture = TaskFixture::new(false);
        std::fs::write(
            fixture.root.join("watch_gap"),
            if complete { "complete" } else { "hold" },
        )
        .unwrap();
        let output = if http {
            let (mut server, endpoint) = fixture.http();
            let output = run_cli(&[
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--timeout",
                "2",
            ]);
            server.kill_and_reap().expect("HTTP server cleanup");
            output
        } else {
            fixture.stdio("watch", &["--json", "--timeout", "2"])
        };
        let events: Vec<Value> = stdout_str(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(events.len() >= 2, "{}", stderr_str(&output));
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"], fixture.task);
        assert_eq!(events[1]["event"], "watch-acknowledged");
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("watch_gap_reads")).unwrap(),
            "2",
            "watch must reconcile through a real tasks/get after listener admission"
        );
        let admitted: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("watch_gap_state")).unwrap())
                .unwrap();
        if complete {
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert_eq!(events.len(), 4);
            assert_eq!(events[2]["event"], "task-updated");
            assert_eq!(events[2]["data"], admitted);
            assert_eq!(events[2]["data"]["status"], "completed");
            assert_eq!(
                events[2]["data"]["result"]["content"][0]["text"],
                "completed before listen"
            );
            assert_eq!(events[3]["event"], "watch-ended");
            assert_eq!(events[3]["data"]["reason"], "task-terminal");
            assert_eq!(events[3]["data"]["updates"], 1);
        } else {
            assert!(!output.status.success());
            assert!(stderr_str(&output).contains("--timeout"));
            assert_eq!(admitted, fixture.task, "unexpired work stays unchanged");
            assert_eq!(events.len(), 2, "no fabricated update or terminal event");
        }
    }

    #[test]
    fn cli_02_b_http_watch_reconciles_terminal_before_acknowledgment() {
        check_watch_snapshot_admission_gap(true, true);
    }

    #[test]
    fn cli_02_b_stdio_watch_reconciles_terminal_before_acknowledgment() {
        check_watch_snapshot_admission_gap(false, true);
    }

    #[test]
    fn cli_02_b_http_watch_unexpired_before_acknowledgment() {
        check_watch_snapshot_admission_gap(true, false);
    }

    #[test]
    fn cli_02_b_stdio_watch_unexpired_before_acknowledgment() {
        check_watch_snapshot_admission_gap(false, false);
    }

    fn check_nonterminal_reconciliation(http: bool, changed: bool) {
        let fixture = TaskFixture::new(false);
        std::fs::write(
            fixture.root.join("watch_gap"),
            if changed { "changed" } else { "hold" },
        )
        .unwrap();
        let output = if http {
            let (mut server, endpoint) = fixture.http();
            let output = run_cli(&[
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--max-events",
                "1",
                "--timeout",
                "2",
            ]);
            server.kill_and_reap().expect("HTTP server cleanup");
            output
        } else {
            fixture.stdio("watch", &["--json", "--max-events", "1", "--timeout", "2"])
        };
        let events: Vec<Value> = stdout_str(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[1]["event"], "watch-acknowledged");
        let admitted: Value =
            serde_json::from_slice(&std::fs::read(fixture.root.join("watch_gap_state")).unwrap())
                .unwrap();
        if changed {
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert_eq!(events.len(), 4);
            assert_eq!(events[2]["event"], "task-updated");
            assert_eq!(events[2]["data"], admitted);
            assert_eq!(events[2]["data"]["status"], "working");
            assert_ne!(events[2]["data"], fixture.task);
            assert_eq!(
                events[2]["data"]["statusMessage"],
                "reconciled working snapshot"
            );
            assert_eq!(events[3]["event"], "watch-ended");
            assert_eq!(events[3]["data"]["reason"], "max-events");
            assert_eq!(events[3]["data"]["updates"], 1);
        } else {
            assert!(!output.status.success());
            assert!(stderr_str(&output).contains("--timeout"));
            assert_eq!(admitted, fixture.task);
            assert_eq!(events.len(), 2);
        }
    }

    #[test]
    fn cli_02_b_http_watch_emits_nonterminal_reconciled_update_before_acknowledgment() {
        check_nonterminal_reconciliation(true, true);
    }

    #[test]
    fn cli_02_b_stdio_watch_emits_nonterminal_reconciled_update_before_acknowledgment() {
        check_nonterminal_reconciliation(false, true);
    }

    #[test]
    fn cli_02_b_http_watch_unchanged_reconciliation_emits_no_update() {
        check_nonterminal_reconciliation(true, false);
    }

    #[test]
    fn cli_02_b_stdio_watch_unchanged_reconciliation_emits_no_update() {
        check_nonterminal_reconciliation(false, false);
    }

    fn check_watch_poll_interval(http: bool, short_budget: bool) {
        let mut fixture = TaskFixture::new(false);
        // Server declares a minimum poll interval of 3000ms.
        let poll_interval_ms = 3000u64;
        fixture.task["pollIntervalMs"] = json!(poll_interval_ms);
        let task_bytes = serde_json::to_vec(&fixture.task).unwrap();
        std::fs::write(fixture.root.join("task.json"), &task_bytes).unwrap();
        std::fs::write(fixture.root.join("watch_gap"), "complete").unwrap();

        // Positive test gives sufficient budget (--timeout 6) to honor the 3000ms interval.
        // Near-identical negative test gives a short budget (--timeout 2) differing only
        // in budget duration; since 2s < 3000ms, delay >= remaining, so the CLI must not poll early.
        let timeout_str = if short_budget { "2" } else { "6" };
        let output = if http {
            let (mut server, endpoint) = fixture.http();
            let output = run_cli(&[
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--timeout",
                timeout_str,
            ]);
            server.kill_and_reap().expect("HTTP server cleanup");
            output
        } else {
            fixture.stdio("watch", &["--json", "--timeout", timeout_str])
        };

        let events: Vec<Value> = stdout_str(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(events.len() >= 2, "{}", stderr_str(&output));
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"], fixture.task);
        assert_eq!(events[1]["event"], "watch-acknowledged");

        if short_budget {
            assert!(
                !output.status.success(),
                "short budget must exit with failure instead of early poll"
            );
            assert!(stderr_str(&output).contains("--timeout"));
            // Exactly 1 read: the initial snapshot read only. Zero premature reconciliation poll!
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("watch_gap_reads")).unwrap(),
                "1",
                "watch must not poll early when timeout expires before pollIntervalMs"
            );
            assert!(
                !fixture.root.join("watch_gap_read_interval_ms").exists(),
                "no reconciliation read must be issued within short budget"
            );
            assert_eq!(events.len(), 2, "no update or terminal event emitted");
        } else {
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("watch_gap_reads")).unwrap(),
                "2",
                "watch must reconcile through a second tasks/get after interval elapses"
            );
            let interval_str =
                std::fs::read_to_string(fixture.root.join("watch_gap_read_interval_ms")).unwrap();
            let elapsed_ms: u64 = interval_str.parse().expect("valid interval integer");
            // Both observations use the server's monotonic clock. Scheduling
            // can make the second read later, but cannot justify an early read.
            assert!(
                elapsed_ms >= poll_interval_ms,
                "reconciliation poll occurred too early: elapsed={elapsed_ms}ms, minimum={poll_interval_ms}ms"
            );
            assert_eq!(events.len(), 4);
            assert_eq!(events[2]["event"], "task-updated");
            assert_eq!(events[2]["data"]["status"], "completed");
            assert_eq!(
                events[2]["data"]["result"]["content"][0]["text"],
                "completed before listen"
            );
            assert_eq!(events[3]["event"], "watch-ended");
            assert_eq!(events[3]["data"]["reason"], "task-terminal");
            assert_eq!(events[3]["data"]["updates"], 1);
        }
    }

    #[test]
    fn cli_02_b_http_watch_honors_poll_interval_before_reconciliation() {
        check_watch_poll_interval(true, false);
    }

    #[test]
    fn cli_02_b_stdio_watch_honors_poll_interval_before_reconciliation() {
        check_watch_poll_interval(false, false);
    }

    #[test]
    fn cli_02_b_http_watch_short_budget_does_not_poll_early() {
        check_watch_poll_interval(true, true);
    }

    #[test]
    fn cli_02_b_stdio_watch_short_budget_does_not_poll_early() {
        check_watch_poll_interval(false, true);
    }

    fn check_watch_slow_initial_get(http: bool, short_budget: bool) {
        let mut fixture = TaskFixture::new(false);
        // Server declares a minimum poll interval of 1500ms.
        let poll_interval_ms = 1500u64;
        fixture.task["pollIntervalMs"] = json!(poll_interval_ms);
        let task_bytes = serde_json::to_vec(&fixture.task).unwrap();
        std::fs::write(fixture.root.join("task.json"), &task_bytes).unwrap();
        std::fs::write(fixture.root.join("watch_gap"), "complete").unwrap();
        // Server delays the initial tasks/get response by 600ms.
        std::fs::write(fixture.root.join("initial_read_delay_ms"), "600").unwrap();

        // Even with zero startup cost, 600ms for the initial read plus the
        // receipt-relative 1500ms poll interval exceeds --timeout 2 (2000ms).
        // This leaves up to 1400ms for startup and listener admission while
        // still forbidding a second tasks/get under the original deadline.
        // With --timeout 4 (4000ms), the same sequence leaves up to 1900ms
        // for startup and overhead before the required second read.
        let timeout_str = if short_budget { "2" } else { "4" };
        let output = if http {
            let (mut server, endpoint) = fixture.http();
            let output = run_cli(&[
                "tasks",
                "watch",
                fixture.id(),
                "--http-url",
                &endpoint,
                "--json",
                "--timeout",
                timeout_str,
            ]);
            server.kill_and_reap().expect("HTTP server cleanup");
            output
        } else {
            fixture.stdio("watch", &["--json", "--timeout", timeout_str])
        };

        let events: Vec<Value> = stdout_str(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(events.len() >= 2, "{}", stderr_str(&output));
        assert_eq!(events[0]["event"], "snapshot");
        assert_eq!(events[0]["data"], fixture.task);
        assert_eq!(events[1]["event"], "watch-acknowledged");

        if short_budget {
            assert!(
                !output.status.success(),
                "short budget after slow initial get must exit with failure instead of early poll"
            );
            assert!(stderr_str(&output).contains("--timeout"));
            // Exactly 1 read: the initial snapshot read only. Zero premature reconciliation poll!
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("watch_gap_reads")).unwrap(),
                "1",
                "watch must not poll when slow initial get leaves insufficient budget for pollIntervalMs"
            );
            assert!(
                !fixture.root.join("watch_gap_read_interval_ms").exists(),
                "no reconciliation read must be issued after slow initial get under short budget"
            );
            assert_eq!(events.len(), 2, "no update or terminal event emitted");
        } else {
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("watch_gap_reads")).unwrap(),
                "2",
                "watch must reconcile through a second tasks/get after interval elapses"
            );
            let interval_str =
                std::fs::read_to_string(fixture.root.join("watch_gap_read_interval_ms")).unwrap();
            let elapsed_ms: u64 = interval_str.parse().expect("valid interval integer");
            assert!(
                elapsed_ms >= poll_interval_ms,
                "reconciliation poll occurred too early: elapsed={elapsed_ms}ms, minimum={poll_interval_ms}ms"
            );
            assert_eq!(events.len(), 4);
            assert_eq!(events[2]["event"], "task-updated");
            assert_eq!(events[2]["data"]["status"], "completed");
            assert_eq!(
                events[2]["data"]["result"]["content"][0]["text"],
                "completed before listen"
            );
            assert_eq!(events[3]["event"], "watch-ended");
            assert_eq!(events[3]["data"]["reason"], "task-terminal");
            assert_eq!(events[3]["data"]["updates"], 1);
        }
    }

    #[test]
    fn cli_02_b_http_watch_slow_initial_get_honors_budget() {
        check_watch_slow_initial_get(true, false);
    }

    #[test]
    fn cli_02_b_stdio_watch_slow_initial_get_honors_budget() {
        check_watch_slow_initial_get(false, false);
    }

    #[test]
    fn cli_02_b_http_watch_slow_initial_get_does_not_poll_early() {
        check_watch_slow_initial_get(true, true);
    }

    #[test]
    fn cli_02_b_stdio_watch_slow_initial_get_does_not_poll_early() {
        check_watch_slow_initial_get(false, true);
    }
}

/// The shipped `fastmcp inspect` against the compiled framework server on a
/// real `bind_http` listener over plain loopback HTTP. The TLS/bearer pair in
/// `authenticated_http` covers a proxy in front of the same server.
#[cfg(all(unix, feature = "e2e-fixture"))]
mod plain_http {
    use super::*;
    use serde_json::Value;

    /// Starts the fixture on `127.0.0.1:0` and returns its published endpoint.
    fn serve(root: &Path) -> (ProcessGroupGuard, String) {
        let ready = root.join("backend.ready");
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastmcp_cli_e2e_server"));
        command
            .arg("--http-ready")
            .arg(&ready)
            .stdout(std::fs::File::create(root.join("backend.stdout")).unwrap())
            .stderr(std::fs::File::create(root.join("backend.stderr")).unwrap());
        let process = ProcessGroupGuard::spawn(&mut command);
        let start = Instant::now();
        loop {
            if let Ok(endpoint) = std::fs::read_to_string(&ready)
                && endpoint.starts_with("http://")
                && endpoint.ends_with("/mcp")
            {
                return (process, endpoint);
            }
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "the HTTP fixture never published its endpoint"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn inspect(endpoint: &str, policy: &str) -> Output {
        let mut command = Command::new(get_binary_path());
        command.args([
            "inspect",
            "--http-url",
            endpoint,
            "--protocol-policy",
            policy,
            "--format",
            "json",
        ]);
        run_command(command)
    }

    #[test]
    fn cli_inspect_reads_a_real_http_servers_live_catalog() {
        let root = TestTempDir::new("plain-http-inspect");
        let (mut backend, endpoint) = serve(&root);
        let output = inspect(&endpoint, "modern-only");
        assert!(output.status.success(), "{}", stderr_str(&output));
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            document["server"]["name"], "fastmcp-cli-e2e-server",
            "{document}"
        );
        assert_eq!(document["protocol"]["policy"], "modern-only", "{document}");
        assert_eq!(document["protocol"]["era"], "modern-2026", "{document}");
        let members = |list: &str, key: &str| -> Vec<String> {
            let mut members: Vec<String> = document[list]
                .as_array()
                .unwrap_or_else(|| panic!("{list} must be an array: {document}"))
                .iter()
                .map(|member| member[key].as_str().unwrap().to_owned())
                .collect();
            members.sort();
            members
        };
        assert_eq!(members("tools", "name"), ["echo", "sized_output"]);
        assert_eq!(members("resources", "uri"), ["test://status"]);
        assert_eq!(members("prompts", "name"), ["greeting"]);
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }

    /// Planted negative: the same server, endpoint and flags, changing only
    /// the policy. A legacy-only CLI must never treat the modern POST endpoint
    /// as a legacy route; it refuses before contacting the server, with a
    /// nonzero exit and no catalog.
    #[test]
    fn cli_inspect_legacy_only_refuses_a_modern_http_endpoint() {
        let root = TestTempDir::new("plain-http-inspect-negative");
        let (mut backend, endpoint) = serve(&root);
        let output = inspect(&endpoint, "legacy-only");
        assert!(
            !output.status.success(),
            "legacy-only must not read a modern endpoint"
        );
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["schema"], "fastmcp.cli.error/v2", "{document}");
        assert_eq!(document["command"], "inspect", "{document}");
        assert_eq!(document["success"], false, "{document}");
        for key in ["server", "tools", "resources", "prompts"] {
            assert!(
                document.get(key).is_none(),
                "no catalog ({key}): {document}"
            );
        }
        assert!(
            stderr_str(&output).contains("requires a configured legacy SSE GET target"),
            "{}",
            stderr_str(&output)
        );
        backend.kill_and_reap().expect("framework HTTP cleanup");
    }
}

/// A selected-era peer with fields that cannot survive the legacy display
/// projection. Both transports exercise the shipped CLI with the same data.
#[cfg(unix)]
mod modern_inspect_catalogs {
    use super::*;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::io::Write as _;

    const SECRET: &str = "CATALOG_AUTOMATION_SECRET_CANARY";
    const STDIO_PEER: &str = r#"
while IFS= read -r request; do
    case "$request" in
        *'"id":'*)
            request_id=${request##*'"id":'}
            request_id=${request_id%\}}
            case "$request_id" in '' | *[!0-9]*) continue ;; esac
            ;;
        *) continue ;;
    esac
    case "$request" in
        *'"method":"server/discover"'*) result=$INSPECT_DISCOVERY ;;
        *'"method":"tools/list"'*) result=$INSPECT_TOOLS ;;
        *'"method":"resources/list"'*) result=$INSPECT_RESOURCES ;;
        *'"method":"resources/templates/list"'*) result=$INSPECT_TEMPLATES ;;
        *'"method":"prompts/list"'*) result=$INSPECT_PROMPTS ;;
        *) exit 91 ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$request_id" "$result"
done
"#;

    fn replies(secret: bool) -> BTreeMap<&'static str, Value> {
        let note = if secret {
            format!("token={SECRET}")
        } else {
            "public café".to_owned()
        };
        BTreeMap::from([
            (
                "server/discover",
                json!({
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {},
                        "com.example/catalog": {"label": "公開"}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": {
                        "name": "catalog-peer", "version": "1", "title": "Serveur café",
                        "description": "Discovery identity", "websiteUrl": "https://example.test/about",
                        "icons": [{"src": "https://example.test/server.svg", "theme": "dark"}],
                        "com.example/identity": {"region": "日本"},
                    }},
                    "ttlMs": 0, "cacheScope": "private",
                }),
            ),
            (
                "tools/list",
                json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "tools": [{
                        "name": "echo", "title": "Écho", "description": "Line\n\u{1b}[31m\u{202e}λ",
                        "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
                        "outputSchema": {"type": "object"},
                        "annotations": {"title": "Afficher", "readOnlyHint": true},
                        "icons": [{"src": "https://example.test/light.svg", "sizes": [], "theme": "light",
                            "com.example/icon": {"value": "白"}},
                            {"src": "https://example.test/dark.svg", "sizes": ["16x16", "32x32"], "theme": "dark"}],
                        "_meta": {"ui": {"resourceUri": "ui://catalog/panel", "visibility": ["model", "app"]},
                            "com.example/note": note},
                    }],
                }),
            ),
            (
                "resources/list",
                json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "resources": [{"uri": "ui://catalog/panel", "name": "panel", "title": "Panneau",
                        "mimeType": "text/html", "size": 9007199254740993_u64, "icons": [],
                        "annotations": {"audience": ["user"], "priority": 0.5,
                            "lastModified": "2026-11-13", "com.example/hint": "retain"},
                        "_meta": {"com.example/resource": {"label": "资源"}},
                    }],
                }),
            ),
            (
                "resources/templates/list",
                json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "resourceTemplates": [{"uriTemplate": "custom://catalog/{name}", "name": "files",
                        "title": "Fichiers", "icons": [], "annotations": {"audience": []},
                        "_meta": {"com.example/template": true},
                    }],
                }),
            ),
            (
                "prompts/list",
                json!({
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                    "prompts": [{"name": "greeting", "title": "Salutation", "icons": [],
                        "arguments": [{"name": "name", "title": "Prénom", "required": false}, {"name": "optional"}],
                        "_meta": {"com.example/prompt": "bonjour"},
                    }],
                }),
            ),
        ])
    }

    fn stdio(replies: &BTreeMap<&str, Value>, format: &str) -> Output {
        let mut command = Command::new(get_binary_path());
        command.args([
            "inspect",
            "--protocol-policy",
            "modern-only",
            "--format",
            format,
            "/bin/sh",
            "-c",
            STDIO_PEER,
        ]);
        for (method, variable) in [
            ("server/discover", "INSPECT_DISCOVERY"),
            ("tools/list", "INSPECT_TOOLS"),
            ("resources/list", "INSPECT_RESOURCES"),
            ("resources/templates/list", "INSPECT_TEMPLATES"),
            ("prompts/list", "INSPECT_PROMPTS"),
        ] {
            command.env(variable, serde_json::to_string(&replies[method]).unwrap());
        }
        run_with_deadline(command, Duration::from_secs(15)).expect("bounded inspect child")
    }

    fn http(replies: &BTreeMap<&str, Value>) -> Output {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(15);
                for expected in ["server/discover", "tools/list", "resources/list", "resources/templates/list", "prompts/list"] {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(Instant::now() < deadline, "missing {expected} request");
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("fixture accept failed: {error}"),
                        }
                    };
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut bytes = Vec::new();
                    let mut chunk = [0; 4096];
                    let end = loop {
                        let count = stream.read(&mut chunk).unwrap();
                        assert!(count > 0 && bytes.len() + count <= 64 * 1024);
                        bytes.extend_from_slice(&chunk[..count]);
                        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                            break end + 4;
                        }
                    };
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                    assert!(headers.starts_with("POST /mcp HTTP/1.1\r\n"));
                    let length = headers.lines().filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .unwrap().1.trim().parse::<usize>().unwrap();
                    assert!(end + length <= 64 * 1024);
                    while bytes.len() < end + length {
                        let count = stream.read(&mut chunk).unwrap();
                        assert!(count > 0 && bytes.len() + count <= 64 * 1024);
                        bytes.extend_from_slice(&chunk[..count]);
                    }
                    let request: Value = serde_json::from_slice(&bytes[end..end + length]).unwrap();
                    assert_eq!(request["method"], expected);
                    let response = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": request["id"], "result": replies[expected]})).unwrap();
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
                    stream.write_all(&response).unwrap();
                }
                assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            });
            let mut command = Command::new(get_binary_path());
            command.args([
                "inspect",
                "--http-url",
                &endpoint,
                "--protocol-policy",
                "modern-only",
                "--format",
                "json",
            ]);
            let output =
                run_with_deadline(command, Duration::from_secs(15)).expect("bounded HTTP inspect");
            peer.join().expect("five bounded selected-era requests");
            output
        })
    }

    fn assert_catalog(output: &Output, replies: &BTreeMap<&str, Value>, secret: bool) {
        assert!(output.status.success(), "{}", stderr_str(output));
        let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema"], "fastmcp.cli.inspect/v2");
        assert_eq!(
            report["protocol"],
            json!({"policy": "modern-only", "version": "2026-07-28", "era": "modern-2026"})
        );
        assert_eq!(
            report["server"],
            replies["server/discover"]["_meta"]["io.modelcontextprotocol/serverInfo"]
        );
        assert_eq!(
            report["capabilities"],
            replies["server/discover"]["capabilities"]
        );
        assert_eq!(report["redacted"], secret);
        assert_eq!(report["sanitized"], false);
        assert_eq!(report["truncated"], false);
        let tool = report["tools"][0].as_object_mut().unwrap();
        assert_eq!(tool.remove("inputSchemaStatus").unwrap()["complete"], true);
        assert_eq!(tool.remove("outputSchemaStatus").unwrap()["complete"], true);
        for (field, method, member) in [
            ("tools", "tools/list", "tools"),
            ("resources", "resources/list", "resources"),
            (
                "resource_templates",
                "resources/templates/list",
                "resourceTemplates",
            ),
            ("prompts", "prompts/list", "prompts"),
        ] {
            let mut expected = replies[method][member].clone();
            if secret && field == "tools" {
                expected[0]["_meta"]["com.example/note"] = "token=<redacted>".into();
            }
            assert_eq!(report[field], expected, "complete selected-era {field}");
        }
        assert!(!stdout_str(output).contains(SECRET));
        assert!(!stderr_str(output).contains(SECRET));
    }

    #[test]
    fn cli_inspect_modern_stdio_preserves_full_catalog_metadata() {
        for secret in [false, true] {
            let replies = replies(secret);
            assert_catalog(&stdio(&replies, "json"), &replies, secret);
        }
        let human = stdio(&replies(false), "text");
        assert!(human.status.success(), "{}", stderr_str(&human));
        assert!(!stdout_str(&human).contains('\u{1b}'));
        assert!(!stdout_str(&human).contains('\u{202e}'));
    }

    #[test]
    fn cli_inspect_modern_http_preserves_full_catalog_metadata() {
        for secret in [false, true] {
            let replies = replies(secret);
            assert_catalog(&http(&replies), &replies, secret);
        }
    }
}

#[cfg(unix)]
mod interactive_input_admission {
    use super::*;

    /// These invalid combinations must fail before terminal admission as well
    /// as before spawning or connecting. A headless error would otherwise mask
    /// a missing policy check when this suite runs without a controlling tty.
    fn assert_refused_before_contact(
        operation: &[&str],
        policy: &str,
        options: &[&str],
        transports: &[&str],
        expected_diagnostics: &[&str],
    ) {
        let root = TestTempDir::new("interactive-admission");
        let marker = root.join("unapproved-server-start");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        for transport in transports {
            let mut command = Command::new(get_binary_path());
            command
                .args(operation)
                .args([
                    "--interactive-input",
                    "--protocol-policy",
                    policy,
                    "--timeout",
                    "1",
                    "--json",
                ])
                .args(options)
                .stdin(Stdio::null())
                .env("FASTMCP_CHECK_FOR_UPDATES", "0")
                .env("NO_COLOR", "1");
            match *transport {
                "stdio" => {
                    command
                        .args([
                            "--server",
                            "/bin/sh",
                            "--server-arg=-c",
                            "--server-arg",
                            "printf started > \"$1\"",
                            "--server-arg=interactive-admission",
                            "--server-arg",
                        ])
                        .arg(&marker);
                }
                "http" => {
                    command
                        .arg("--http-url")
                        .arg(format!("http://{address}/mcp"));
                }
                "websocket" => {
                    command
                        .arg("--websocket-url")
                        .arg(format!("ws://{address}/mcp"));
                }
                "legacy-sse" => {
                    command
                        .arg("--legacy-sse-url")
                        .arg(format!("http://{address}/events"))
                        .arg("--legacy-message-url")
                        .arg(format!("http://{address}/messages"));
                }
                _ => panic!("unknown admission fixture transport"),
            }
            let output = run_with_deadline(command, Duration::from_secs(5))
                .expect("invalid interactive input admission must settle without peer work");
            let diagnostics = format!("{}{}", stdout_str(&output), stderr_str(&output));
            assert!(!output.status.success(), "{transport}: {diagnostics}");
            assert!(
                expected_diagnostics
                    .iter()
                    .any(|expected| diagnostics.contains(*expected)),
                "{transport} must reject the selected policy or argument: {diagnostics}",
            );
            assert!(
                !diagnostics.contains("controlling terminal")
                    && !diagnostics.contains("could not establish"),
                "{transport} reached terminal or connection admission before rejecting its arguments: {diagnostics}",
            );
            assert!(
                !marker.exists(),
                "invalid interactive options spawned their server"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "invalid interactive options contacted their configured endpoint",
            );
        }
    }

    #[test]
    fn interactive_input_requires_explicit_capabilities_and_the_modern_protocol() {
        assert_refused_before_contact(
            &["call", "review"],
            "modern-only",
            &[],
            &["stdio", "http"],
            &["--input-capability"],
        );
        for policy in ["auto", "legacy-only"] {
            assert_refused_before_contact(
                &["call", "review"],
                policy,
                &["--input-capability", "roots"],
                &["stdio", "http"],
                &["--protocol-policy modern-only", "FeatureUnavailable"],
            );
        }
        assert_refused_before_contact(
            &["call", "review"],
            "modern-only",
            &["--input-capability", "roots"],
            &["websocket", "legacy-sse"],
            &[
                "cannot be used with",
                "exactly one --server or --http-url",
                "FeatureUnavailable",
            ],
        );
    }

    #[test]
    fn interactive_input_refuses_saved_continuations_and_live_url_capabilities() {
        for files in [
            vec!["--resume-result-file", "/not-read/interactive-result"],
            vec!["--input-responses-file", "/not-read/interactive-responses"],
            vec![
                "--resume-result-file",
                "/not-read/interactive-result",
                "--input-responses-file",
                "/not-read/interactive-responses",
            ],
        ] {
            let mut options = vec!["--input-capability", "roots"];
            options.extend(files);
            assert_refused_before_contact(
                &["call", "review"],
                "modern-only",
                &options,
                &["stdio", "http"],
                &[
                    "cannot be used with",
                    "without saved resume files",
                    "required arguments",
                ],
            );
        }
        for options in [
            vec!["--input-capability", "elicitation-url"],
            vec![
                "--input-capability",
                "roots",
                "--input-capability",
                "elicitation-url",
            ],
        ] {
            assert_refused_before_contact(
                &["call", "review"],
                "modern-only",
                &options,
                &["stdio", "http"],
                &["URL elicitation requires a transaction URL policy"],
            );
        }
    }

    #[cfg(not(feature = "tasks"))]
    #[test]
    fn interactive_task_input_requires_compiled_tasks_support() {
        for task_flag in ["--wait", "--accept-task"] {
            assert_refused_before_contact(
                &["call", "review", task_flag],
                "modern-only",
                &["--input-capability", "roots"],
                &["stdio", "http"],
                &["requires Tasks support", "FeatureUnavailable"],
            );
        }
    }

    #[test]
    fn interactive_input_cannot_join_completion_commands() {
        assert_refused_before_contact(
            &[
                "complete",
                "--prompt",
                "review",
                "--argument",
                "label",
                "--value",
                "a",
            ],
            "modern-only",
            &["--input-capability", "roots"],
            &["stdio", "http"],
            &["completion does not accept input capabilities"],
        );
    }

    #[test]
    fn interactive_input_rejects_ambiguous_arguments_before_opening_a_terminal() {
        for arguments in ["{", r#"{"label":"first","label":"second"}"#, "[]"] {
            assert_refused_before_contact(
                &["call", "review"],
                "modern-only",
                &["--input-capability", "roots", "--arguments", arguments],
                &["stdio", "http"],
                &["arguments must be one JSON object"],
            );
        }
        assert_refused_before_contact(
            &["prompt", "review"],
            "modern-only",
            &[
                "--input-capability",
                "roots",
                "--arguments",
                r#"{"name":1}"#,
            ],
            &["stdio", "http"],
            &["prompt arguments must be a JSON object with string values"],
        );
    }
}

// Exercise call --wait through the public binary: creation and observation must
// share the connection's request-ID allocator and exactly one tool dispatch.
#[cfg(all(unix, feature = "tasks"))]
mod call_task_wait {
    use super::*;
    use serde_json::{Value, json};

    const PEER: &str = r#"
import http.server
import json
import os
import sys
import time

mode, task_id, log_path, transport, ready_path = sys.argv[1:]
poll_ms = 5000 if mode == "working" else 80
called_at = None
reads = 0
listens = 0
retention_created = None
raw_result = r'{"content":[{"type":"text","text":"done"}],"isError":false,"com.example\/number":1.20e+4,"com.example/big":9007199254740993,"_meta":{"com.example/result":"preserved"}}'

def task(status, result_type):
    fields = {
        "resultType": result_type,
        "taskId": task_id,
        "status": status,
        "statusMessage": "x" * 400000 if mode == "blocked_output" else "public\n\u001b[31m\u202epeer",
        "createdAt": "2026-11-16T00:00:00Z",
        "lastUpdatedAt": "2026-11-16T00:00:00Z",
        "ttlMs": None,
        "pollIntervalMs": poll_ms,
    }
    if result_type == "task":
        fields["_meta"] = {"com.example/receipt": "accepted"}
        fields["com.example/creation"] = {"kept": True}
    if status == "failed":
        fields["error"] = {"code": -32603, "message": "task stopped",
                           "com.example/error": "preserved"}
    if status == "input_required":
        fields["inputRequests"] = {"roots": {"method": "roots/list"}}
    if mode == "wrong_task" and result_type == "complete":
        fields["taskId"] = "another-" + task_id
    encoded = json.dumps(fields, separators=(",", ":"))
    if status == "completed":
        result = raw_result.replace('"isError":false', '"isError":true') if mode == "is_error" else raw_result
        encoded = encoded[:-1] + ',"result":' + result + "}"
    return encoded

def extended_terminal(subscription_id):
    from datetime import datetime, timezone
    fields = json.loads(task("completed", "complete"))
    del fields["resultType"]
    fields["createdAt"] = retention_created
    fields["lastUpdatedAt"] = datetime.now(timezone.utc).isoformat()
    fields["_meta"] = {"io.modelcontextprotocol/subscriptionId": subscription_id}
    return json.dumps({"jsonrpc":"2.0", "method":"notifications/tasks", "params":fields})

def respond(request):
    global called_at, reads, listens, retention_created
    method = request["method"]
    event = {"request": request, "pid": os.getpid()}
    if called_at is not None:
        event["elapsed_ms"] = (time.monotonic() - called_at) * 1000
    with open(log_path, "a", encoding="utf-8") as output:
        output.write(json.dumps(event, separators=(",", ":")) + "\n")
    if method == "server/discover":
        capabilities = {"tools": {}}
        if mode not in ("core_only", "accept_core_only"):
            capabilities["extensions"] = {"io.modelcontextprotocol/tasks": {}}
        result = json.dumps({
            "resultType": "complete", "supportedVersions": ["2026-07-28"],
            "capabilities": capabilities, "ttlMs": 0, "cacheScope": "private",
            "_meta": {"io.modelcontextprotocol/serverInfo": {
                "name": "call-wait-peer", "version": "1"}},
        })
    elif method == "tools/call":
        assert called_at is None, "tool creation must never replay"
        if mode == "lost_creation":
            return None
        params = request["params"]
        assert params["name"] == "background"
        assert params["arguments"] == {"work": task_id}
        # Plain calls always receive the selected response. The binary test
        # checks their wire metadata independently of the peer's reply.
        if not mode.startswith("plain_"):
            assert params["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]["io.modelcontextprotocol/tasks"] == {}
        assert "task" not in params and "ttlMs" not in params
        called_at = time.monotonic()
        if mode in ("sync", "accept_sync", "accept_tool_error", "plain_sync"):
            result = json.dumps({"resultType":"complete","content":[{"type":"text","text":"immediate"}],
                                 "isError": mode == "accept_tool_error"})
        else:
            result = task("completed" if mode == "immediate" else "working", "task")
    elif method == "subscriptions/listen" and mode.startswith("listen_"):
        meta = {"io.modelcontextprotocol/subscriptionId": request["id"]}
        ack = {"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
               "params": {"_meta": meta, "notifications": {"taskIds": [task_id]}}}
        listens += 1
        if mode == "listen_eof_unacknowledged" or (mode == "listen_eof_second_unacknowledged" and listens == 2):
            return []
        if mode.startswith("listen_retention_") or mode.startswith("listen_eof_"):
            return [json.dumps(ack)]
        duplicate = json.loads(task("working", "complete"))
        del duplicate["resultType"]
        duplicate["_meta"] = meta
        observed = dict(duplicate)
        observed["statusMessage"] = "unconfirmed queued state"
        if mode == "listen_replaced":
            observed["createdAt"] = "2026-11-15T00:00:00Z"
            observed["lastUpdatedAt"] = "2026-11-17T00:00:00Z"
        elif mode == "listen_stale":
            duplicate["lastUpdatedAt"] = "2026-11-16T00:00:01Z"
        def notify(params):
            return {"jsonrpc":"2.0", "method":"notifications/tasks", "params":params}
        frames = [ack, notify(duplicate), notify(observed)]
        if transport == "http":
            frames.append({"jsonrpc":"2.0", "id":request["id"],
                           "result":{"resultType":"complete", "_meta":meta}})
        return [json.dumps(frame) for frame in frames]
    elif method == "tasks/get" and mode.startswith("listen_"):
        assert request["params"]["taskId"] == task_id
        reads += 1
        terminal_read = 4 if mode in ("listen_eof_reopen", "listen_eof_second_unacknowledged") else 3
        result = task("completed" if reads == terminal_read else "working", "complete")
        if mode.startswith("listen_retention_"):
            if mode == "listen_retention_initial":
                result = task("completed", "complete").replace('"ttlMs":null', '"ttlMs":1')
                result = result.replace("2026-11-16", "2020-01-01")
            elif mode == "listen_retention_shortened":
                result = result.replace("2026-11-16", "2020-01-01")
                if reads == 2:
                    result = result.replace('"ttlMs":null', '"ttlMs":1')
            else:
                from datetime import datetime, timezone
                if retention_created is None:
                    retention_created = datetime.now(timezone.utc).isoformat()
                if reads == 1 or mode != "listen_retention_extend":
                    result = result.replace('"ttlMs":null', '"ttlMs":1500')
                result = result.replace("2026-11-16T00:00:00Z", retention_created)
        if mode == "listen_replaced_read" and reads == 2:
            result = result.replace('"createdAt":"2026-11-16', '"createdAt":"2026-11-15')
            result = result.replace('public', 'unconfirmed queued state')
        if mode == "listen_stale" and reads <= 2:
            result = result.replace('"lastUpdatedAt":"2026-11-16T00:00:00Z"',
                                    '"lastUpdatedAt":"2026-11-16T00:00:01Z"')
    elif method == "tasks/get" and mode.startswith("poll_"):
        assert request["params"]["taskId"] == task_id
        if called_at is not None:
            assert event["elapsed_ms"] >= 80, "peer poll interval shortened"
        reads += 1
        called_at = time.monotonic()
        status = "working" if reads <= 2 else ("input_required" if reads == 3 else "completed")
        result = task(status, "complete")
        if mode == "poll_replaced" and reads == 2:
            result = result.replace('"createdAt":"2026-11-16', '"createdAt":"2026-11-15')
        if mode == "poll_expired_terminal":
            result = task("completed", "complete")
        if mode in ("poll_expired", "poll_expired_terminal"):
            result = result.replace('"ttlMs":null', '"ttlMs":1').replace('2026-11-16', '2020-01-01')
        if mode == "poll_with_default":
            result = result.replace(',"pollIntervalMs":80', '')
    elif method == "tasks/get":
        assert called_at is not None, "observation must follow creation"
        reads += 1
        if mode == "lost_every_read" or (mode == "lost_first_read" and reads == 1):
            return None
        assert request["params"]["taskId"] == task_id
        if mode != "accept_followup":
            assert event["elapsed_ms"] >= 70, "creation pollIntervalMs was shortened"
        status = mode if mode in ("failed", "cancelled", "input_required", "working") else "completed"
        result = task(status, "complete")
    else:
        raise AssertionError("unexpected request or callback: " + method)
    return '{"jsonrpc":"2.0","id":' + json.dumps(request["id"]) + ',"result":' + result + "}"

if transport == "stdio":
    for line in sys.stdin:
        request = json.loads(line)
        if "id" in request:
            response = respond(request)
            print("\n".join(response) if isinstance(response, list) else response, flush=True)
            if mode == "listen_retention_extend":
                if request["method"] == "subscriptions/listen":
                    subscription_id = request["id"]
                if request["method"] == "tasks/get" and reads == 2:
                    time.sleep(1.75)
                    print(extended_terminal(subscription_id), flush=True)
        else:
            with open(log_path, "a", encoding="utf-8") as output:
                output.write(json.dumps({"notification": request, "pid": os.getpid()}) + "\n")
else:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_POST(self):
            assert self.path == "/mcp"
            length = int(self.headers["Content-Length"])
            assert 0 < length <= 65536
            request = json.loads(self.rfile.read(length))
            response = respond(request)
            if response is None:
                self.close_connection = True
                return
            stream = isinstance(response, list)
            if stream:
                response = "".join("data: " + frame + "\n\n" for frame in response)
            if stream and mode == "listen_eof_partial":
                response += "data: incomplete"
            payload = response.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
            if stream and mode.startswith("listen_retention_"):
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(("%x\r\n" % len(payload)).encode() + payload + b"\r\n")
                self.wfile.flush()
                if mode == "listen_retention_extend":
                    # The read after acknowledgement removes the finite TTL.
                    # Send completion strictly after the original TTL elapsed.
                    until = time.monotonic() + 4
                    while reads < 2 and time.monotonic() < until:
                        time.sleep(0.01)
                    time.sleep(1.75)
                    terminal = ("data: " + extended_terminal(request["id"]) + "\n\n").encode()
                    self.wfile.write(("%x\r\n" % len(terminal)).encode() + terminal + b"\r\n")
                    self.wfile.flush()
                time.sleep(10)
                return
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.close_connection = True
        def log_message(self, *args):
            pass
    server_type = http.server.ThreadingHTTPServer if mode.startswith("listen_retention_") else http.server.HTTPServer
    server = server_type(("127.0.0.1", 0), Handler)
    with open(ready_path, "w", encoding="utf-8") as ready:
        ready.write("http://127.0.0.1:" + str(server.server_port) + "/mcp")
    server.serve_forever()
"#;

    fn call(mode: &str, http: bool, json_output: bool, extra: &[&str]) -> (Output, Vec<Value>) {
        let root = TestTempDir::new("call-wait");
        let task_id = root.file_name().unwrap().to_str().unwrap();
        let script = root.join("peer.py");
        let log = root.join("requests.jsonl");
        let ready = root.join("ready");
        std::fs::write(&script, PEER).unwrap();
        let peer_arguments = [
            mode,
            task_id,
            log.to_str().unwrap(),
            if http { "http" } else { "stdio" },
            ready.to_str().unwrap(),
        ];
        let mut command = Command::new(get_binary_path());
        if mode.starts_with("poll_") {
            command.args(["tasks", "watch", task_id, "--poll", "--timeout", "5"]);
        } else if mode.starts_with("listen_") {
            let bound = if mode == "listen_retention_extend" {
                "2"
            } else {
                "1"
            };
            let timeout = match mode {
                "listen_stale" => "900",
                "listen_equal" => "301",
                _ => "5",
            };
            command.args([
                "tasks",
                "watch",
                task_id,
                "--max-events",
                bound,
                "--timeout",
                timeout,
            ]);
        } else {
            command.args(["call", "background"]);
            if !mode.starts_with("plain_") {
                command.arg(if mode.starts_with("accept_") {
                    "--accept-task"
                } else {
                    "--wait"
                });
            }
            command.args([
                "--protocol-policy",
                "modern-only",
                "--timeout",
                if mode == "working" { "1" } else { "5" },
                "--arguments",
                &json!({"work": task_id}).to_string(),
            ]);
        }
        if json_output {
            command.arg("--json");
        }
        let mut peer = if http {
            let mut peer_command = Command::new("python3");
            peer_command
                .arg(&script)
                .args(peer_arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let peer = ProcessGroupGuard::spawn(&mut peer_command);
            let started = Instant::now();
            let endpoint = loop {
                if let Ok(endpoint) = std::fs::read_to_string(&ready) {
                    if endpoint.starts_with("http://") {
                        break endpoint;
                    }
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "HTTP task peer did not become ready"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            command.args(["--http-url", &endpoint]);
            Some(peer)
        } else {
            command
                .args(["--server", "python3", "--server-arg"])
                .arg(&script);
            for argument in peer_arguments {
                command.args(["--server-arg", argument]);
            }
            None
        };
        command.args(extra);
        let output =
            run_with_deadline(command, Duration::from_secs(15)).expect("bounded call --wait");
        if mode == "accept_followup" {
            assert!(output.status.success(), "{}", stderr_str(&output));
            let receipt: Value = serde_json::from_slice(&output.stdout).expect("one receipt");
            let id = receipt["taskId"].as_str().unwrap();
            let endpoint = std::fs::read_to_string(&ready).unwrap();
            for action in ["get", "watch"] {
                let mut followup = Command::new(get_binary_path());
                followup.args([
                    "tasks",
                    action,
                    id,
                    "--http-url",
                    &endpoint,
                    "--json",
                    "--timeout",
                    "5",
                ]);
                let result = run_with_deadline(followup, Duration::from_secs(15)).unwrap();
                assert!(result.status.success(), "{action}: {}", stderr_str(&result));
                let entries = documents(&result);
                assert_eq!(entries[0]["event"], "snapshot");
                assert_eq!(entries[0]["data"]["taskId"], id);
                assert_eq!(entries[0]["data"]["status"], "completed");
                if action == "watch" {
                    assert_eq!(entries[1]["data"]["reason"], "task-terminal");
                }
            }
        }
        if let Some(peer) = peer.as_mut() {
            peer.kill_and_reap().expect("HTTP peer cleanup");
        }
        let events = std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (output, events)
    }

    fn documents(output: &Output) -> Vec<Value> {
        stdout_str(output)
            .lines()
            .map(|line| serde_json::from_str(line).expect("one admitted JSON value per line"))
            .collect()
    }

    fn assert_exchange(events: &[Value], expected: &[&str]) {
        let methods = events
            .iter()
            .map(|event| {
                event["request"]["method"]
                    .as_str()
                    .unwrap_or("notification")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            methods, expected,
            "no callbacks, mutation, replay, or reconnect"
        );
        let pid = &events[0]["pid"];
        let mut previous_id = None;
        for event in events {
            assert_eq!(
                &event["pid"], pid,
                "one live peer owns creation and polling"
            );
            let id = event["request"]["id"].as_u64().expect("numeric request ID");
            if let Some(previous) = previous_id {
                assert!(
                    id > previous,
                    "one request-ID allocator must survive creation"
                );
            }
            previous_id = Some(id);
        }
        if let Some(call) = events
            .iter()
            .find(|event| event["request"]["method"] == "tools/call")
        {
            let params = &call["request"]["params"];
            assert_eq!(
                params["_meta"]["io.modelcontextprotocol/clientCapabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
                json!({})
            );
            assert!(
                params.get("task").is_none(),
                "no obsolete task request hint"
            );
            assert!(params.get("ttlMs").is_none(), "no undeclared creation TTL");
        }
    }

    #[test]
    fn tasks_watch_listener_accepts_authoritative_extension_past_initial_expiry() {
        for http in [false, true] {
            let (output, _) = call("listen_retention_extend", http, true, &[]);
            assert!(output.status.success(), "http={http}: {output:?}");
            let docs = documents(&output);
            assert_eq!(docs.len(), 5);
            assert_eq!(docs[0]["data"]["ttlMs"], 1500);
            assert_eq!(docs[1]["event"], "watch-acknowledged");
            assert_eq!(docs[2]["event"], "task-updated");
            assert!(docs[2]["data"]["ttlMs"].is_null());
            assert_eq!(docs[3]["data"]["status"], "completed");
            assert_eq!(
                docs[4]["data"],
                json!({"reason":"task-terminal","updates":2})
            );
        }
    }

    #[test]
    fn tasks_watch_listener_enforces_retention_before_output_and_while_idle() {
        for http in [false, true] {
            for mode in [
                "listen_retention_initial",
                "listen_retention_shortened",
                "listen_retention_idle",
            ] {
                let (output, events) = call(mode, http, true, &[]);
                assert!(!output.status.success(), "{mode} http={http}");
                assert!(
                    stderr_str(&output).contains("retention expired"),
                    "{mode} http={http}: {output:?}"
                );
                let docs = documents(&output);
                let gets = events
                    .iter()
                    .filter(|event| event["request"]["method"] == "tasks/get")
                    .count();
                if mode == "listen_retention_initial" {
                    assert!(docs.is_empty());
                    assert_eq!(gets, 1);
                    assert!(
                        !events
                            .iter()
                            .any(|e| e["request"]["method"] == "subscriptions/listen")
                    );
                } else {
                    assert_eq!(docs.len(), 2);
                    assert_eq!(docs[0]["event"], "snapshot");
                    assert_eq!(docs[1]["event"], "watch-acknowledged");
                    assert_eq!(gets, 2);
                }
            }
        }
    }

    #[test]
    fn tasks_watch_http_reconciles_only_acknowledged_record_boundary_eof() {
        for (mode, expected_reads, completed) in [
            ("listen_eof_clean", 3, true),
            ("listen_eof_partial", 2, false),
            ("listen_eof_unacknowledged", 1, false),
        ] {
            let (output, events) = call(mode, true, true, &[]);
            assert_eq!(output.status.success(), completed, "{mode}: {output:?}");
            let mut expected = vec!["server/discover", "tasks/get", "subscriptions/listen"];
            expected.extend(std::iter::repeat_n("tasks/get", expected_reads - 1));
            assert_exchange(&events, &expected);
            let docs = documents(&output);
            assert_eq!(docs[0]["event"], "snapshot");
            if completed {
                assert_eq!(docs.len(), 4);
                assert_eq!(docs[2]["data"]["status"], "completed");
                assert_eq!(
                    docs[3]["data"],
                    json!({"reason":"task-terminal","updates":1})
                );
            } else {
                assert_eq!(docs.len(), expected_reads);
            }
        }
    }

    #[test]
    fn tasks_watch_http_requires_a_new_ack_on_each_reopened_stream() {
        for (mode, success) in [
            ("listen_eof_reopen", true),
            ("listen_eof_second_unacknowledged", false),
        ] {
            let (output, events) = call(mode, true, true, &[]);
            assert_eq!(output.status.success(), success, "{mode}: {output:?}");
            let mut expected = vec![
                "server/discover",
                "tasks/get",
                "subscriptions/listen",
                "tasks/get",
                "tasks/get",
                "subscriptions/listen",
            ];
            if success {
                expected.push("tasks/get");
            }
            assert_exchange(&events, &expected);
            let docs = documents(&output);
            let names: Vec<_> = docs
                .iter()
                .map(|doc| doc["event"].as_str().unwrap())
                .collect();
            if success {
                assert_eq!(
                    names,
                    [
                        "snapshot",
                        "watch-acknowledged",
                        "watch-acknowledged",
                        "watch-reconnected",
                        "task-updated",
                        "watch-ended",
                    ]
                );
                assert_eq!(docs[3]["data"]["attempt"], 1);
                assert_eq!(docs[4]["data"]["status"], "completed");
            } else {
                assert_eq!(names, ["snapshot", "watch-acknowledged"]);
            }
        }
    }

    #[test]
    fn tasks_watch_listener_reconciles_stale_and_equal_notifications() {
        for http in [false, true] {
            for mode in [
                "listen_stale",
                "listen_equal",
                "listen_replaced",
                "listen_replaced_read",
            ] {
                let (output, events) = call(mode, http, true, &[]);
                let docs = documents(&output);
                assert_eq!(
                    docs[0]["event"], "snapshot",
                    "{mode} http={http}: {output:?}"
                );
                assert_eq!(docs[1]["event"], "watch-acknowledged");
                assert!(!stdout_str(&output).contains("unconfirmed queued state"));
                let reads = events
                    .iter()
                    .filter(|event| event["request"]["method"] == "tasks/get")
                    .count();
                if mode.starts_with("listen_replaced") {
                    assert!(!output.status.success());
                    assert!(stderr_str(&output).contains("identity"), "{output:?}");
                    assert_eq!(docs.len(), 2);
                    assert_eq!(reads, 2);
                } else {
                    assert!(output.status.success(), "{mode} http={http}: {output:?}");
                    assert_eq!(reads, 3);
                    assert_eq!(docs.len(), 4);
                    assert_eq!(docs[2]["data"]["status"], "completed");
                    assert_eq!(
                        docs[3]["data"],
                        json!({"reason":"task-terminal","updates":1})
                    );
                }
            }
        }
    }

    #[test]
    fn tasks_watch_poll_observes_read_only_peers_until_terminal_or_change_limit() {
        for http in [false, true] {
            for limited in [false, true] {
                let extra: &[&str] = if limited { &["--max-events", "1"] } else { &[] };
                let (output, events) = call("poll_steps", http, true, extra);
                assert!(output.status.success(), "{}", stderr_str(&output));
                let mut expected = vec!["server/discover", "tasks/get", "tasks/get", "tasks/get"];
                if !limited {
                    expected.push("tasks/get");
                }
                assert_exchange(&events, &expected);
                let docs = documents(&output);
                assert_eq!(docs[0]["event"], "snapshot");
                assert_eq!(docs[1]["event"], "task-updated");
                assert_eq!(docs[1]["data"]["status"], "input_required");
                let end = docs.last().unwrap();
                assert_eq!(end["event"], "watch-ended");
                if limited {
                    assert_eq!(end["data"], json!({"reason":"max-events","updates":1}));
                } else {
                    assert_eq!(docs[2]["data"]["status"], "completed");
                    assert_eq!(end["data"], json!({"reason":"task-terminal","updates":2}));
                    assert!(stdout_str(&output).contains(r#""com.example\/number":1.20e+4"#));
                }
            }
            for mode in ["poll_replaced", "poll_expired", "poll_expired_terminal"] {
                let (output, events) = call(mode, http, true, &[]);
                assert!(!output.status.success(), "{mode} must refuse");
                let mut expected = vec!["server/discover", "tasks/get"];
                if mode == "poll_replaced" {
                    expected.push("tasks/get");
                }
                assert_exchange(&events, &expected);
                assert_eq!(
                    documents(&output).len(),
                    usize::from(mode == "poll_replaced"),
                    "invalid snapshot was emitted"
                );
            }
        }
    }

    #[test]
    fn tasks_watch_poll_waits_one_second_when_peer_omits_its_interval() {
        let (output, events) = call("poll_with_default", false, true, &["--max-events", "1"]);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert_exchange(
            &events,
            &["server/discover", "tasks/get", "tasks/get", "tasks/get"],
        );
        assert!(events[2]["elapsed_ms"].as_f64().unwrap() >= 1000.0);
        assert!(events[3]["elapsed_ms"].as_f64().unwrap() >= 1000.0);
    }

    #[test]
    fn call_wait_keeps_stdio_and_http_creation_alive_and_preserves_exact_results() {
        for http in [false, true] {
            let (output, events) = call("completed", http, true, &[]);
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert_exchange(&events, &["server/discover", "tools/call", "tasks/get"]);
            let documents = documents(&output);
            assert_eq!(documents.len(), 2);
            let task_id = &events[1]["request"]["params"]["arguments"]["work"];
            assert_eq!(documents[0]["resultType"], "task");
            assert_eq!(documents[0]["taskId"], *task_id);
            assert_eq!(documents[0]["status"], "working");
            assert_eq!(documents[0]["_meta"]["com.example/receipt"], "accepted");
            assert_eq!(documents[0]["com.example/creation"], json!({"kept": true}));
            assert_eq!(documents[1]["taskId"], *task_id);
            assert_eq!(documents[1]["status"], "completed");
            assert!(documents[1].get("resultType").is_none());
            assert!(
                documents[1].get("_meta").is_none(),
                "no stale creation metadata"
            );
            assert_eq!(
                documents[1]["result"]["_meta"]["com.example/result"],
                "preserved"
            );
            assert!(stdout_str(&output).contains(r#""com.example\/number":1.20e+4"#));
            assert!(stdout_str(&output).contains(r#""com.example/big":9007199254740993"#));
            assert!(events[2]["elapsed_ms"].as_f64().unwrap() >= 70.0);
        }
    }

    #[test]
    fn call_wait_recovers_only_accepted_http_task_reads() {
        for (mode, gets, success) in [
            ("lost_first_read", 2, true),
            ("lost_every_read", 4, false),
            ("lost_creation", 0, false),
        ] {
            let (output, events) = call(mode, true, true, &[]);
            assert_eq!(output.status.success(), success, "{mode}: {output:?}");
            let mut expected = vec!["server/discover", "tools/call"];
            expected.extend(std::iter::repeat_n("tasks/get", gets));
            assert_exchange(&events, &expected);
            let snapshots = documents(&output);
            if gets == 0 {
                assert!(snapshots.is_empty(), "no Task was acknowledged");
            } else {
                assert_eq!(snapshots.len(), 2);
                assert_eq!(snapshots[0]["status"], "working");
                assert_eq!(snapshots[1]["taskId"], snapshots[0]["taskId"]);
                assert_eq!(
                    snapshots[1]["status"],
                    if success { "completed" } else { "working" }
                );
            }
        }
    }

    #[test]
    fn call_wait_immediate_results_do_not_poll_or_emit_duplicate_receipts() {
        for http in [false, true] {
            for mode in ["sync", "immediate"] {
                let (output, events) = call(mode, http, true, &[]);
                assert!(output.status.success(), "{}", stderr_str(&output));
                assert_exchange(&events, &["server/discover", "tools/call"]);
                let documents = documents(&output);
                assert_eq!(documents.len(), 1);
                if mode == "sync" {
                    assert_eq!(documents[0]["resultType"], "complete");
                    assert_eq!(documents[0]["content"][0]["text"], "immediate");
                } else {
                    assert_eq!(documents[0]["resultType"], "task");
                    assert_eq!(documents[0]["status"], "completed");
                    assert!(stdout_str(&output).contains(r#""com.example\/number":1.20e+4"#));
                }
            }
        }
    }

    #[test]
    fn call_wait_task_failures_and_input_requests_exit_nonzero_without_actions() {
        for http in [false, true] {
            for (mode, expected_status) in [
                ("failed", "failed"),
                ("cancelled", "cancelled"),
                ("input_required", "input_required"),
                ("is_error", "completed"),
            ] {
                let (output, events) = call(mode, http, true, &[]);
                assert!(!output.status.success(), "{mode} must not report success");
                assert_exchange(&events, &["server/discover", "tools/call", "tasks/get"]);
                let documents = documents(&output);
                assert_eq!(
                    documents.len(),
                    2,
                    "receipt and authoritative failure survive"
                );
                assert_eq!(documents[1]["status"], expected_status);
                if mode == "input_required" {
                    assert_eq!(
                        documents[1]["inputRequests"]["roots"]["method"],
                        "roots/list"
                    );
                    assert!(stderr_str(&output).contains("no input was submitted"));
                } else if mode == "is_error" {
                    assert_eq!(documents[1]["result"]["isError"], true);
                } else if mode == "failed" {
                    assert_eq!(documents[1]["error"]["com.example/error"], "preserved");
                }
            }
        }
    }

    #[test]
    fn call_wait_original_deadline_preserves_receipt_without_early_poll_or_cancel() {
        for http in [false, true] {
            let started = Instant::now();
            let (output, events) = call("working", http, true, &[]);
            assert!(!output.status.success());
            assert!(started.elapsed() < Duration::from_secs(10));
            assert_exchange(&events, &["server/discover", "tools/call"]);
            let documents = documents(&output);
            assert_eq!(documents.len(), 2);
            assert_eq!(documents[0]["resultType"], "task");
            assert_eq!(documents[0]["taskId"], documents[1]["taskId"]);
            assert_eq!(documents[1]["status"], "working");
            assert!(stderr_str(&output).contains("--timeout"));
            assert!(stderr_str(&output).contains("no action was retried"));
        }
    }

    #[test]
    fn call_wait_blocked_receipt_pipe_does_not_hold_the_server_or_dispatch_a_poll() {
        let root = TestTempDir::new("call-wait-blocked");
        let task_id = root.file_name().unwrap().to_str().unwrap();
        let script = root.join("peer.py");
        let log = root.join("requests.jsonl");
        let ready = root.join("unused-ready");
        std::fs::write(&script, PEER).unwrap();
        let mut command = Command::new(get_binary_path());
        command
            .args([
                "call",
                "background",
                "--wait",
                "--protocol-policy",
                "modern-only",
                "--timeout",
                "30",
                "--json",
                "--arguments",
                &json!({"work": task_id}).to_string(),
                "--server",
                "python3",
                "--server-arg",
            ])
            .arg(script);
        for argument in [
            "blocked_output",
            task_id,
            log.to_str().unwrap(),
            "stdio",
            ready.to_str().unwrap(),
        ] {
            command.args(["--server-arg", argument]);
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = ProcessGroupGuard::spawn(&mut command);
        // Hold the stdout pipe without draining it. Its capacity is smaller
        // than the admitted receipt, while the active work budget is 30s.
        let status = child
            .wait_until(Duration::from_secs(5))
            .expect("a blocked receipt pipe must settle before the active deadline");
        assert!(!status.success());
        let events = std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<Value>>();
        assert_exchange(&events, &["server/discover", "tools/call"]);
    }

    #[test]
    fn call_wait_rejects_mismatched_observations_and_retains_the_accepted_task() {
        for http in [false, true] {
            let (output, events) = call("wrong_task", http, true, &[]);
            assert!(!output.status.success());
            assert_exchange(&events, &["server/discover", "tools/call", "tasks/get"]);
            let documents = documents(&output);
            assert_eq!(documents.len(), 2);
            assert_eq!(documents[0]["taskId"], documents[1]["taskId"]);
            assert_eq!(documents[1]["status"], "working");
            assert!(stderr_str(&output).contains("no action was retried"));
        }
    }

    #[test]
    fn plain_call_withholds_tasks_and_rejects_unsolicited_receipts() {
        for http in [false, true] {
            for mode in ["plain_sync", "plain_unsolicited"] {
                let (output, events) = call(mode, http, true, &[]);
                assert_eq!(events.len(), 2, "{mode} http={http}: {events:?}");
                assert_eq!(events[0]["request"]["method"], "server/discover");
                let request = &events[1]["request"];
                assert_eq!(request["method"], "tools/call");
                let meta = &request["params"]["_meta"];
                let caps = &meta["io.modelcontextprotocol/clientCapabilities"];
                assert!(caps.is_object());
                assert!(
                    caps["extensions"]
                        .get("io.modelcontextprotocol/tasks")
                        .is_none()
                );
                let result: Value = serde_json::from_slice(&output.stdout).unwrap();
                if mode == "plain_sync" {
                    assert!(output.status.success(), "{}", stderr_str(&output));
                    assert_eq!(result["resultType"], "complete");
                    assert_eq!(result["content"][0]["text"], "immediate");
                } else {
                    assert!(!output.status.success());
                    assert_eq!(result["command"], "call");
                    assert_eq!(result["success"], false);
                    assert_eq!(result["error"]["category"], "commandFailed");
                    assert!(result.get("taskId").is_none());
                    assert!(result.get("resultType").is_none());
                    assert!(stderr_str(&output).contains("no action was retried"));
                }
            }
        }
    }

    #[test]
    fn call_accept_task_returns_receipt_without_polling_or_replaying() {
        for http in [false, true] {
            let (out, events) = call("accept_receipt", http, true, &[]);
            assert!(out.status.success(), "{}", stderr_str(&out));
            assert_exchange(&events, &["server/discover", "tools/call"]);
            let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(receipt["resultType"], "task");
            assert_eq!(receipt["status"], "working");
            assert_eq!(receipt["_meta"]["com.example/receipt"], "accepted");
            assert_eq!(receipt["com.example/creation"]["kept"], true);

            for mode in ["accept_sync", "accept_tool_error"] {
                let (out, events) = call(mode, http, true, &[]);
                assert_eq!(out.status.success(), mode == "accept_sync");
                assert_exchange(&events, &["server/discover", "tools/call"]);
                let result: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(result["resultType"], "complete");
                assert_eq!(result["content"][0]["text"], "immediate");
            }
            let (out, events) = call("accept_core_only", http, true, &[]);
            assert!(!out.status.success());
            assert_exchange(&events, &["server/discover"]);
        }
    }

    #[test]
    fn call_accept_task_receipt_can_be_used_by_separate_http_task_commands() {
        let (_, events) = call("accept_followup", true, true, &[]);
        let methods = events
            .iter()
            .map(|e| e["request"]["method"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            methods,
            [
                "server/discover",
                "tools/call",
                "server/discover",
                "tasks/get",
                "server/discover",
                "tasks/get",
            ]
        );
    }

    #[test]
    fn call_wait_requires_tasks_negotiation_before_tools_call_on_both_transports() {
        for http in [false, true] {
            let (output, events) = call("core_only", http, true, &[]);
            assert!(!output.status.success());
            assert_exchange(&events, &["server/discover"]);
        }
    }

    #[test]
    fn call_wait_human_output_sanitizes_peer_fields_and_help_explains_json_lines() {
        let (output, events) = call("completed", false, false, &[]);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert_exchange(&events, &["server/discover", "tools/call", "tasks/get"]);
        assert!(stdout_str(&output).contains("task accepted"));
        assert!(stdout_str(&output).contains("task completed"));
        assert!(!stdout_str(&output).contains('\u{1b}'));
        assert!(!stdout_str(&output).contains('\u{202e}'));
        let help = run_cli(&["call", "--help"]);
        assert!(help.status.success());
        let help = stdout_str(&help)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(help.contains("--wait"));
        assert!(help.contains("one or two JSON lines"));
        assert!(help.contains("250ms"));
    }

    #[test]
    fn call_wait_refuses_auto_or_manual_continuation_before_contact() {
        for arguments in [
            vec![
                "call",
                "background",
                "--wait",
                "--protocol-policy",
                "auto",
                "--http-url",
                "http://127.0.0.1:1/mcp",
                "--json",
            ],
            vec![
                "call",
                "background",
                "--wait",
                "--protocol-policy",
                "modern-only",
                "--http-url",
                "http://127.0.0.1:1/mcp",
                "--input-capability",
                "roots",
                "--json",
            ],
            vec![
                "call",
                "background",
                "--wait",
                "--protocol-policy",
                "modern-only",
                "--http-url",
                "http://127.0.0.1:1/mcp",
                "--resume-result-file",
                "/not-opened/result",
                "--input-responses-file",
                "/not-opened/answers",
                "--json",
            ],
        ] {
            let output = run_cli(&arguments);
            assert!(!output.status.success());
            assert!(
                stderr_str(&output).contains("call --wait requires")
                    || stderr_str(&output).contains("FeatureUnavailable"),
                "{}",
                stderr_str(&output)
            );
            assert!(!stderr_str(&output).contains("could not establish"));
            let error_document: Value =
                serde_json::from_str(&stdout_str(&output)).expect("one CLI error JSON document");
            assert_eq!(error_document["schema"], "fastmcp.cli.error/v2");
        }
    }
}

#[cfg(not(feature = "tasks"))]
#[test]
fn call_wait_without_tasks_feature_is_hidden_and_fails_before_connecting() {
    let output = run_cli(&[
        "call",
        "background",
        "--wait",
        "--protocol-policy",
        "modern-only",
        "--http-url",
        "http://127.0.0.1:1/mcp",
        "--json",
    ]);
    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("FeatureUnavailable"));
    assert!(stderr_str(&output).contains("--features tasks"));
    assert!(!stderr_str(&output).contains("could not establish"));
    let help = run_cli(&["call", "--help"]);
    assert!(help.status.success());
    assert!(!stdout_str(&help).contains("--wait"));
    assert!(!stdout_str(&help).contains("--accept-task"));
    let rejected = run_cli(&[
        "call",
        "background",
        "--accept-task",
        "--http-url",
        "http://127.0.0.1:1/mcp",
        "--json",
    ]);
    assert!(stderr_str(&rejected).contains("--features tasks"));
    assert!(!rejected.status.success());
}

#[cfg(all(not(unix), feature = "tasks"))]
#[test]
fn call_wait_without_bounded_platform_output_fails_before_connecting() {
    let output = run_cli(&[
        "call",
        "background",
        "--wait",
        "--protocol-policy",
        "modern-only",
        "--http-url",
        "http://127.0.0.1:1/mcp",
        "--json",
    ]);
    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("requires Unix bounded Task receipt output"));
    assert!(!stderr_str(&output).contains("could not establish"));
}

/// Exercise bounded pagination through the public binary, including exact
/// opaque cursors and a failure after a previously accepted page. The peer is
/// deliberately independent of the Rust client's pagination implementation.
#[cfg(unix)]
mod inspect_pagination {
    use super::*;
    use serde_json::Value;

    const PEER: &str = r#"
import http.server
import json
import sys

mode, era, transport, log_path, ready_path = sys.argv[1:]
pages = {}
families = {
    "tools/list": "tools",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}

def respond(request):
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(json.dumps(request, ensure_ascii=False) + "\n")
    if "id" not in request:
        return None
    method = request["method"]
    if method in ("server/discover", "initialize"):
        capabilities = {"tools": {}, "resources": {}, "prompts": {}}
        identity = {"name": "paginated-peer", "version": "1"}
        if era == "legacy":
            assert method == "initialize"
            result = {"protocolVersion": "2024-11-05", "capabilities": capabilities,
                      "serverInfo": identity}
        else:
            assert method == "server/discover"
            result = {"resultType": "complete", "supportedVersions": ["2026-07-28"],
                      "capabilities": capabilities, "ttlMs": 60000, "cacheScope": "private",
                      "_meta": {"io.modelcontextprotocol/serverInfo": identity}}
    else:
        assert method in families, "inspection must only read the four catalogs"
        page = pages.get(method, 0)
        pages[method] = page + 1
        params = request.get("params", {})
        if page == 0:
            assert "cursor" not in params, "first page must omit the cursor"
        else:
            assert params.get("cursor") == "", "empty opaque cursor must be echoed exactly"
        if mode == "invalid_second" and method == "tools/list" and page == 1:
            return {"jsonrpc": "2.0", "id": request["id"],
                    "error": {"code": -32602, "message": "rejected continuation"}}
        count = 130 if mode == "item_limit" and method == "tools/list" else 1
        members = []
        for offset in range(count):
            number = page * count + offset
            name = "item-" + str(number)
            if method == "tools/list":
                item = {"name": name, "inputSchema": {"type": "object"}}
            elif method == "resources/list":
                item = {"name": name, "uri": "test://catalog/" + str(number)}
            elif method == "resources/templates/list":
                item = {"name": name, "uriTemplate": "test://catalog/" + str(number) + "/{key}"}
            else:
                item = {"name": name, "arguments": []}
            if era == "modern" and mode != "item_limit":
                item["_meta"] = {"com.example/page": page, "com.example/label": "公開 café"}
            members.append(item)
        result = {families[method]: members}
        if era == "modern":
            result.update({"resultType": "complete", "ttlMs": 60000, "cacheScope": "private"})
        if mode == "scope_" + method and page == 2:
            result["cacheScope"] = "public"
        if page < 2:
            result["nextCursor"] = ""
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}

if transport == "stdio":
    for line in sys.stdin:
        response = respond(json.loads(line))
        if response is not None:
            print(json.dumps(response, ensure_ascii=False), flush=True)
else:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_POST(self):
            assert self.path == "/mcp"
            length = int(self.headers["Content-Length"])
            assert 0 < length <= 65536
            response = respond(json.loads(self.rfile.read(length)))
            payload = json.dumps(response, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.close_connection = True
        def log_message(self, *args):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    with open(ready_path, "w", encoding="utf-8") as ready:
        ready.write("http://127.0.0.1:" + str(server.server_port) + "/mcp")
    server.serve_forever()
"#;

    const SAVED_REPORT: &[u8] = b"previous complete inspection\n";

    fn inspect(
        mode: &str,
        http: bool,
        legacy: bool,
        maximum_pages: Option<&str>,
        save_report: bool,
    ) -> (Output, Vec<Value>, Option<Vec<u8>>) {
        let root = TestTempDir::new("inspect-pagination");
        let script = root.join("peer.py");
        let log = root.join("requests.jsonl");
        let ready = root.join("ready");
        let report = root.join("inspection.json");
        std::fs::write(&script, PEER).unwrap();
        let peer_arguments = [
            mode,
            if legacy { "legacy" } else { "modern" },
            if http { "http" } else { "stdio" },
            log.to_str().unwrap(),
            ready.to_str().unwrap(),
        ];
        let mut command = Command::new(get_binary_path());
        command.args([
            "inspect",
            "--format",
            "json",
            "--protocol-policy",
            if legacy { "legacy-only" } else { "modern-only" },
        ]);
        if let Some(maximum) = maximum_pages {
            command.args(["--max-pages", maximum]);
        }
        if save_report {
            std::fs::write(&report, SAVED_REPORT).unwrap();
            command.arg("--output").arg(&report);
        }
        let mut peer = if http {
            let mut peer_command = Command::new("python3");
            peer_command
                .arg(&script)
                .args(peer_arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(root.join("peer.stderr")).unwrap());
            let peer = ProcessGroupGuard::spawn(&mut peer_command);
            let started = Instant::now();
            let endpoint = loop {
                if let Ok(endpoint) = std::fs::read_to_string(&ready)
                    && endpoint.starts_with("http://")
                    && endpoint.ends_with("/mcp")
                {
                    break endpoint;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "HTTP pagination peer did not become ready"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            command.args(["--http-url", &endpoint]);
            Some(peer)
        } else {
            command.arg("python3").arg(&script).args(peer_arguments);
            None
        };
        let output = run_with_deadline(command, Duration::from_secs(15))
            .expect("bounded paginated inspection");
        if let Some(peer) = peer.as_mut() {
            peer.kill_and_reap().expect("HTTP pagination peer cleanup");
        }
        let requests = std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|request: &Value| request.get("id").is_some())
            .collect();
        let saved = save_report.then(|| std::fs::read(report).unwrap());
        (output, requests, saved)
    }

    fn assert_pages(output: &Output, requests: &[Value], pages: usize, legacy: bool) {
        assert!(output.status.success(), "{}", stderr_str(output));
        let report = inspect_json_stdout(output);
        assert_eq!(
            report["schema"],
            if legacy {
                "fastmcp.cli.inspect/v1"
            } else {
                "fastmcp.cli.inspect/v2"
            },
        );
        assert_eq!(report["truncated"], pages < 3);
        assert_eq!(requests.len(), 1 + 4 * pages);
        assert_eq!(
            requests[0]["method"],
            if legacy {
                "initialize"
            } else {
                "server/discover"
            },
        );
        for (index, (method, field)) in [
            ("tools/list", "tools"),
            ("resources/list", "resources"),
            ("resources/templates/list", "resource_templates"),
            ("prompts/list", "prompts"),
        ]
        .into_iter()
        .enumerate()
        {
            let items = report[field].as_array().unwrap();
            assert_eq!(items.len(), pages, "{field}");
            for (page, item) in items.iter().enumerate() {
                assert_eq!(item["name"], format!("item-{page}"));
                let request = &requests[1 + index * pages + page];
                assert_eq!(request["method"], method);
                if page == 0 {
                    assert!(request["params"].get("cursor").is_none());
                } else {
                    assert_eq!(request["params"]["cursor"], "");
                }
                if !legacy {
                    assert_eq!(item["_meta"]["com.example/page"], page);
                    assert_eq!(item["_meta"]["com.example/label"], "公開 café");
                }
            }
        }
    }

    #[test]
    fn cli_inspect_pagination_stdio_follows_opaque_cursors_and_retains_metadata() {
        let (output, requests, _) = inspect("normal", false, false, Some("3"), false);
        assert_pages(&output, &requests, 3, false);
    }

    #[test]
    fn cli_inspect_pagination_http_follows_opaque_cursors_and_retains_metadata() {
        let (output, requests, _) = inspect("normal", true, false, Some("3"), false);
        assert_pages(&output, &requests, 3, false);
    }

    #[cfg(feature = "legacy-2024-11-05")]
    #[test]
    fn cli_inspect_pagination_legacy_stdio_retains_selected_era() {
        let (output, requests, _) = inspect("normal", false, true, Some("3"), false);
        assert_pages(&output, &requests, 3, true);
    }

    #[test]
    fn cli_inspect_pagination_default_and_explicit_limit_report_partial_catalogs() {
        for http in [false, true] {
            for (maximum, pages) in [(None, 1), (Some("2"), 2)] {
                let (output, requests, _) = inspect("normal", http, false, maximum, false);
                assert_pages(&output, &requests, pages, false);
            }
        }
    }

    #[test]
    fn cli_inspect_pagination_item_budget_is_shared_between_pages() {
        for http in [false, true] {
            let (output, requests, _) = inspect("item_limit", http, false, Some("3"), false);
            assert!(output.status.success(), "{}", stderr_str(&output));
            let report = inspect_json_stdout(&output);
            assert_eq!(report["tools"].as_array().unwrap().len(), 256);
            assert_eq!(report["tools"][255]["name"], "item-255");
            assert_eq!(report["truncated"], true);
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request["method"] == "tools/list")
                    .count(),
                2,
                "do not fetch a third tools page after the aggregate item limit",
            );
            assert_eq!(requests.len(), 1 + 2 + 3 * 3);
        }
    }

    #[test]
    fn cli_inspect_refuses_a_terminal_scope_change_before_publishing() {
        for (method, http) in [
            ("tools/list", false),
            ("resources/list", true),
            ("resources/templates/list", false),
            ("prompts/list", true),
        ] {
            let mode = format!("scope_{method}");
            let (output, requests, saved) = inspect(&mode, http, false, Some("3"), true);
            assert!(
                !output.status.success(),
                "{method} must reject the third page"
            );
            assert_eq!(saved.as_deref(), Some(SAVED_REPORT));
            let error = inspect_json_stdout(&output);
            assert_eq!(error["schema"], "fastmcp.cli.error/v2");
            assert!(error.get("tools").is_none());
            assert_eq!(requests.last().unwrap()["method"], method);
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request["method"] == method)
                    .count(),
                3
            );
        }
    }

    #[test]
    fn cli_inspect_pagination_later_error_emits_no_catalog_or_output_file_change() {
        for http in [false, true] {
            let (output, requests, saved) = inspect("invalid_second", http, false, Some("3"), true);
            assert!(!output.status.success());
            assert_eq!(saved.as_deref(), Some(SAVED_REPORT));
            let error = inspect_json_stdout(&output);
            assert_eq!(error["schema"], "fastmcp.cli.error/v2");
            assert_eq!(error["success"], false);
            for field in ["tools", "resources", "resource_templates", "prompts"] {
                assert!(error.get(field).is_none(), "no partial {field} on failure");
            }
            assert_eq!(
                requests
                    .iter()
                    .map(|request| request["method"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                ["server/discover", "tools/list", "tools/list"],
            );
            assert_eq!(requests[2]["params"]["cursor"], "");
        }
    }
}

#[cfg(unix)]
mod core_watch {
    use super::*;
    use serde_json::{Value, json};

    // Both transports deliberately stay open after their last notification.
    // The command must stop the actual subscription, rather than wait for EOF,
    // manufacture completion, or reconnect to make progress.
    const PEER: &str = r"
import http.server, json, os, pathlib, socket, sys, time
mode, log_path, transport, ready_path, resource_uri = sys.argv[1:]
subscription_key = 'io.modelcontextprotocol/subscriptionId'
canary = 'watch-peer-secret-\x1b[31m\nnext-line'

def log(value):
    with open(log_path, 'a', encoding='utf-8') as target:
        target.write(json.dumps(value, separators=(',', ':')) + '\n')

generation = 1
if transport == 'stdio' and pathlib.Path(log_path).exists():
    generation += sum(1 for line in pathlib.Path(log_path).read_text().splitlines()
                      if json.loads(line).get('kind') == 'started')
log({'kind': 'started', 'pid': os.getpid(), 'pgid': os.getpgrp(), 'generation': generation})

def discovery(request):
    return {'jsonrpc': '2.0', 'id': request['id'], 'result': {
        'resultType': 'complete', 'supportedVersions': ['2026-07-28'],
        'capabilities': {}, 'ttlMs': 0, 'cacheScope': 'private',
        '_meta': {'io.modelcontextprotocol/serverInfo': {
            'name': 'watch-peer', 'version': '1'}}}}

def legacy_initialize(request):
    return {'jsonrpc': '2.0', 'id': request['id'], 'result': {
        'protocolVersion': '2024-11-05',
        'capabilities': {
            'tools': {'listChanged': mode != 'legacy_missing_tools'},
            'resources': {'listChanged': True,
                          'subscribe': mode != 'legacy_missing_subscribe'},
            'prompts': {'listChanged': True}},
        'serverInfo': {'name': 'legacy-watch-peer', 'version': '1'}}}

def legacy_event(method, uri=None):
    params = {'_meta': {'watchCanary': canary}}
    if uri is not None:
        params['uri'] = uri
    return {'jsonrpc': '2.0', 'method': method, 'params': params}

def exit_after_committed_frames():
    parent = os.getpid()
    if os.fork() == 0:
        # Keep the pipe open until the direct child has exited. This makes
        # local process-exit evidence precede EOF; the live-EOF negative does
        # not use this witness. The holder stays in the same owned group.
        while os.getppid() == parent:
            time.sleep(0.001)
        time.sleep(0.025)
        os._exit(0)
    log({'kind': 'closed', 'pid': parent, 'generation': generation})
    os._exit(0)

def stream(request, attempt=1):
    request_id = request['id']
    accepted = request['params']['notifications']
    if mode in ['narrowed', 'wrong_filter']:
        accepted = {'toolsListChanged': True}
    elif mode == 'widened':
        accepted = dict(accepted)
        accepted['resourceSubscriptions'] = [resource_uri + '-foreign']
    wrong_ack = mode == 'foreign_ack' or (attempt > 1 and mode in [
        'recovery_wrong_ack', 'recovery_foreign_owner', 'restart_wrong_ack'])
    owner = request_id + 100 if wrong_ack else request_id
    acknowledgement = {'jsonrpc': '2.0',
        'method': 'notifications/subscriptions/acknowledged',
        'params': {'notifications': accepted, '_meta': {subscription_key: owner}}}
    def event(method, uri=None):
        meta = {subscription_key: request_id, 'watchCanary': canary}
        if mode == 'blocked':
            # Keep every _meta entry under MAX_METADATA_VALUE_BYTES (16 KiB)
            # while still exceeding a 64 KiB Unix pipe buffer (~192 KiB total).
            for pad_index in range(16):
                meta[f'watchPad{pad_index}'] = 'x' * 12288
        params = {'_meta': meta}
        if uri is not None:
            params['uri'] = uri
        return {'jsonrpc': '2.0', 'method': method, 'params': params}
    tool = event('notifications/tools/list_changed')
    if mode == 'before_ack':
        return [tool]
    frames = [acknowledgement]
    if mode.startswith('restart_'):
        if mode == 'restart_no_ack' and attempt > 1:
            return []
        if attempt == 1 or mode in ['restart_exhaust', 'restart_live_eof']:
            return frames + [tool]
        if mode in ['restart_wrong_ack', 'restart_silent', 'restart_deadline']:
            return frames
        return frames + [event('notifications/resources/updated', resource_uri)]
    if mode.startswith('recovery_'):
        if attempt == 1:
            return frames + [tool]
        if mode == 'recovery_no_ack':
            return []
        if mode in ['recovery_wrong_ack', 'recovery_silent']:
            return frames
        return frames + [event('notifications/resources/updated', resource_uri)]
    if mode in ['silent', 'disconnect', 'widened']:
        return frames
    if mode == 'wrong_filter':
        return frames + [event('notifications/prompts/list_changed')]
    if mode == 'wrong_resource':
        return frames + [event('notifications/resources/updated', resource_uri + '-foreign')]
    if mode == 'foreign_ack':
        return frames
    frames.append(tool)
    if mode == 'limit':
        return frames + [event('notifications/resources/list_changed')]
    if mode not in ['narrowed', 'blocked']:
        frames += [
            event('notifications/resources/list_changed'),
            event('notifications/prompts/list_changed'),
            event('notifications/resources/updated', resource_uri)]
    if mode in ['complete', 'narrowed']:
        frames.append({'jsonrpc': '2.0', 'id': request_id, 'result': {
            'resultType': 'complete', '_meta': {subscription_key: request_id}}})
    return frames

if transport == 'stdio':
    initialized = False
    for line in sys.stdin:
        request = json.loads(line)
        log({'kind': 'request', 'request': request, 'generation': generation})
        if request['method'] == 'server/discover':
            if mode.startswith('legacy_'):
                # Auto must retire this probe child and initialize a fresh
                # process; a discovery error never selects this connection.
                print(json.dumps({'jsonrpc': '2.0', 'id': request['id'],
                    'error': {'code': -32601, 'message': 'Method not found'}}),
                    flush=True)
            else:
                print(json.dumps(discovery(request)), flush=True)
        elif request['method'] == 'initialize' and mode.startswith('legacy_'):
            assert request['params']['protocolVersion'] == '2024-11-05'
            print(json.dumps(legacy_initialize(request)), flush=True)
        elif request['method'] == 'notifications/initialized' and mode.startswith('legacy_'):
            initialized = True
        elif request['method'] == 'resources/subscribe' and mode.startswith('legacy_'):
            assert initialized
            assert request['params']['uri'] == resource_uri
            if mode == 'legacy_success':
                # This valid notification precedes the subscription response.
                # The CLI must retain it, then report local readiness first.
                print(json.dumps(legacy_event('notifications/tools/list_changed')), flush=True)
            print(json.dumps({'jsonrpc': '2.0', 'id': request['id'], 'result': {}}), flush=True)
            if mode in ['legacy_fragmented', 'legacy_partial']:
                frame = json.dumps(legacy_event('notifications/resources/updated', resource_uri)) + '\n'
                middle = len(frame) // 2
                sys.stdout.write(frame[:middle])
                sys.stdout.flush()
                log({'kind': 'partial', 'generation': generation})
                if mode == 'legacy_fragmented':
                    # More than one native receive slice, without a frame
                    # deadline or a second reader discarding the prefix.
                    time.sleep(0.075)
                    sys.stdout.write(frame[middle:])
                    sys.stdout.flush()
            elif mode == 'legacy_success':
                for frame in [
                    legacy_event('notifications/prompts/list_changed'),
                    legacy_event('notifications/resources/list_changed'),
                    legacy_event('notifications/resources/updated', resource_uri + '-foreign'),
                    legacy_event('notifications/resources/updated', resource_uri),
                ]:
                    print(json.dumps(frame), flush=True)
        elif request['method'] == 'subscriptions/listen':
            for frame in stream(request, generation):
                print(json.dumps(frame), flush=True)
            if mode == 'restart_deadline' and generation > 1:
                # An incorrectly renewed four-second budget would admit this
                # second notification and falsely succeed at --max-events 2.
                time.sleep(3.0)
                print(json.dumps({'jsonrpc': '2.0',
                    'method': 'notifications/resources/updated',
                    'params': {'uri': resource_uri,
                        '_meta': {subscription_key: request['id']}}}), flush=True)
            if mode == 'restart_live_eof':
                os.close(1)
                time.sleep(8)
                break
            if mode.startswith('restart_') and (generation == 1 or mode in ['restart_exhaust', 'restart_no_ack']):
                if mode == 'restart_silent':
                    time.sleep(1.4)
                elif mode == 'restart_deadline':
                    time.sleep(1.5)
                exit_after_committed_frames()
            if mode == 'disconnect':
                break
        elif request['method'] != 'notifications/cancelled':
            raise RuntimeError('unexpected request')
    log({'kind': 'closed', 'pid': os.getpid(), 'generation': generation})
else:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args):
            pass
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            log({'kind': 'request', 'request': request,
                 'last_event_id': self.headers.get('Last-Event-ID')})
            if request['method'] == 'server/discover':
                body = json.dumps(discovery(request)).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            assert request['method'] == 'subscriptions/listen'
            self.server.listen_count += 1
            attempt = self.server.listen_count
            if mode == 'recovery_denied' and attempt > 1:
                self.send_response(403)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                self.close_connection = True
                log({'kind': 'closed', 'request_id': request['id']})
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            try:
                for frame in stream(request, attempt):
                    body = ('event: message\ndata: ' + json.dumps(frame) + '\n\n').encode()
                    self.wfile.write(('%X\r\n' % len(body)).encode() + body + b'\r\n')
                    self.wfile.flush()
                if mode in ['complete', 'narrowed', 'disconnect', 'recovery_no_ack'] or (mode.startswith('recovery_') and attempt == 1):
                    if mode == 'recovery_silent':
                        time.sleep(1.4)
                    self.wfile.write(b'0\r\n\r\n')
                    self.wfile.flush()
                else:
                    self.connection.settimeout(8)
                    assert self.connection.recv(1) == b'', 'watch opened another request on the stream'
                log({'kind': 'closed', 'request_id': request['id']})
            except (BrokenPipeError, ConnectionResetError):
                log({'kind': 'closed', 'request_id': request['id']})
            finally:
                self.close_connection = True
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.listen_count = 0
    pathlib.Path(ready_path).write_text('http://127.0.0.1:%d/mcp' % server.server_port)
    server.serve_forever()
";

    struct Peer {
        root: TestTempDir,
        script: PathBuf,
        log: PathBuf,
        mode: &'static str,
        uri: String,
        endpoint: Option<String>,
        #[allow(dead_code)]
        process: Option<ProcessGroupGuard>,
    }

    impl Peer {
        fn start(mode: &'static str, http: bool) -> Self {
            let root = TestTempDir::new("core-watch");
            let script = root.join("peer.py");
            let log = root.join("peer.jsonl");
            let ready = root.join("ready");
            // A caller-chosen URI with meaningful escaped bytes; neither the
            // command nor a fixture may normalize it into a different owner.
            let uri = format!(
                "test://catalog/{}?view=%2F",
                root.file_name().unwrap().to_str().unwrap(),
            );
            std::fs::write(&script, PEER).unwrap();
            let mut peer = Self {
                root,
                script,
                log,
                mode,
                uri,
                endpoint: None,
                process: None,
            };
            if http {
                let mut command = Command::new("python3");
                command
                    .arg("-u")
                    .arg(&peer.script)
                    .arg(mode)
                    .arg(&peer.log)
                    .arg("http")
                    .arg(&ready)
                    .arg(&peer.uri)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(std::fs::File::create(peer.root.join("peer.stderr")).unwrap());
                peer.process = Some(ProcessGroupGuard::spawn(&mut command));
                let started = Instant::now();
                loop {
                    if let Ok(endpoint) = std::fs::read_to_string(&ready)
                        && endpoint.starts_with("http://")
                    {
                        peer.endpoint = Some(endpoint);
                        break;
                    }
                    assert!(
                        started.elapsed() < Duration::from_secs(5),
                        "HTTP watch peer did not bind"
                    );
                    std::thread::sleep(PROCESS_POLL_INTERVAL);
                }
            }
            peer
        }

        fn command(&self, max_events: u64, timeout: u64, json: bool) -> Command {
            let mut command = Command::new(get_binary_path());
            command
                .arg("watch")
                .args(["--tools", "--resources", "--prompts", "--resource"])
                .arg(&self.uri)
                .arg("--max-events")
                .arg(max_events.to_string())
                .arg("--timeout")
                .arg(timeout.to_string())
                .env("FASTMCP_CHECK_FOR_UPDATES", "0");
            if json {
                command.arg("--json");
            }
            if let Some(endpoint) = &self.endpoint {
                command.arg("--http-url").arg(endpoint);
            } else {
                command.args(["--server", "python3"]);
                for argument in [
                    "-u",
                    self.script.to_str().unwrap(),
                    self.mode,
                    self.log.to_str().unwrap(),
                    "stdio",
                    "unused",
                    &self.uri,
                ] {
                    command.arg("--server-arg").arg(argument);
                }
            }
            command
        }

        fn legacy_command(
            &self,
            policy: &str,
            max_events: u64,
            timeout: u64,
            json: bool,
        ) -> Command {
            assert!(self.endpoint.is_none());
            let mut command = Command::new(get_binary_path());
            command
                .args(["watch", "--tools", "--resource"])
                .arg(&self.uri)
                .args(["--protocol-policy", policy, "--server", "python3"])
                .arg("--max-events")
                .arg(max_events.to_string())
                .arg("--timeout")
                .arg(timeout.to_string())
                .env("FASTMCP_CHECK_FOR_UPDATES", "0");
            if json {
                command.arg("--json");
            }
            for argument in [
                "-u",
                self.script.to_str().unwrap(),
                self.mode,
                self.log.to_str().unwrap(),
                "stdio",
                "unused",
                &self.uri,
            ] {
                command.arg("--server-arg").arg(argument);
            }
            command
        }

        fn records(&self) -> Vec<Value> {
            std::fs::read_to_string(&self.log)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn assert_closed(&self) {
            let started = Instant::now();
            loop {
                let records = self.records();
                let closed = if self.endpoint.is_some() {
                    let subscriptions = records
                        .iter()
                        .filter(|record| record["request"]["method"] == "subscriptions/listen")
                        .collect::<Vec<_>>();
                    !subscriptions.is_empty()
                        && subscriptions.iter().all(|subscription| {
                            records.iter().any(|record| {
                                record["kind"] == "closed"
                                    && record["request_id"] == subscription["request"]["id"]
                            })
                        })
                } else {
                    records.iter().any(|record| record["kind"] == "closed")
                };
                if closed {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(3),
                    "an owned subscription did not observe cancellation or connection close",
                );
                std::thread::sleep(PROCESS_POLL_INTERVAL);
            }
            if self.endpoint.is_none() {
                let pgid = u32::try_from(self.records()[0]["pgid"].as_u64().unwrap()).unwrap();
                assert!(
                    !process_group_has_live_member(pgid).unwrap(),
                    "watch left a live subprocess group",
                );
            }
        }

        fn requests(&self) -> Vec<Value> {
            self.records()
                .into_iter()
                .filter_map(|record| record.get("request").cloned())
                .collect()
        }

        fn assert_one_subscription(&self) {
            let requests = self.requests();
            let ordinary = requests
                .iter()
                .filter(|request| request.get("id").is_some())
                .collect::<Vec<_>>();
            assert_eq!(ordinary.len(), 2, "watch must not reconnect or retry");
            assert_eq!(ordinary[0]["method"], "server/discover");
            assert_eq!(ordinary[1]["method"], "subscriptions/listen");
            assert_eq!(
                ordinary[1]["params"]["notifications"],
                json!({
                    "toolsListChanged": true,
                    "resourcesListChanged": true,
                    "promptsListChanged": true,
                    "resourceSubscriptions": [self.uri],
                }),
            );
            for request in ordinary {
                assert_eq!(
                    request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                    "2026-07-28",
                );
            }
        }

        fn assert_stdio_generations_closed(&self, expected: usize) {
            assert!(self.endpoint.is_none());
            let started = Instant::now();
            loop {
                let processes = self
                    .records()
                    .into_iter()
                    .filter(|record| record["kind"] == "started")
                    .collect::<Vec<_>>();
                assert!(
                    processes.len() <= expected,
                    "watch exceeded its subprocess budget"
                );
                if processes.len() == expected
                    && processes.iter().all(|process| {
                        let pgid = u32::try_from(process["pgid"].as_u64().unwrap()).unwrap();
                        !process_group_has_live_member(pgid).unwrap()
                    })
                {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(3),
                    "watch did not close every owned subprocess generation"
                );
                std::thread::sleep(PROCESS_POLL_INTERVAL);
            }
        }
    }

    fn output(peer: &Peer, max_events: u64, timeout: u64, json: bool) -> Output {
        run_with_deadline(
            peer.command(max_events, timeout, json),
            Duration::from_secs(12),
        )
        .unwrap_or_else(|error| panic!("watch exceeded its outer test deadline: {error:?}"))
    }

    fn reconnecting_output(peer: &Peer, attempts: u32, max_events: u64, timeout: u64) -> Output {
        let mut command = peer.command(max_events, timeout, true);
        command
            .arg("--reconnect-attempts")
            .arg(attempts.to_string());
        run_with_deadline(command, Duration::from_secs(12)).unwrap_or_else(|error| {
            panic!("recovering watch exceeded its outer deadline: {error:?}")
        })
    }

    fn restarting_output(peer: &Peer, attempts: u32, max_events: u64, timeout: u64) -> Output {
        let mut command = peer.command(max_events, timeout, true);
        command.arg("--restart-attempts").arg(attempts.to_string());
        run_with_deadline(command, Duration::from_secs(12)).unwrap_or_else(|error| {
            panic!("supervised watch exceeded its outer deadline: {error:?}")
        })
    }

    fn stdio_subscriptions(peer: &Peer, expected: usize) -> Vec<Value> {
        assert!(peer.endpoint.is_none());
        let requests = peer.requests();
        let discoveries = requests
            .iter()
            .filter(|request| request["method"] == "server/discover")
            .count();
        assert_eq!(
            discoveries, expected,
            "every process must negotiate a fresh connection"
        );
        let subscriptions = requests
            .iter()
            .filter(|request| request["method"] == "subscriptions/listen")
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(subscriptions.len(), expected);
        for request in &subscriptions {
            assert_eq!(
                request["params"], subscriptions[0]["params"],
                "process replacement must retain the requested filters and metadata"
            );
        }
        let ordinary = requests
            .iter()
            .filter(|request| request.get("id").is_some())
            .collect::<Vec<_>>();
        assert_eq!(
            ordinary.len(),
            expected * 2,
            "recovery must not replay an application request"
        );
        for (index, request) in ordinary.iter().enumerate() {
            assert!(
                ordinary[..index]
                    .iter()
                    .all(|previous| previous["id"] != request["id"]),
                "discovery and listeners must use fresh IDs across process generations"
            );
        }
        subscriptions
    }

    fn subscriptions(peer: &Peer, expected: usize) -> Vec<Value> {
        let requests = peer.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request["method"] == "server/discover")
                .count(),
            1,
            "recovery must preserve the already negotiated connection",
        );
        let subscriptions = requests
            .into_iter()
            .filter(|request| request["method"] == "subscriptions/listen")
            .collect::<Vec<_>>();
        assert_eq!(
            subscriptions.len(),
            expected,
            "exact bounded listen attempt count"
        );
        for (index, request) in subscriptions.iter().enumerate() {
            assert_eq!(
                request["params"], subscriptions[0]["params"],
                "original filters and metadata stay bound"
            );
            assert!(
                subscriptions[..index]
                    .iter()
                    .all(|previous| previous["id"] != request["id"]),
                "each replacement must have a fresh request ID"
            );
        }
        assert!(
            peer.records()
                .iter()
                .filter(|record| record["kind"] == "request")
                .all(|record| record["last_event_id"].is_null()),
            "modern recovery must not request SSE replay"
        );
        subscriptions
    }

    fn records(output: &Output) -> Vec<Value> {
        String::from_utf8(output.stdout.clone())
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str(line).expect("one complete JSON value per output line")
            })
            .collect()
    }

    #[cfg(feature = "legacy-2024-11-05")]
    fn assert_legacy_stdio_lifecycle(peer: &Peer, policy: &str, subscribed: bool) {
        let requests = peer.requests();
        let mut expected = Vec::new();
        if policy == "auto" {
            expected.push("server/discover");
        }
        expected.extend(["initialize", "notifications/initialized"]);
        if subscribed {
            expected.push("resources/subscribe");
        }
        assert_eq!(
            requests
                .iter()
                .map(|request| request["method"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected,
            "legacy observation must not invent a modern listen, ping, retry or cancellation",
        );
        let initialization = requests
            .iter()
            .find(|request| request["method"] == "initialize")
            .unwrap();
        assert_eq!(initialization["params"]["protocolVersion"], "2024-11-05");
        if subscribed {
            let subscription = requests.last().unwrap();
            assert_eq!(subscription["params"]["uri"], peer.uri);
            assert!(
                subscription["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]
                    .is_null(),
                "exact-2024 resource control must not carry modern protocol metadata",
            );
        }
        let records = peer.records();
        let processes = records
            .iter()
            .filter(|record| record["kind"] == "started")
            .collect::<Vec<_>>();
        let generations = if policy == "auto" { 2 } else { 1 };
        assert_eq!(processes.len(), generations);
        if policy == "auto" {
            assert_ne!(processes[0]["pid"], processes[1]["pid"]);
            assert_ne!(processes[0]["pgid"], processes[1]["pgid"]);
            let first_methods = records
                .iter()
                .filter(|record| record["kind"] == "request" && record["generation"] == 1)
                .map(|record| record["request"]["method"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(first_methods, ["server/discover"]);
            assert_eq!(
                records
                    .iter()
                    .find(|record| record["kind"] == "request" && record["generation"] == 2)
                    .unwrap()["request"]["method"],
                "initialize",
                "Auto fallback must initialize a fresh child, not reuse the failed probe",
            );
        }
        peer.assert_stdio_generations_closed(generations);
    }

    #[cfg(feature = "legacy-2024-11-05")]
    #[test]
    fn cli_core_watch_legacy_stdio_filters_notifications_after_local_readiness() {
        for policy in ["legacy-only", "auto"] {
            let peer = Peer::start("legacy_success", false);
            let output = run_with_deadline(
                peer.legacy_command(policy, 2, 5, true),
                Duration::from_secs(12),
            )
            .expect("legacy observation and owned subprocess cleanup stay bounded");
            assert!(output.status.success(), "{}", stderr_str(&output));
            let records = records(&output);
            assert_eq!(
                records
                    .iter()
                    .map(|record| record["event"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                ["ready", "notification", "notification", "ended"],
            );
            for record in &records {
                assert_eq!(record["schema"], "fastmcp.cli.watch/v1");
                assert_eq!(record["protocolVersion"], "2024-11-05");
            }
            assert_eq!(
                records[0]["data"],
                json!({
                    "source": "local",
                    "notifications": {
                        "toolsListChanged": true,
                        "resourceSubscriptions": [peer.uri],
                    },
                }),
            );
            assert_eq!(
                records[1]["data"]["method"], "notifications/tools/list_changed",
                "a notification queued before the subscribe reply must survive readiness",
            );
            assert_eq!(
                records[2]["data"]["method"],
                "notifications/resources/updated"
            );
            assert_eq!(records[2]["data"]["params"]["uri"], peer.uri);
            assert_eq!(
                records[2]["data"]["params"]["_meta"]["watchCanary"],
                "watch-peer-secret-\u{1b}[31m\nnext-line",
            );
            assert_eq!(
                records[3]["data"],
                json!({"reason": "max_events", "events": 2})
            );
            assert_legacy_stdio_lifecycle(&peer, policy, true);
        }
    }

    #[cfg(feature = "legacy-2024-11-05")]
    #[test]
    fn cli_core_watch_legacy_stdio_missing_capability_refuses_before_subscribe() {
        for mode in ["legacy_missing_tools", "legacy_missing_subscribe"] {
            let peer = Peer::start(mode, false);
            let output = run_with_deadline(
                peer.legacy_command("legacy-only", 2, 5, true),
                Duration::from_secs(12),
            )
            .expect("capability refusal must still settle its owned child");
            assert!(
                !output.status.success(),
                "{mode} must refuse the complete selection"
            );
            assert!(
                output.stdout.is_empty(),
                "no local readiness before capability admission"
            );
            assert!(
                stderr_str(&output).contains("capabilit"),
                "{}",
                stderr_str(&output)
            );
            assert!(!stderr_str(&output).contains("watch-peer-secret"));
            assert_legacy_stdio_lifecycle(&peer, "legacy-only", false);
        }
    }

    #[test]
    fn cli_core_watch_modern_only_does_not_downgrade_to_legacy_stdio() {
        let peer = Peer::start("legacy_success", false);
        let output = run_with_deadline(
            peer.legacy_command("modern-only", 2, 5, true),
            Duration::from_secs(12),
        )
        .expect("a rejected modern probe must still settle its owned child");
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(
            peer.requests()
                .iter()
                .map(|request| request["method"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["server/discover"],
        );
        peer.assert_stdio_generations_closed(1);
    }

    #[cfg(feature = "legacy-2024-11-05")]
    #[test]
    fn cli_core_watch_legacy_stdio_preserves_partial_frames_and_bounds_truncation() {
        for mode in ["legacy_fragmented", "legacy_partial"] {
            let peer = Peer::start(mode, false);
            let fragmented = mode == "legacy_fragmented";
            let started = Instant::now();
            let output = run_with_deadline(
                peer.legacy_command("legacy-only", 1, if fragmented { 5 } else { 1 }, true),
                Duration::from_secs(12),
            )
            .expect("partial ingress must not strand the owned child");
            assert_eq!(
                output.status.success(),
                fragmented,
                "{}",
                stderr_str(&output)
            );
            let records = records(&output);
            assert_eq!(records[0]["event"], "ready");
            if fragmented {
                assert_eq!(records.len(), 3);
                assert_eq!(records[1]["event"], "notification");
                assert_eq!(
                    records[1]["data"]["method"],
                    "notifications/resources/updated"
                );
                assert_eq!(records[1]["data"]["params"]["uri"], peer.uri);
                assert_eq!(
                    records[2]["data"],
                    json!({"reason": "max_events", "events": 1})
                );
            } else {
                assert_eq!(
                    records.len(),
                    1,
                    "an unfinished frame is never an event or completion"
                );
                assert!(
                    stderr_str(&output).contains("--timeout"),
                    "{}",
                    stderr_str(&output)
                );
                assert!(!stdout_str(&output).contains("watch-peer-secret"));
                assert!(started.elapsed() < Duration::from_secs(8));
            }
            assert!(
                peer.records()
                    .iter()
                    .any(|record| record["kind"] == "partial")
            );
            assert_legacy_stdio_lifecycle(&peer, "legacy-only", true);
        }
    }

    #[cfg(feature = "legacy-2024-11-05")]
    #[test]
    fn cli_core_watch_legacy_stdio_sigterm_settles_partial_ingress_and_owned_child() {
        let peer = Peer::start("legacy_partial", false);
        let stdout = peer.root.join("legacy-watch.stdout");
        let stderr = peer.root.join("legacy-watch.stderr");
        let mut command = peer.legacy_command("legacy-only", 2, 15, true);
        command
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap());
        let mut process = ProcessGroupGuard::spawn(&mut command);
        let started = Instant::now();
        loop {
            let ready = std::fs::read_to_string(&stdout)
                .unwrap_or_default()
                .contains("\"event\":\"ready\"");
            let partial = std::fs::read_to_string(&peer.log)
                .unwrap_or_default()
                .contains("\"kind\":\"partial\"");
            if ready && partial {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "legacy watch never became ready"
            );
            std::thread::sleep(PROCESS_POLL_INTERVAL);
        }
        let pid = process.child_mut().id().to_string();
        assert!(
            Command::new("/bin/kill")
                .args(["-TERM", "--", &pid])
                .status()
                .unwrap()
                .success(),
        );
        let status = process
            .wait_until(Duration::from_secs(8))
            .expect("legacy signal cleanup must stay bounded despite an incomplete frame");
        assert!(!status.success());
        let stdout = std::fs::read_to_string(stdout).unwrap();
        assert_eq!(stdout.lines().count(), 1);
        assert!(stdout.contains("\"event\":\"ready\""));
        assert!(!stdout.contains("\"event\":\"ended\""));
        assert!(
            !std::fs::read_to_string(stderr)
                .unwrap()
                .contains("watch-peer-secret")
        );
        assert_legacy_stdio_lifecycle(&peer, "legacy-only", true);
    }

    #[cfg(not(feature = "legacy-2024-11-05"))]
    #[test]
    fn cli_core_watch_legacy_stdio_without_feature_refuses_before_spawn() {
        for policy in ["auto", "legacy-only"] {
            let peer = Peer::start("legacy_success", false);
            let output = run_with_deadline(
                peer.legacy_command(policy, 2, 2, true),
                Duration::from_secs(5),
            )
            .expect("unavailable policy must fail before a child exists");
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(
                stderr_str(&output).contains("FeatureUnavailable"),
                "{}",
                stderr_str(&output)
            );
            assert!(stderr_str(&output).contains("legacy-2024-11-05"));
            assert!(
                !peer.log.exists(),
                "feature-disabled legacy watch spawned a child"
            );
        }
    }

    #[test]
    fn cli_core_watch_streams_all_categories_and_preserves_exact_resource_bytes() {
        for http in [false, true] {
            let peer = Peer::start("complete", http);
            let output = output(&peer, 10, 5, true);
            assert!(output.status.success(), "{}", stderr_str(&output));
            let records = records(&output);
            assert_eq!(records.len(), 6);
            for record in &records {
                assert_eq!(record["schema"], "fastmcp.cli.watch/v1");
                assert_eq!(record["protocolVersion"], "2026-07-28");
            }
            assert_eq!(records[0]["event"], "acknowledged");
            assert_eq!(
                records[0]["data"]["notifications"]["resourceSubscriptions"],
                json!([peer.uri])
            );
            let methods = records[1..5]
                .iter()
                .map(|record| record["data"]["method"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                methods,
                [
                    "notifications/tools/list_changed",
                    "notifications/resources/list_changed",
                    "notifications/prompts/list_changed",
                    "notifications/resources/updated",
                ]
            );
            assert_eq!(records[4]["data"]["params"]["uri"], peer.uri);
            assert_eq!(
                records[4]["data"]["params"]["_meta"]["watchCanary"],
                "watch-peer-secret-\u{1b}[31m\nnext-line"
            );
            assert_eq!(
                records[5]["data"],
                json!({"reason": "complete", "events": 4})
            );
            peer.assert_closed();
            peer.assert_one_subscription();
        }
    }

    #[test]
    fn cli_core_watch_event_limit_counts_notifications_and_closes_live_stream() {
        for http in [false, true] {
            let peer = Peer::start("limit", http);
            let output = output(&peer, 2, 5, true);
            assert!(output.status.success(), "{}", stderr_str(&output));
            let records = records(&output);
            assert_eq!(
                records
                    .iter()
                    .map(|record| record["event"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                ["acknowledged", "notification", "notification", "ended"]
            );
            assert_eq!(
                records[3]["data"],
                json!({"reason": "max_events", "events": 2})
            );
            peer.assert_closed();
            peer.assert_one_subscription();
            if !http {
                let requests = peer.requests();
                let cancellations = requests
                    .iter()
                    .filter(|request| request["method"] == "notifications/cancelled")
                    .collect::<Vec<_>>();
                assert_eq!(cancellations.len(), 1);
                assert_eq!(cancellations[0]["params"]["requestId"], 2);
            }
        }
    }

    #[test]
    fn cli_core_watch_reports_narrowed_acknowledgement_without_fabricating_categories() {
        for http in [false, true] {
            let peer = Peer::start("narrowed", http);
            let output = output(&peer, 10, 5, true);
            assert!(output.status.success(), "{}", stderr_str(&output));
            let records = records(&output);
            assert_eq!(records.len(), 3);
            assert_eq!(
                records[0]["data"]["notifications"],
                json!({"toolsListChanged": true})
            );
            assert_eq!(
                records[1]["data"]["method"],
                "notifications/tools/list_changed"
            );
            assert_eq!(
                records[2]["data"],
                json!({"reason": "complete", "events": 1})
            );
            peer.assert_closed();
            peer.assert_one_subscription();
        }
    }

    #[test]
    fn cli_core_watch_http_recovers_with_visible_gap_and_cumulative_event_limit() {
        let peer = Peer::start("recovery_success", true);
        let output = reconnecting_output(&peer, 2, 2, 5);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let records = records(&output);
        assert_eq!(
            records
                .iter()
                .map(|record| record["event"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "acknowledged",
                "notification",
                "observation-gap",
                "recovered",
                "notification",
                "ended"
            ]
        );
        let subscriptions = subscriptions(&peer, 2);
        assert_eq!(
            records[2]["data"]["previousRequestId"],
            subscriptions[0]["id"]
        );
        assert_eq!(records[2]["data"]["reconnectionAttempt"], 1);
        assert_eq!(
            records[3]["data"]["previousRequestId"],
            subscriptions[0]["id"]
        );
        assert_eq!(records[3]["data"]["requestId"], subscriptions[1]["id"]);
        assert_eq!(records[3]["data"]["reconnectionAttempt"], 1);
        assert_eq!(
            records[3]["data"]["notifications"],
            subscriptions[1]["params"]["notifications"]
        );
        assert_eq!(records[3]["data"]["resyncRequired"], true);
        assert_eq!(records[4]["data"]["params"]["uri"], peer.uri);
        assert_eq!(
            records[5]["data"],
            json!({"reason": "max_events", "events": 2})
        );
        peer.assert_closed();
    }

    #[test]
    fn watch_help_example_rejects_foreign_replacement_ack() {
        let help = run_cli(&["watch", "--help"]);
        assert!(help.status.success(), "{}", stderr_str(&help));
        let text = stdout_str(&help);
        let (_, example) = text.rsplit_once("fastmcp watch ").expect("watch example");
        let arguments: Vec<_> = example.split_whitespace().collect();
        // Only substitute the example endpoint and the peer's selected resource.
        // Keep the second notification even when only the ACK owner changes.
        assert_eq!(
            arguments,
            [
                "--http-url",
                "https://mcp.example/mcp",
                "--tools",
                "--resource",
                "file:///notes.md",
                "--reconnect-attempts",
                "2",
                "--max-events",
                "2",
                "--json",
            ]
        );
        for (mode, accepted) in [
            ("recovery_success", true),
            ("recovery_foreign_owner", false),
        ] {
            let peer = Peer::start(mode, true);
            let mut command = Command::new(get_binary_path());
            command.arg("watch").env("FASTMCP_CHECK_FOR_UPDATES", "0");
            for arg in &arguments {
                command.arg(match *arg {
                    "https://mcp.example/mcp" => peer.endpoint.as_deref().unwrap(),
                    "file:///notes.md" => peer.uri.as_str(),
                    other => other,
                });
            }
            let output =
                run_with_deadline(command, Duration::from_secs(12)).expect("bounded watch example");
            assert_eq!(
                output.status.success(),
                accepted,
                "{mode}: {}",
                stderr_str(&output)
            );
            let observed = records(&output);
            let events: Vec<_> = observed
                .iter()
                .map(|record| record["event"].as_str().unwrap())
                .collect();
            let requests = subscriptions(&peer, 2);
            assert_eq!(observed[2]["data"]["previousRequestId"], requests[0]["id"]);
            if accepted {
                assert_eq!(
                    events,
                    [
                        "acknowledged",
                        "notification",
                        "observation-gap",
                        "recovered",
                        "notification",
                        "ended"
                    ]
                );
                assert_eq!(observed[3]["data"]["requestId"], requests[1]["id"]);
                assert_eq!(observed[3]["data"]["resyncRequired"], true);
                assert_eq!(observed[4]["data"]["params"]["uri"], peer.uri);
            } else {
                assert_eq!(events, ["acknowledged", "notification", "observation-gap"]);
            }
            assert!(!stderr_str(&output).contains("watch-peer-secret"));
            peer.assert_closed();
        }
    }

    #[test]
    fn cli_core_watch_stdio_restart_preserves_filters_ids_and_cumulative_event_limit() {
        let peer = Peer::start("restart_success", false);
        let output = restarting_output(&peer, 2, 2, 8);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let records = records(&output);
        assert_eq!(
            records
                .iter()
                .map(|record| record["event"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "acknowledged",
                "notification",
                "observation-gap",
                "recovered",
                "notification",
                "ended"
            ]
        );
        let subscriptions = stdio_subscriptions(&peer, 2);
        assert_eq!(
            records[2]["data"]["previousRequestId"],
            subscriptions[0]["id"]
        );
        assert_eq!(records[2]["data"]["previousGeneration"], 1);
        assert_eq!(records[2]["data"]["restartAttempt"], 1);
        assert_eq!(records[2]["data"]["resyncRequired"], true);
        assert_eq!(
            records[3]["data"]["previousRequestId"],
            subscriptions[0]["id"]
        );
        assert_eq!(records[3]["data"]["requestId"], subscriptions[1]["id"]);
        assert_eq!(records[3]["data"]["previousGeneration"], 1);
        assert_eq!(records[3]["data"]["generation"], 2);
        assert_eq!(records[3]["data"]["restartAttempt"], 1);
        assert_eq!(records[3]["data"]["recoveryAttempts"], 1);
        assert_eq!(
            records[3]["data"]["notifications"],
            subscriptions[1]["params"]["notifications"]
        );
        assert_eq!(records[3]["data"]["resyncRequired"], true);
        assert_eq!(records[4]["data"]["params"]["uri"], peer.uri);
        assert_eq!(
            records[5]["data"],
            json!({"reason": "max_events", "events": 2})
        );
        peer.assert_stdio_generations_closed(2);
    }

    #[test]
    fn cli_core_watch_stdio_restart_is_opt_in_and_never_reopens_completed_observation() {
        let interrupted = Peer::start("restart_success", false);
        let output = output(&interrupted, 2, 5, true);
        assert!(!output.status.success());
        assert_eq!(
            records(&output)
                .iter()
                .map(|record| record["event"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["acknowledged", "notification"]
        );
        stdio_subscriptions(&interrupted, 1);
        interrupted.assert_stdio_generations_closed(1);

        let completed = Peer::start("complete", false);
        let output = restarting_output(&completed, 2, 10, 5);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(records(&output).iter().all(|record| !matches!(
            record["event"].as_str(),
            Some("observation-gap" | "recovered")
        )));
        stdio_subscriptions(&completed, 1);
        completed.assert_stdio_generations_closed(1);
    }

    #[test]
    fn cli_core_watch_stdio_restart_refuses_protocol_errors_and_eof_from_a_live_process() {
        for mode in [
            "foreign_ack",
            "widened",
            "before_ack",
            "wrong_filter",
            "wrong_resource",
            "restart_live_eof",
            "restart_wrong_ack",
        ] {
            let peer = Peer::start(mode, false);
            let output = restarting_output(&peer, 3, 10, 5);
            assert!(!output.status.success(), "{mode} must stop the observation");
            assert!(
                records(&output)
                    .iter()
                    .all(|record| !matches!(record["event"].as_str(), Some("recovered" | "ended"))),
                "{mode} must not claim a recovered observation"
            );
            let generations = if mode == "restart_wrong_ack" { 2 } else { 1 };
            stdio_subscriptions(&peer, generations);
            peer.assert_stdio_generations_closed(generations);
            assert!(!stderr_str(&output).contains("watch-peer-secret"));
        }
    }

    #[test]
    fn cli_core_watch_stdio_restart_exhaustion_and_original_timeout_are_terminal() {
        for mode in ["restart_exhaust", "restart_no_ack"] {
            let peer = Peer::start(mode, false);
            let output = restarting_output(&peer, 2, 10, 8);
            assert!(
                !output.status.success(),
                "{mode} must exhaust the finite restart budget"
            );
            let records = records(&output);
            assert!(records.iter().all(|record| record["event"] != "ended"));
            assert_eq!(
                records
                    .iter()
                    .filter(|record| record["event"] == "recovered")
                    .count(),
                if mode == "restart_exhaust" { 2 } else { 0 }
            );
            stdio_subscriptions(&peer, 3);
            peer.assert_stdio_generations_closed(3);
        }

        let silent = Peer::start("restart_deadline", false);
        let started = Instant::now();
        let output = restarting_output(&silent, 8, 2, 4);
        assert!(!output.status.success());
        assert!(
            stderr_str(&output).contains("--timeout"),
            "{}",
            stderr_str(&output)
        );
        assert!(
            records(&output)
                .iter()
                .all(|record| record["event"] != "ended")
        );
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "watch timeout and owned child cleanup must stay bounded"
        );
        stdio_subscriptions(&silent, 2);
        silent.assert_stdio_generations_closed(2);
    }

    #[test]
    fn cli_core_watch_http_recovery_is_explicit_and_does_not_reopen_completed_streams() {
        let interrupted = Peer::start("recovery_success", true);
        let output = output(&interrupted, 2, 5, true);
        assert!(!output.status.success());
        assert_eq!(
            records(&output)
                .iter()
                .map(|record| record["event"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["acknowledged", "notification"]
        );
        subscriptions(&interrupted, 1);
        interrupted.assert_closed();

        let completed = Peer::start("complete", true);
        let output = reconnecting_output(&completed, 2, 10, 5);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(records(&output).iter().all(|record| !matches!(
            record["event"].as_str(),
            Some("observation-gap" | "recovered")
        )));
        subscriptions(&completed, 1);
        completed.assert_closed();
    }

    #[test]
    fn cli_core_watch_http_recovery_never_retries_invalid_records_or_authorization_denials() {
        for mode in [
            "foreign_ack",
            "widened",
            "before_ack",
            "wrong_filter",
            "wrong_resource",
            "recovery_wrong_ack",
            "recovery_no_ack",
            "recovery_denied",
        ] {
            let peer = Peer::start(mode, true);
            let output = reconnecting_output(&peer, 3, 10, 5);
            assert!(!output.status.success(), "{mode} must stop the watch");
            let records = records(&output);
            assert!(
                records
                    .iter()
                    .all(|record| !matches!(record["event"].as_str(), Some("recovered" | "ended"))),
                "{mode} must not claim recovery or complete observation"
            );
            subscriptions(&peer, if mode.starts_with("recovery_") { 2 } else { 1 });
            assert!(!stderr_str(&output).contains("watch-peer-secret"));
            peer.assert_closed();
        }
    }

    #[test]
    fn cli_core_watch_http_recovery_exhaustion_and_original_timeout_are_terminal() {
        let disconnected = Peer::start("disconnect", true);
        let output = reconnecting_output(&disconnected, 2, 10, 5);
        assert!(!output.status.success());
        assert_eq!(
            records(&output)
                .iter()
                .filter(|record| record["event"] == "recovered")
                .count(),
            2
        );
        assert!(
            records(&output)
                .iter()
                .all(|record| record["event"] != "ended")
        );
        subscriptions(&disconnected, 3);
        disconnected.assert_closed();

        let silent = Peer::start("recovery_silent", true);
        let started = Instant::now();
        let output = reconnecting_output(&silent, 8, 10, 2);
        assert!(!output.status.success());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "recovery must retain the original deadline after a delayed interruption"
        );
        assert!(
            records(&output)
                .iter()
                .all(|record| record["event"] != "ended")
        );
        assert!(
            stderr_str(&output).contains("--timeout"),
            "{}",
            stderr_str(&output)
        );
        subscriptions(&silent, 2);
        silent.assert_closed();
    }

    #[test]
    fn cli_core_watch_refuses_foreign_unacknowledged_and_widened_frames_without_reconnect() {
        for http in [false, true] {
            for mode in [
                "foreign_ack",
                "widened",
                "before_ack",
                "wrong_filter",
                "wrong_resource",
                "disconnect",
            ] {
                let peer = Peer::start(mode, http);
                let output = output(&peer, 10, 2, true);
                assert!(
                    !output.status.success(),
                    "{mode} must not become successful completion"
                );
                let records = records(&output);
                assert!(
                    records
                        .iter()
                        .all(|record| record["event"] == "acknowledged"),
                    "{mode} leaked an unowned notification or fabricated completion"
                );
                assert!(!stdout_str(&output).contains("watch-peer-secret"));
                assert!(!stderr_str(&output).contains("watch-peer-secret"));
                if matches!(mode, "foreign_ack" | "widened" | "before_ack") {
                    assert!(
                        records.is_empty(),
                        "{mode} was not an owned acknowledgement"
                    );
                }
                if !http
                    && matches!(
                        mode,
                        "before_ack" | "widened" | "wrong_filter" | "wrong_resource"
                    )
                {
                    // Protocol violations terminate the stdio process group
                    // immediately without waiting for a post-EOF grace exit.
                    peer.assert_stdio_generations_closed(1);
                } else {
                    peer.assert_closed();
                }
                peer.assert_one_subscription();
            }
        }
    }

    #[test]
    fn cli_core_watch_times_out_a_silent_acknowledged_stream_and_still_closes() {
        for http in [false, true] {
            let peer = Peer::start("silent", http);
            let started = Instant::now();
            let output = output(&peer, 10, 1, true);
            assert!(!output.status.success());
            assert!(started.elapsed() < Duration::from_secs(8));
            let records = records(&output);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["event"], "acknowledged");
            assert!(stderr_str(&output).contains("--timeout"));
            peer.assert_closed();
            peer.assert_one_subscription();
        }
    }

    #[test]
    fn cli_core_watch_human_output_cannot_inject_terminal_controls() {
        let peer = Peer::start("complete", false);
        let output = output(&peer, 10, 5, false);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let stdout = stdout_str(&output);
        assert_eq!(stdout.lines().count(), 6);
        assert!(!stdout.contains('\u{1b}'));
        assert!(stdout.contains("acknowledged (MCP 2026-07-28)"));
        assert!(stdout.contains("notifications/resources/updated"));
        assert!(stdout.contains("ended (MCP 2026-07-28)"));
        peer.assert_closed();
    }

    #[test]
    fn cli_core_watch_sigterm_settles_an_open_subscription_without_claiming_completion() {
        for (mode, restart, awaited_event, expected_records) in [
            ("silent", false, "acknowledged", 1),
            ("restart_silent", true, "recovered", 4),
        ] {
            let peer = Peer::start(mode, false);
            let stdout = peer.root.join("watch.stdout");
            let stderr = peer.root.join("watch.stderr");
            let mut command = peer.command(10, 15, true);
            if restart {
                command.args(["--restart-attempts", "2"]);
            }
            command
                .stdout(std::fs::File::create(&stdout).unwrap())
                .stderr(std::fs::File::create(&stderr).unwrap());
            let mut process = ProcessGroupGuard::spawn(&mut command);
            let started = Instant::now();
            let marker = format!("\"event\":\"{awaited_event}\"");
            loop {
                if std::fs::read_to_string(&stdout)
                    .unwrap_or_default()
                    .contains(&marker)
                {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "watch did not reach {awaited_event}"
                );
                std::thread::sleep(PROCESS_POLL_INTERVAL);
            }
            let pid = process.child_mut().id().to_string();
            assert!(
                Command::new("/bin/kill")
                    .args(["-TERM", "--", &pid])
                    .status()
                    .unwrap()
                    .success()
            );
            let status = process
                .wait_until(Duration::from_secs(8))
                .expect("signal cleanup must be bounded");
            assert!(!status.success());
            let stdout = std::fs::read_to_string(stdout).unwrap();
            assert_eq!(stdout.lines().count(), expected_records);
            assert!(!stdout.contains("\"event\":\"ended\""));
            let generations = if restart { 2 } else { 1 };
            stdio_subscriptions(&peer, generations);
            peer.assert_stdio_generations_closed(generations);
        }
    }

    #[test]
    fn cli_core_watch_full_stdout_pipe_settles_and_reaps_its_subscription() {
        let peer = Peer::start("blocked", false);
        let stderr = peer.root.join("blocked.stderr");
        let mut command = peer.command(10, 5, true);
        command
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&stderr).unwrap());
        let mut process = ProcessGroupGuard::spawn(&mut command);
        // Retain the reader without draining it: one admitted event exceeds
        // pipe capacity, so a blocking stdout fallback would hang here.
        let _unread_stdout = process.child_mut().stdout.take().unwrap();
        let started = Instant::now();
        let status = process
            .wait_until(Duration::from_secs(8))
            .expect("a full stdout pipe must not strand the owned server");
        assert!(!status.success());
        assert!(started.elapsed() < Duration::from_secs(7));
        assert!(
            std::fs::read_to_string(stderr)
                .unwrap()
                .contains("bounded settlement")
        );
        peer.assert_closed();
        peer.assert_one_subscription();
    }

    #[test]
    fn cli_core_watch_invalid_inputs_refuse_before_process_or_network_contact() {
        let root = TestTempDir::new("watch-no-contact");
        let marker = root.join("spawned");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        for arguments in [
            vec![],
            vec![
                "--tools",
                "--protocol-policy",
                "auto",
                "--restart-attempts",
                "1",
            ],
            vec![
                "--tools",
                "--protocol-policy",
                "legacy-only",
                "--restart-attempts",
                "1",
            ],
            vec!["--resource", "relative/path"],
            vec!["--tools", "--max-events", "0"],
            vec!["--tools", "--timeout", "0"],
            vec!["--tools", "--reconnect-attempts", "9"],
            vec!["--tools", "--restart-attempts", "9"],
        ] {
            let mut command = Command::new(get_binary_path());
            command
                .arg("watch")
                .args(["--server", "/bin/sh", "--server-arg=-c", "--server-arg"])
                .arg("printf spawned > \"$1\"")
                .args(["--server-arg=watch", "--server-arg"])
                .arg(&marker)
                .args(&arguments);
            let output = run_with_deadline(command, Duration::from_secs(5)).unwrap();
            assert!(!output.status.success());
            assert!(!marker.exists(), "invalid watch options spawned a process");

            let mut command = Command::new(get_binary_path());
            command
                .arg("watch")
                .arg("--http-url")
                .arg(&endpoint)
                .args(&arguments);
            let output = run_with_deadline(command, Duration::from_secs(5)).unwrap();
            assert!(!output.status.success());
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }

        // HTTP still has only the modern subscription path. Stdio now admits
        // both eras, but legacy/Auto restart remains an explicit unsupported
        // combination tested above before process creation.
        for policy in ["auto", "legacy-only"] {
            let mut command = Command::new(get_binary_path());
            command.arg("watch").arg("--http-url").arg(&endpoint).args([
                "--tools",
                "--protocol-policy",
                policy,
            ]);
            let output = run_with_deadline(command, Duration::from_secs(5)).unwrap();
            assert!(!output.status.success());
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "unsupported HTTP watch policy must refuse before contact",
            );
        }

        let mut command = Command::new(get_binary_path());
        command
            .arg("watch")
            .args([
                "--tools",
                "--reconnect-attempts",
                "1",
                "--server",
                "/bin/sh",
                "--server-arg=-c",
                "--server-arg",
            ])
            .arg("printf spawned > \"$1\"")
            .args(["--server-arg=watch", "--server-arg"])
            .arg(&marker);
        let output = run_with_deadline(command, Duration::from_secs(5)).unwrap();
        assert!(!output.status.success());
        assert!(stderr_str(&output).contains("--http-url"));
        assert!(
            !marker.exists(),
            "HTTP recovery must be refused before spawning stdio"
        );

        let mut command = Command::new(get_binary_path());
        command.arg("watch").arg("--http-url").arg(&endpoint).args([
            "--tools",
            "--restart-attempts",
            "1",
        ]);
        let output = run_with_deadline(command, Duration::from_secs(5)).unwrap();
        assert!(!output.status.success());
        assert!(stderr_str(&output).contains("--server"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "stdio supervision must be refused before contacting an HTTP endpoint"
        );
    }
}

#[cfg(not(unix))]
#[test]
fn core_watch_platform_refusal_happens_before_http_contact() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
    let output = run_cli(&["watch", "--http-url", &endpoint, "--tools", "--json"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr_str(&output).contains("watch requires Unix"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
