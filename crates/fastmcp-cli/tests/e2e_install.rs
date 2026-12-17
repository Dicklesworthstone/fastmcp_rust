//! E2E tests for `fastmcp install`.
//!
//! These tests run the compiled CLI binary and validate that `install`:
//! - Modifies the correct config file per target
//! - Creates a backup when overwriting an existing config
//! - Previews the effective entry without writing files or creating directories
//! - Fails cleanly on invalid JSON configs

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CAPTURE_DRAIN_DEADLINE: Duration = Duration::from_secs(1);
const CLI_DEADLINE: Duration = Duration::from_secs(120);
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const PROCESS_CLEANUP_DEADLINE: Duration = Duration::from_secs(2);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PROCESS_TERM_GRACE: Duration = Duration::from_millis(500);
static TEMP_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let sequence = TEMP_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        // Install-path security checks require a root-owned sticky ancestor, while
        // build farms may rewrite TMPDIR beneath a shared non-sticky mirror.
        let temp_root = std::fs::canonicalize("/tmp")
            .expect("resolve the sticky test temporary directory without symlinks");
        let path = temp_root.join(format!(
            "fastmcp-cli-{prefix}-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("create temp home");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("secure temp home permissions");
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

fn get_binary_path() -> String {
    env!("CARGO_BIN_EXE_fastmcp").to_string()
}

struct ChildGuard {
    child: Option<Child>,
    #[cfg(unix)]
    process_group_id: u32,
    owns_process_group: bool,
    armed: bool,
}

impl ChildGuard {
    fn spawn(command: &mut Command) -> Self {
        configure_process_group(command);
        let child = command.spawn().expect("spawn CLI command");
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
        self.child.as_mut().expect("child guard is disarmed")
    }

    fn wait_until(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        loop {
            match self.child_is_zombie("failed to inspect CLI child") {
                Ok(true) => {
                    return self
                        .terminate()
                        .map_err(|error| {
                            format!("failed to clean up CLI descendants after exit: {error}")
                        })?
                        .ok_or_else(|| "observed zombie CLI child had no exit status".to_owned());
                }
                Ok(false) if Instant::now() < deadline => {
                    std::thread::sleep(PROCESS_POLL_INTERVAL);
                }
                Ok(false) => {
                    let cleanup = self.terminate().err();
                    return Err(format!(
                        "command exceeded its {timeout:?} deadline; cleanup error: {cleanup:?}"
                    ));
                }
                Err(error) => {
                    self.owns_process_group = false;
                    self.armed = false;
                    return Err(format!(
                        "failed to inspect CLI child; guard disarmed: {error}"
                    ));
                }
            }
        }
    }

    #[cfg(unix)]
    fn signal_group(&self, signal: &str) -> Result<(), String> {
        let target = format!("-{}", self.process_group_id);
        let status = Command::new("/bin/kill")
            .args([signal, "--", &target])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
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
        process_is_zombie(self.child.as_ref().expect("child guard is disarmed").id())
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

    fn terminate(&mut self) -> Result<Option<ExitStatus>, String> {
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
        // The unreaped live/zombie leader pins the PGID until all group
        // signals and membership checks have completed.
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

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Err(error) = self.terminate() {
            eprintln!("fastmcp install-test harness cleanup failed: {error}");
        }
        if self.child.is_some() {
            eprintln!(
                "fastmcp install-test harness retained an unreaped child; aborting after cleanup failure"
            );
            std::process::abort();
        }
    }
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {}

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

fn run_command(mut command: Command) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = ChildGuard::spawn(&mut command);
    let stdout = capture_pipe(child.child_mut().stdout.take().expect("piped stdout"));
    let stderr = capture_pipe(child.child_mut().stderr.take().expect("piped stderr"));
    let deadline = Instant::now()
        .checked_add(CLI_DEADLINE)
        .unwrap_or_else(Instant::now);
    let (stdout, stdout_error) = finish_capture(stdout, "stdout", remaining(deadline));
    if let Some(error) = stdout_error {
        let cleanup = child.terminate().err();
        let (stderr, stderr_error) = finish_capture(stderr, "stderr", CAPTURE_DRAIN_DEADLINE);
        panic!(
            "failed to drain CLI output: {}; cleanup error: {cleanup:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            [Some(error), stderr_error]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; "),
            stdout.len(),
            stderr.len()
        );
    }

    let (stderr, stderr_error) = finish_capture(stderr, "stderr", remaining(deadline));
    if let Some(error) = stderr_error {
        let cleanup = child.terminate().err();
        panic!(
            "failed to drain CLI output: {error}; cleanup error: {cleanup:?}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            stdout.len(),
            stderr.len()
        );
    }

    let status = child.wait_until(remaining(deadline));
    let status = status.unwrap_or_else(|error| {
        panic!(
            "{error}; captured stdout={} bytes, stderr={} bytes (content redacted)",
            stdout.len(),
            stderr.len()
        )
    });
    Output {
        status,
        stdout,
        stderr,
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn run_cli_with_home(home: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        .args(args)
        .current_dir(home)
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("HOME", home)
        .env("USERPROFILE", home) // used as fallback for cursor path on non-unix
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLINE_MCP_SETTINGS_PATH")
        .env_remove("CLINE_DATA_DIR")
        .env_remove("CLINE_DIR");
    run_command(command)
}

#[cfg(target_os = "linux")]
fn run_cli_with_home_and_umask(home: &Path, umask: &str, args: &[&str]) -> Output {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("umask \"$1\"; shift; exec \"$@\"")
        .arg("fastmcp-umask-wrapper")
        .arg(umask)
        .arg(get_binary_path())
        .args(args)
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLINE_MCP_SETTINGS_PATH")
        .env_remove("CLINE_DATA_DIR")
        .env_remove("CLINE_DIR");
    run_command(command)
}

#[cfg(target_os = "linux")]
fn run_cli_with_config_home(home: &Path, config_home: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        .args(args)
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", config_home)
        .env_remove("CLINE_MCP_SETTINGS_PATH")
        .env_remove("CLINE_DATA_DIR")
        .env_remove("CLINE_DIR")
        .current_dir(home);
    run_command(command)
}

fn run_cli_with_cline_overrides(
    home: &Path,
    settings_path: Option<&Path>,
    data_dir: Option<&Path>,
    cline_dir: Option<&Path>,
    args: &[&str],
) -> Output {
    let mut command = Command::new(get_binary_path());
    command
        .args(args)
        .env("FASTMCP_CHECK_FOR_UPDATES", "0")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLINE_MCP_SETTINGS_PATH")
        .env_remove("CLINE_DATA_DIR")
        .env_remove("CLINE_DIR");
    if let Some(path) = settings_path {
        command.env("CLINE_MCP_SETTINGS_PATH", path);
    }
    if let Some(path) = data_dir {
        command.env("CLINE_DATA_DIR", path);
    }
    if let Some(path) = cline_dir {
        command.env("CLINE_DIR", path);
    }
    run_command(command)
}

fn stdout_str(output: &Output) -> String {
    std::str::from_utf8(&output.stdout)
        .expect("fastmcp install stdout must be valid UTF-8")
        .to_owned()
}

fn stderr_str(output: &Output) -> String {
    std::str::from_utf8(&output.stderr)
        .expect("fastmcp install stderr must be valid UTF-8")
        .to_owned()
}

fn mktemp_home(prefix: &str) -> TestTempDir {
    TestTempDir::new(prefix)
}

fn read_to_string(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => std::panic::panic_any(format!("read {}: {e}", path.display())),
    }
}

fn write_secure_config_fixture(path: &Path, contents: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, contents).expect("write config fixture");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("secure config fixture permissions");
}

fn create_secure_fixture_directory(root: &TestTempDir, directory: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let root_path: &Path = root.as_ref();
    let relative = directory
        .strip_prefix(root_path)
        .expect("fixture directory must remain beneath its test root");
    std::fs::set_permissions(root_path, std::fs::Permissions::from_mode(0o700))
        .expect("secure fixture root permissions");

    let mut current = root_path.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            panic!("fixture directory contains a non-normal path component");
        };
        current.push(name);
        match std::fs::create_dir(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = std::fs::symlink_metadata(&current)
                    .expect("inspect existing fixture directory");
                assert!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "fixture path component must be a real directory"
                );
            }
            Err(error) => panic!("create fixture directory {}: {error}", current.display()),
        }
        std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o700))
            .expect("secure fixture directory permissions");
    }
}

#[cfg(target_os = "linux")]
fn claude_path(home: &Path) -> PathBuf {
    home.join(".config/Claude/claude_desktop_config.json")
}

#[cfg(target_os = "macos")]
fn claude_path(home: &Path) -> PathBuf {
    home.join("Library/Application Support/Claude/claude_desktop_config.json")
}

#[cfg(target_os = "linux")]
fn claude_path_in_config_home(config_home: &Path) -> PathBuf {
    config_home.join("Claude/claude_desktop_config.json")
}

fn cursor_path(home: &Path) -> PathBuf {
    home.join(".cursor/mcp.json")
}

fn cline_path(home: &Path) -> PathBuf {
    home.join(".cline/data/settings/cline_mcp_settings.json")
}

type ClientPath = fn(&Path) -> PathBuf;
const CLIENTS: [(&str, ClientPath); 3] = [
    ("claude", claude_path),
    ("cursor", cursor_path),
    ("cline", cline_path),
];

fn install_args(target: &str) -> [&str; 7] {
    [
        "install",
        "--target",
        target,
        "--protocol-policy",
        "modern-only",
        "probe",
        "/bin/echo",
    ]
}

fn preview_args(target: &str) -> Vec<&str> {
    let mut args = install_args(target).to_vec();
    args.push("--dry-run");
    args
}

fn preview_transport(output: &Output, target: &str) -> serde_json::Value {
    assert!(output.status.success(), "{target} preview failed");
    let stdout = stdout_str(output);
    let (_, snippet) = stdout.split_once("\n\n").expect("preview JSON");
    let document: serde_json::Value = serde_json::from_str(snippet).unwrap();
    let registry = document["mcpServers"]
        .as_object()
        .expect("preview registry");
    assert_eq!(registry.len(), 1);
    let entry = &registry["probe"];
    let transport = if target == "cline" {
        assert!(entry.get("command").is_none());
        &entry["transport"]
    } else {
        assert!(entry.get("transport").is_none());
        entry
    };
    assert_eq!(transport["type"], "stdio");
    assert_eq!(transport["command"], "/bin/echo");
    transport.clone()
}

fn private_registry(target: &str, client_path: ClientPath) -> (TestTempDir, PathBuf) {
    let home = mktemp_home(target);
    let path = client_path(&home);
    let preview = run_cli_with_home(&home, &preview_args(target));
    assert!(preview.status.success(), "{target} preview failed");
    assert!(
        stdout_str(&preview)
            .lines()
            .next()
            .is_some_and(|line| line.ends_with(&format!("{}:", path.display()))),
        "{target} preview did not select the private registry"
    );
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    (home, path)
}

fn registry_snapshot(path: &Path) -> (Vec<u8>, u64, SystemTime, Vec<std::ffi::OsString>) {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file());
    let mut names = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    (
        std::fs::read(path).unwrap(),
        metadata.ino(),
        metadata.modified().unwrap(),
        names,
    )
}

#[test]
fn install_list_roundtrip_three_targets() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let install = run_cli_with_home(&home, &install_args(target));
        assert!(
            install.status.success(),
            "{target}: {}",
            stderr_str(&install)
        );
        let document: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        let entry = &document["mcpServers"]["probe"];
        let transport = if target == "cline" {
            assert!(entry.get("env").is_none());
            &entry["transport"]
        } else {
            entry
        };
        assert_eq!(transport["command"], "/bin/echo");
        assert_eq!(transport["env"]["FASTMCP_PROTOCOL_POLICY"], "modern-only");
        let config = fastmcp_client::mcp_config::McpConfig::from_file(&path)
            .expect("client loads the installed registry");
        assert_eq!(config.enabled_servers(), ["probe"]);
        let local = config.get_server("probe").unwrap();
        assert_eq!(local.command, "/bin/echo");
        assert_eq!(local.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");

        // The same working directory must yield different sets depending on
        // whether the user explicitly requested one installed client.
        write_secure_config_fixture(
            &home.join("mcp.json"),
            r#"{"servers":{"local":{"command":"/bin/echo"}}}"#,
        );
        for explicit in [true, false] {
            let mut args = vec!["list", "--format", "json", "--verbose"];
            if explicit {
                args.extend(["--target", target]);
            }
            let output = run_cli_with_home(&home, &args);
            assert!(output.status.success(), "{target}: {}", stderr_str(&output));
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            let servers = result["servers"].as_array().unwrap();
            assert_eq!(servers.len(), if explicit { 1 } else { 2 }, "{target}");
            let installed = servers.iter().find(|s| s["name"] == "probe").unwrap();
            assert!(
                installed["source"]
                    .as_str()
                    .unwrap()
                    .eq_ignore_ascii_case(target)
            );
            assert_eq!(installed["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
            assert_eq!(servers.iter().any(|s| s["name"] == "local"), !explicit);
        }
    }
}

#[test]
fn cline_install_repairs_matching_legacy_transport_for_the_client() {
    use fastmcp_client::mcp_config::McpConfig;
    use serde_json::{Value, json};

    let (home, path) = private_registry("cline", cline_path);
    let parent = path.parent().unwrap();
    create_secure_fixture_directory(&home, parent);
    let legacy = json!({"mcpServers":{"probe":{
        "transportType":"stdio", "command":"/bin/echo",
        "env":{"FASTMCP_PROTOCOL_POLICY":"modern-only", "KEEP":"private-value"}
    }}});
    write_secure_config_fixture(&path, legacy.to_string());
    let before = registry_snapshot(&path);
    assert!(McpConfig::from_file(&path).is_err());
    let list = ["list", "--target", "cline", "-f", "json"];
    let read = || {
        let output = run_cli_with_home(&home, &list);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(!stdout_str(&output).contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        let catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(catalog["servers"].as_array().unwrap().len(), 1);
        catalog["servers"][0].clone()
    };
    let original = read();
    assert_eq!(original["command"], "/bin/echo");
    let preview = run_cli_with_home(&home, &preview_args("cline"));
    let projected = preview_transport(&preview, "cline");
    assert!(stdout_str(&preview).starts_with("Dry-run: proposed update"));
    assert!(!stdout_str(&preview).contains("private-"));
    assert!(!stderr_str(&preview).contains("private-"));
    assert_eq!(projected["env"]["KEEP"], "<redacted>");
    assert_eq!(projected["env"], original["env"]);
    assert_eq!(registry_snapshot(&path), before);

    let install = run_cli_with_home(&home, &install_args("cline"));
    assert!(install.status.success(), "{}", stderr_str(&install));
    assert!(!stdout_str(&install).contains("private-"));
    assert!(!stderr_str(&install).contains("private-"));
    let saved = registry_snapshot(&path);
    assert_eq!(saved.3.len(), 2);
    let backup = saved
        .3
        .iter()
        .map(|name| parent.join(name))
        .find(|candidate| candidate != &path)
        .unwrap();
    assert_eq!(std::fs::read(&backup).unwrap(), before.0);
    let config = McpConfig::from_file(&path).unwrap();
    let local = config.get_server("probe").unwrap();
    assert_eq!(local.command, "/bin/echo");
    assert_eq!(local.env["KEEP"], "private-value");
    assert_eq!(local.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
    let document: Value = serde_json::from_slice(&saved.0).unwrap();
    let entry = &document["mcpServers"]["probe"];
    assert_eq!(entry["transport"]["type"], "stdio");
    assert!(entry.get("transportType").is_none());
    assert_eq!(read(), original);
    for args in [preview_args("cline"), install_args("cline").to_vec()] {
        let repeat = run_cli_with_home(&home, &args);
        assert!(repeat.status.success(), "{}", stderr_str(&repeat));
        assert!(stdout_str(&repeat).contains("already configured"));
        assert!(!stdout_str(&repeat).contains("private-"));
        assert!(!stderr_str(&repeat).contains("private-"));
        assert_eq!(registry_snapshot(&path), saved);
        assert_eq!(std::fs::read(&backup).unwrap(), before.0);
    }
}

#[test]
fn list_loads_installed_cline_stdio_and_refuses_conflicting_commands() {
    use fastmcp_client::mcp_config::McpConfig;
    use serde_json::{Value, json};

    let (home, path) = private_registry("cline", cline_path);
    let mut install = install_args("cline").to_vec();
    install.extend(["--cwd", "Montréal office", "--", "", "private-canary"]);
    let installed = run_cli_with_home(&home, &install);
    assert!(installed.status.success(), "{}", stderr_str(&installed));
    let saved = registry_snapshot(&path);
    let config = McpConfig::from_file(&path).unwrap();
    let local = config.get_server("probe").unwrap();
    assert_eq!(local.command, "/bin/echo");
    assert_eq!(local.args, ["", "private-canary"]);
    assert_eq!(local.cwd.as_deref(), Some("Montréal office"));
    assert_eq!(local.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");

    let custom = [
        "list",
        "--config",
        path.to_str().unwrap(),
        "-f",
        "json",
        "--verbose",
    ];
    let targeted = ["list", "--target", "cline", "-f", "json", "--verbose"];
    for args in [custom, targeted] {
        let output = run_cli_with_home(&home, &args);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(!stdout_str(&output).contains("private-canary"));
        assert!(!stderr_str(&output).contains("private-canary"));
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        let servers = document["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["name"], "probe");
        assert_eq!(servers[0]["enabled"], true);
        assert_eq!(servers[0]["transport"], "stdio");
        assert_eq!(servers[0]["command"], "/bin/echo");
        assert_eq!(servers[0]["cwd"], "Montréal office");
        assert_eq!(servers[0]["args"], json!(["<redacted>", "<redacted>"]));
        assert_eq!(servers[0]["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
        assert_eq!(registry_snapshot(&path), saved);
    }

    let mut document: Value = serde_json::from_slice(&saved.0).unwrap();
    document["mcpServers"]["probe"]["command"] = json!("private-other-command");
    write_secure_config_fixture(&path, document.to_string());
    let before = registry_snapshot(&path);
    let error = McpConfig::from_file(&path).unwrap_err();
    assert!(!error.to_string().contains("private-"));
    for args in [custom, targeted] {
        let output = run_cli_with_home(&home, &args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-"));
        assert_eq!(registry_snapshot(&path), before);
    }
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn installed_server_runs_a_tool_from_the_persisted_command() {
    check_installed_server_call("cursor", cursor_path);
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn installed_cline_server_runs_a_tool_from_the_persisted_command() {
    check_installed_server_call("cline", cline_path);
}

#[cfg(feature = "e2e-fixture")]
#[test]
fn installed_cline_policy_drives_real_client_negotiation() {
    use fastmcp_client::mcp_config::McpConfig;
    use fastmcp_client::{ProtocolPolicy, RequestTimeoutPolicy};
    use serde_json::json;

    let (home, path) = private_registry("cline", cline_path);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let binary = env!("CARGO_BIN_EXE_fastmcp_cli_echo_server");
    // The library inherits the host environment. Keep the example away
    // from any host task store or filesystem resource directory.
    let seed = json!({"mcpServers":{"workspace":{"transport":{
        "type": "stdio",
        "command": binary,
        "env": {"FASTMCP_TASK_STORE_DIR":"", "FASTMCP_FS_ROOT":"", "FASTMCP_LIST_PAGE_SIZE":"1"}
    }}}});
    write_secure_config_fixture(&path, seed.to_string());
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    for (value, expected, version) in [
        ("modern-only", ProtocolPolicy::ModernOnly, "2026-07-28"),
        #[cfg(feature = "legacy-2024-11-05")]
        ("legacy-only", ProtocolPolicy::LegacyOnly, "2024-11-05"),
    ] {
        let installed = run_cli_with_home(
            &home,
            &[
                "install",
                "--target",
                "cline",
                "--protocol-policy",
                value,
                "workspace",
                binary,
            ],
        );
        assert!(installed.status.success(), "{}", stderr_str(&installed));
        let saved = registry_snapshot(&path);
        let config = McpConfig::from_file(&path).unwrap();
        let server = config.get_server("workspace").unwrap();
        assert_eq!(server.command, binary);
        assert!(server.args.is_empty() && server.cwd.is_none());
        assert_eq!(server.env.len(), 4);
        assert_eq!(server.env["FASTMCP_TASK_STORE_DIR"], "");
        assert_eq!(server.env["FASTMCP_FS_ROOT"], "");
        assert_eq!(server.env["FASTMCP_LIST_PAGE_SIZE"], "1");
        assert_eq!(server.env["FASTMCP_PROTOCOL_POLICY"], value);

        runtime.block_on(async {
            let cx = asupersync::Cx::current().unwrap();
            let idle = Duration::from_secs(10);
            let timeout = RequestTimeoutPolicy::new(idle, Duration::from_secs(30)).unwrap();
            let mut client = config
                .client_with_timeout_policy(&cx, "workspace", timeout)
                .await
                .expect("connect through the installed configuration");
            let negotiated = client.protocol_policy();
            let revision = client.protocol_version().to_owned();
            let configured_timeout = client.request_timeout_policy();
            let ping = client
                .ping_with_cx(&cx, &fastmcp_core::McpRequestCancellation::new())
                .await;
            client.close_with_cx(&cx).await.unwrap();
            assert_eq!(negotiated, expected);
            assert_eq!(revision, version);
            assert_eq!(configured_timeout, timeout);
            ping.expect("the negotiated echo server answers a liveness probe");
        });
        assert_eq!(registry_snapshot(&path), saved);
    }
}

/// Read the installed entry through the public config loader before using
/// its command and environment. A successful listing alone cannot show that
/// the host can start an MCP server with the published settings.
#[cfg(feature = "e2e-fixture")]
fn check_installed_server_call(target: &str, client_path: ClientPath) {
    use fastmcp_client::mcp_config::McpConfig;
    use serde_json::{Value, json};

    let (home, path) = private_registry(target, client_path);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let binary = env!("CARGO_BIN_EXE_fastmcp_cli_echo_server");
    let existing = if target == "cline" {
        json!({"transport": {"type": "stdio", "command": binary}, "disabled": true})
    } else {
        json!({"command": binary, "disabled": true})
    };
    write_secure_config_fixture(
        &path,
        json!({"mcpServers": {"archived": existing}}).to_string(),
    );
    let install = run_cli_with_home(
        &home,
        &[
            "install",
            "--target",
            target,
            "--protocol-policy",
            "modern-only",
            "workspace",
            binary,
        ],
    );
    assert!(install.status.success(), "{}", stderr_str(&install));
    let saved = registry_snapshot(&path);
    let document: Value = serde_json::from_slice(&saved.0).expect("installed registry is JSON");
    assert_eq!(document["mcpServers"]["archived"], existing);

    let list = run_cli_with_home(
        &home,
        &["list", "--target", target, "--format", "json", "--verbose"],
    );
    assert!(list.status.success(), "{}", stderr_str(&list));
    let catalog: Value = serde_json::from_slice(&list.stdout).expect("list emits JSON");
    let listed = catalog["servers"]
        .as_array()
        .expect("server list")
        .iter()
        .find(|entry| entry["name"] == "workspace")
        .expect("list finds the installed workspace");
    assert_eq!(listed["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");

    let config = McpConfig::from_file(&path).expect("client loads the installed registry");
    assert_eq!(config.enabled_servers(), ["workspace"]);
    let server = config.get_server("workspace").expect("installed server");
    // Admit only the freshly built executable and the one expected setting.
    assert_eq!(server.command, binary);
    assert!(server.args.is_empty() && server.cwd.is_none());
    assert_eq!(server.env.len(), 1);
    assert_eq!(server.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
    let call = |message: Value, success: bool| {
        let mut command = Command::new(get_binary_path());
        command
            .current_dir(&home)
            .env_clear()
            .env("HOME", home.as_ref())
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .envs(&server.env)
            .args(["call", "echo", "--server", &server.command])
            .args(["--protocol-policy", "modern-only"])
            .args(["--json", "--timeout", "10"])
            .arg("--arguments")
            .arg(json!({"message": message}).to_string());
        let output = run_command(command);
        assert_eq!(output.status.success(), success, "{}", stderr_str(&output));
        assert_eq!(registry_snapshot(&path), saved, "call changed the registry");
        serde_json::from_slice::<Value>(&output.stdout).expect("call emits one tool result")
    };

    let message = format!(
        "Cargo.toml — fastmcp-cli\n{}",
        include_str!("../Cargo.toml")
    );
    let refused = call(json!([message]), false);
    assert_eq!(refused["isError"], true);
    assert_eq!(
        refused["content"][0]["text"],
        "Tool arguments do not match the declared input schema."
    );
    let result = call(json!(message), true);
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["content"][0]["type"], "text");
    assert_eq!(result["content"][0]["text"], message);
}

#[test]
fn install_refuses_a_busy_parent_without_blocking_preview_or_touching_files() {
    use std::os::unix::fs::MetadataExt as _;

    let target = "cursor";
    let (home, path) = private_registry(target, cursor_path);
    let parent = path.parent().unwrap();
    create_secure_fixture_directory(&home, parent);
    write_secure_config_fixture(&path, r#"{"mcpServers":{}}"#);
    let before = registry_snapshot(&path);
    let mode = path.metadata().unwrap().mode();
    let directory = std::fs::File::open(parent).unwrap();
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .expect("hold the registry directory lock across CLI processes");

    let preview = run_cli_with_home(&home, &preview_args(target));
    let transport = preview_transport(&preview, target);
    assert_eq!(transport["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
    assert_eq!(registry_snapshot(&path), before);

    let list = run_cli_with_home(&home, &["list", "--target", target, "-f", "json"]);
    assert!(list.status.success(), "{}", stderr_str(&list));
    let result: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(result["servers"], serde_json::json!([]));
    assert_eq!(registry_snapshot(&path), before);

    let args = install_args(target);
    let busy = run_cli_with_home(&home, &args);
    assert!(!busy.status.success());
    assert!(stderr_str(&busy).contains("parent directory is locked"));
    assert_eq!(registry_snapshot(&path), before);
    assert_eq!(path.metadata().unwrap().mode(), mode);

    drop(directory);
    let retry = run_cli_with_home(&home, &args);
    assert!(retry.status.success(), "{}", stderr_str(&retry));
    let after = registry_snapshot(&path);
    assert_ne!(after.1, before.1);
    assert_eq!(after.3.len(), 2);
    let saved: serde_json::Value = serde_json::from_slice(&after.0).unwrap();
    let entry = &saved["mcpServers"]["probe"];
    assert_eq!(entry["command"], "/bin/echo");
    assert_eq!(entry["env"]["FASTMCP_PROTOCOL_POLICY"], "modern-only");
}

#[test]
fn install_update_preserves_original_backup_and_modes() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let parent = path.parent().unwrap();
        create_secure_fixture_directory(&home, parent);
        let original = r#"{"mcpServers":{"probe":{"command":"/old","args":[]}}}"#;
        write_secure_config_fixture(&path, original);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = registry_snapshot(&path);
        let args = install_args(target);
        let output = run_cli_with_home(&home, &args);
        assert!(output.status.success(), "{target}: {}", stderr_str(&output));
        let installed = registry_snapshot(&path);
        assert_ne!(installed.1, before.1);
        assert_eq!(installed.3.len(), 2, "{target} config and one backup");
        let backup = installed
            .3
            .iter()
            .map(|name| parent.join(name))
            .find(|candidate| candidate != &path)
            .expect("backup");
        assert_eq!(read_to_string(&backup), original);
        for file in [&path, &backup] {
            let metadata = file.symlink_metadata().unwrap();
            assert!(metadata.is_file());
            assert_eq!(metadata.mode() & 0o777, 0o640);
        }
        #[cfg(target_os = "macos")]
        assert_eq!(backup.metadata().unwrap().ino(), before.1);
        let saved_backup = registry_snapshot(&backup);
        let list = run_cli_with_home(&home, &["list", "--target", target, "-f", "json"]);
        assert!(list.status.success(), "{target}");
        let result: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
        assert_eq!(result["servers"][0]["command"], "/bin/echo");
        let repeat = run_cli_with_home(&home, &args);
        assert!(repeat.status.success());
        assert!(stdout_str(&repeat).contains("already configured"));
        assert_eq!(registry_snapshot(&path), installed);
        assert_eq!(registry_snapshot(&backup), saved_backup);
    }
}

#[test]
fn install_list_repeat_is_an_exact_noop() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let args = install_args(target);
        assert!(run_cli_with_home(&home, &args).status.success());
        let before = registry_snapshot(&path);
        assert_eq!(before.3.len(), 1);
        let preview = run_cli_with_home(&home, &preview_args(target));
        assert!(preview.status.success(), "{target}");
        assert!(stdout_str(&preview).starts_with("Dry-run: already configured"));
        assert_eq!(registry_snapshot(&path), before);
        let repeat = run_cli_with_home(&home, &args);
        assert!(repeat.status.success(), "{target}: {}", stderr_str(&repeat));
        assert_eq!(registry_snapshot(&path), before, "{target}");
    }
}

#[test]
fn install_list_malformed_preserves_state() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        write_secure_config_fixture(&path, r#"{"mcpServers":{"probe":"private-canary""#);
        let before = registry_snapshot(&path);
        let preview = run_cli_with_home(&home, &preview_args(target));
        assert_eq!(
            registry_snapshot(&path),
            before,
            "{target} preview wrote files"
        );
        let install = run_cli_with_home(&home, &install_args(target));
        let list = run_cli_with_home(
            &home,
            &["list", "--target", target, "--format", "json", "-v"],
        );
        for output in [preview, install, list] {
            assert!(!output.status.success(), "{target}");
            assert!(output.stdout.is_empty(), "{target}");
            assert!(!stderr_str(&output).contains("private-canary"));
        }
        assert_eq!(
            registry_snapshot(&path),
            before,
            "{target} registry changed"
        );
    }
}

#[test]
fn cursor_install_preview_and_list_never_default_to_the_project() {
    let project = mktemp_home("cursor-project");
    let profile = mktemp_home("cursor-profile");
    let path = cursor_path(&profile);
    let invoke = |user_profile: &Path, args: &[&str]| {
        let mut command = Command::new(get_binary_path());
        command
            .args(args)
            .current_dir(&project)
            .env("FASTMCP_CHECK_FOR_UPDATES", "0")
            .env("HOME", "")
            .env("USERPROFILE", user_profile);
        run_command(command)
    };
    let preview = preview_args("cursor");
    let install = install_args("cursor");
    let list = ["list", "--target", "cursor", "--format", "json"];
    for args in [&preview[..], &install, &list] {
        let output = invoke(Path::new("."), args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(stderr_str(&output).contains("absolute HOME or USERPROFILE"));
    }
    let output = invoke(&profile, &preview);
    assert!(output.status.success());
    assert!(stdout_str(&output).contains(&path.display().to_string()));
    assert_eq!(std::fs::read_dir(&profile).unwrap().count(), 0);
    assert!(invoke(&profile, &install).status.success());
    assert!(path.is_file());
    let installed = registry_snapshot(&path);
    let output = invoke(&profile, &list);
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["servers"][0]["name"], "probe");
    assert_eq!(result["servers"][0]["command"], "/bin/echo");
    assert_eq!(registry_snapshot(&path), installed);
    assert_eq!(std::fs::read_dir(&project).unwrap().count(), 0);
}

#[test]
fn relative_home_never_selects_a_project_as_a_client_registry() {
    for (target, client_path) in CLIENTS {
        let project = mktemp_home("relative-home-project");
        let profile = mktemp_home("absolute-client-root");
        let decoy = client_path(&project);
        let actual = client_path(&profile);
        create_secure_fixture_directory(&project, decoy.parent().unwrap());
        write_secure_config_fixture(
            &decoy,
            r#"{"mcpServers":{"project-decoy":{"command":"/private-canary"}}}"#,
        );
        let before = registry_snapshot(&decoy);
        let invoke = |valid_root: bool, args: &[&str]| {
            let mut command = Command::new(get_binary_path());
            command
                .args(args)
                .current_dir(&project)
                .env("FASTMCP_CHECK_FOR_UPDATES", "0")
                .env("HOME", ".")
                .env("USERPROFILE", ".")
                .env("XDG_CONFIG_HOME", ".config")
                .env("HOMEDRIVE", "C:")
                .env("HOMEPATH", r"\Users\other")
                .env_remove("CLINE_MCP_SETTINGS_PATH")
                .env_remove("CLINE_DATA_DIR")
                .env_remove("CLINE_DIR");
            if valid_root {
                match target {
                    "claude" if cfg!(target_os = "linux") => {
                        command.env("XDG_CONFIG_HOME", profile.join(".config"));
                    }
                    "claude" => {
                        command.env("HOME", &*profile);
                    }
                    _ => {
                        command.env("USERPROFILE", &*profile);
                    }
                }
            }
            run_command(command)
        };
        let preview = preview_args(target);
        let install = install_args(target);
        let list = ["list", "--target", target, "--format", "json"];
        for args in [&preview[..], &install, &list] {
            let output = invoke(false, args);
            assert!(!output.status.success(), "{target}");
            assert!(output.stdout.is_empty());
            let error = stderr_str(&output);
            assert!(!error.contains("private-canary"));
            assert!(!error.contains("project-decoy"));
            assert!(error.contains("absolute") || error.contains("directory is unavailable"));
            assert_eq!(registry_snapshot(&decoy), before);
            assert_eq!(std::fs::read_dir(&project).unwrap().count(), 1);
        }
        let proposed = invoke(true, &preview);
        assert!(proposed.status.success(), "{target}");
        assert!(stdout_str(&proposed).contains(&actual.display().to_string()));
        assert_eq!(std::fs::read_dir(&profile).unwrap().count(), 0);
        let installed = invoke(true, &install);
        assert!(installed.status.success(), "{target}");
        assert!(actual.is_file());
        let output = invoke(true, &list);
        assert!(output.status.success(), "{target}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], "probe");
        assert_eq!(registry_snapshot(&decoy), before);
    }
}

#[test]
fn install_preview_validates_cline_destination_before_creating_parents() {
    let home = mktemp_home("cline-preview-override");
    let parent = home.join("missing");
    let invoke = |path: &Path, args: &[&str]| {
        run_cli_with_cline_overrides(&home, Some(path), None, None, args)
    };
    let preview = preview_args("cline");
    let list = ["list", "--target", "cline", "-f", "json"];
    for (name, diagnostic) in [
        (
            ".fastmcp-stage-settings.json",
            "reserved .fastmcp-stage- prefix",
        ),
        (
            ".fastmcp-stage.settings.json",
            "reserved .fastmcp-stage. prefix",
        ),
        ("../settings.json", "traversal components"),
        ("settings.json/", "trailing separators"),
    ] {
        for args in [&preview[..], &install_args("cline"), &list] {
            let output = invoke(&parent.join(name), args);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(stderr_str(&output).contains(diagnostic));
            assert!(!parent.exists());
            assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
        }
    }
    let valid = parent.join("settings.json");
    let output = invoke(&valid, &preview);
    assert!(output.status.success());
    assert!(stdout_str(&output).contains(&valid.display().to_string()));
    assert!(!parent.exists());
    assert!(invoke(&valid, &install_args("cline")).status.success());
    let saved: serde_json::Value = serde_json::from_str(&read_to_string(&valid)).unwrap();
    assert_eq!(
        saved["mcpServers"]["probe"]["transport"]["command"],
        "/bin/echo"
    );
}

#[test]
fn install_and_preview_refuse_traversal_before_decoding_an_existing_registry() {
    let home = mktemp_home("cline-existing-override");
    let child = home.join("child");
    create_secure_fixture_directory(&home, &child);
    let direct = home.join("client..settings.json");
    let indirect = child.join("../client..settings.json");
    write_secure_config_fixture(&direct, r#"{"private-canary":"#);
    let before = registry_snapshot(&direct);
    let preview = preview_args("cline");
    let list = ["list", "--target", "cline", "-f", "json"];
    for args in [&preview[..], &install_args("cline"), &list] {
        // Only the path spelling differs. Seeing the parse error on the
        // direct path proves the malformed document is otherwise reachable.
        for (path, expected, forbidden) in [
            (&direct, "Failed to parse JSON", "traversal components"),
            (&indirect, "traversal components", "Failed to parse JSON"),
        ] {
            let output = run_cli_with_cline_overrides(&home, Some(path), None, None, args);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let diagnostic = stderr_str(&output);
            assert!(diagnostic.contains(expected));
            assert!(!diagnostic.contains(forbidden));
            assert!(!diagnostic.contains("private-canary"));
            assert_eq!(registry_snapshot(&direct), before);
            assert_eq!(std::fs::read_dir(&child).unwrap().count(), 0);
        }
    }
}

#[test]
fn install_and_preview_refuse_a_linked_parent_before_reading_the_registry() {
    let home = mktemp_home("cline-linked-parent");
    let real = home.join("real");
    let link = home.join("link");
    create_secure_fixture_directory(&home, &real);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let direct = real.join("settings.json");
    let indirect = link.join("settings.json");
    let nested = link.join("missing/settings.json");
    write_secure_config_fixture(&direct, r#"{"private-canary":"#);
    let before = registry_snapshot(&direct);
    let preview = preview_args("cline");
    let list = ["list", "--target", "cline", "-f", "json"];
    for args in [&preview[..], &install_args("cline"), &list] {
        for (path, expected, forbidden) in [
            (&direct, "Failed to parse JSON", "non-symlink"),
            (&indirect, "non-symlink", "Failed to parse JSON"),
            (&nested, "non-symlink", "Failed to parse JSON"),
        ] {
            let output = run_cli_with_cline_overrides(&home, Some(path), None, None, args);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let diagnostic = stderr_str(&output);
            assert!(diagnostic.contains(expected), "{diagnostic}");
            assert!(!diagnostic.contains(forbidden));
            assert!(!diagnostic.contains("private-canary"));
            assert_eq!(registry_snapshot(&direct), before);
            assert_eq!(std::fs::read_link(&link).unwrap(), real);
            assert!(!real.join("missing").exists());
        }
    }
}

#[test]
fn install_and_preview_refuse_fifo_without_a_writer() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let (home, path) = private_registry("cursor", cursor_path);
    let parent = path.parent().unwrap();
    create_secure_fixture_directory(&home, parent);
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let before = path.symlink_metadata().unwrap();
    let preview = preview_args("cursor");
    let list = ["list", "--target", "cursor", "-f", "json"];
    // A blocking open would time out in the CLI subprocess harness.
    for args in [&preview[..], &install_args("cursor"), &list] {
        let output = run_cli_with_home(&home, args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(stderr_str(&output).contains("regular file"));
        let after = path.symlink_metadata().unwrap();
        assert!(after.file_type().is_fifo());
        assert_eq!(after.ino(), before.ino());
        assert_eq!(std::fs::read_dir(parent).unwrap().count(), 1);
    }
}

#[test]
fn install_preview_checks_merged_size_without_rewriting_unchanged_files() {
    const LIMIT: usize = 1024 * 1024;
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let mut args = install_args(target);
        assert!(run_cli_with_home(&home, &args).status.success());
        let mut document: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        document["padding"] = "".into();
        let padding = LIMIT - document.to_string().len();
        document["padding"] = "x".repeat(padding).into();
        let compact = document.to_string();
        assert_eq!(compact.len(), LIMIT);
        assert!(serde_json::to_vec_pretty(&document).unwrap().len() > LIMIT);
        write_secure_config_fixture(&path, compact);
        let before = registry_snapshot(&path);

        // Only the command changes. The same-length replacement would fit
        // compactly, but the real installation writes pretty JSON.
        for command in ["/bin/echo", "/bin/true"] {
            args[6] = command;
            let mut preview = args.to_vec();
            preview.push("--dry-run");
            for invocation in [&preview[..], &args] {
                let output = run_cli_with_home(&home, invocation);
                if command == "/bin/echo" {
                    assert!(output.status.success(), "{target}");
                    assert!(stdout_str(&output).contains("already configured"));
                } else {
                    assert!(!output.status.success(), "{target}");
                    assert!(output.stdout.is_empty());
                    assert!(stderr_str(&output).contains("installation config: output is"));
                }
                assert_eq!(registry_snapshot(&path), before, "{target}");
            }
        }
    }
}

#[test]
fn install_and_preview_require_object_siblings() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let positional = serde_json::json!(["/bin/echo", [], {"X":"private-value"}, "/", false]);
        let named = serde_json::json!({
            "command":"/bin/echo", "args":[], "env":{"X":"private-value"},
            "cwd":"/", "disabled":false
        });
        for (sibling, valid) in [(positional, false), (named, true)] {
            let document = serde_json::json!({"mcpServers":{"private-sibling":sibling}});
            write_secure_config_fixture(&path, document.to_string());
            let before = registry_snapshot(&path);
            let preview = run_cli_with_home(&home, &preview_args(target));
            assert_eq!(registry_snapshot(&path), before);
            let install = run_cli_with_home(&home, &install_args(target));
            for output in [preview, install] {
                assert_eq!(output.status.success(), valid, "{target}");
                assert!(!stdout_str(&output).contains("private-"));
                assert!(!stderr_str(&output).contains("private-"));
                if !valid {
                    assert!(output.stdout.is_empty());
                    assert!(stderr_str(&output).contains("must be a JSON object"));
                }
            }
            if valid {
                let saved: serde_json::Value =
                    serde_json::from_str(&read_to_string(&path)).unwrap();
                assert_eq!(saved["mcpServers"]["private-sibling"], sibling);
                assert!(saved["mcpServers"]["probe"].is_object());
                let list = run_cli_with_home(&home, &["list", "--target", target, "-f", "json"]);
                assert!(list.status.success(), "{target}");
                let result: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
                assert_eq!(result["servers"].as_array().unwrap().len(), 2);
            } else {
                assert_eq!(registry_snapshot(&path), before, "{target}");
            }
        }
    }
}

#[test]
fn install_and_preview_refuse_invalid_sibling_launch_without_writing() {
    use fastmcp_client::mcp_config::McpConfig;
    use serde_json::{Value, json};

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let seed = |name: &str, environment: &Value| {
            let launch = json!({"type":"stdio", "command":"/bin/echo", "env":environment});
            let entry = if target == "cline" {
                json!({"transport":launch})
            } else {
                launch
            };
            let document = json!({"mcpServers":{(name):entry}});
            write_secure_config_fixture(&path, document.to_string());
            document
        };
        let preview = preview_args(target);
        let install = install_args(target);
        let list = ["list", "--target", target, "-f", "json", "--verbose"];
        for (name, environment) in [
            (
                "private-sibling",
                json!({"FASTMCP_PROTOCOL_POLICY":"private-typo"}),
            ),
            ("private-sibling", Value::Null),
            ("probe", Value::Null),
        ] {
            seed(name, &environment);
            let before = registry_snapshot(&path);
            assert!(McpConfig::from_file(&path).is_err());
            for args in [&preview[..], &install, &list] {
                let output = run_cli_with_home(&home, args);
                assert!(!output.status.success(), "{target} {args:?}");
                assert!(output.stdout.is_empty());
                let error = stderr_str(&output);
                assert!(!error.contains("private-typo"));
                if name != "probe" && args[0] == "install" {
                    assert!(error.contains("invalid stdio settings in another server"));
                    assert!(!error.contains(name));
                }
                assert_eq!(registry_snapshot(&path), before);
            }
        }

        let document = seed(
            "private-sibling",
            &json!({"FASTMCP_PROTOCOL_POLICY":"modern-only"}),
        );
        let before = registry_snapshot(&path);
        let output = run_cli_with_home(&home, &preview);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(!stdout_str(&output).contains("private-sibling"));
        assert_eq!(registry_snapshot(&path), before);
        let output = run_cli_with_home(&home, &install);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let saved = registry_snapshot(&path);
        let installed: Value = serde_json::from_slice(&saved.0).unwrap();
        assert_eq!(
            installed["mcpServers"]["private-sibling"],
            document["mcpServers"]["private-sibling"]
        );
        let config = McpConfig::from_file(&path).unwrap();
        let output = run_cli_with_home(&home, &list);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let listed: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = listed["servers"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for name in ["private-sibling", "probe"] {
            let server = config.get_server(name).unwrap();
            assert_eq!(server.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
            let row = rows.iter().find(|row| row["name"] == name).unwrap();
            assert_eq!(row["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
        }
        assert_eq!(registry_snapshot(&path), saved);
    }
}

#[test]
fn install_checks_remote_siblings_before_preview_or_publication() {
    use serde_json::{Value, json};

    let url = "https://example.invalid/private-route";
    let headers = json!({"Authorization":"private-token"});
    for (target, client_path, mut valid, pointer, bad) in [
        (
            "claude",
            claude_path as ClientPath,
            json!({"type":"http", "url":url, "headers":headers}),
            "/url",
            Value::Null,
        ),
        (
            "cursor",
            cursor_path as ClientPath,
            json!({"url":url, "headers":headers}),
            "/headers/Authorization",
            json!(["private-token"]),
        ),
        (
            "cline",
            cline_path as ClientPath,
            json!({
                "transport":{"type":"streamableHttp", "url":url, "headers":headers},
                "timeout":60
            }),
            "/timeout",
            json!(0),
        ),
    ] {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        valid["disabled"] = json!(true);
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).expect("existing control") = bad;
        let seed = |entry: &Value| {
            let document = json!({"mcpServers":{"remote":entry}});
            write_secure_config_fixture(&path, document.to_string());
            registry_snapshot(&path)
        };
        let preview = preview_args(target);
        let install = install_args(target);
        let list = ["list", "--target", target, "-f", "json", "--verbose"];
        let before = seed(&invalid);
        for args in [&preview[..], &install, &list] {
            let output = run_cli_with_home(&home, args);
            assert!(!output.status.success(), "{target} {args:?}");
            assert!(output.stdout.is_empty());
            let error = stderr_str(&output);
            assert!(!error.contains("private-"));
            if args[0] == "install" {
                assert!(error.contains("invalid transport settings in another server"));
            }
            assert_eq!(registry_snapshot(&path), before);
        }

        let before = seed(&valid);
        let output = run_cli_with_home(&home, &preview);
        let projected = preview_transport(&output, target);
        assert_eq!(projected["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
        assert!(!stdout_str(&output).contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        assert_eq!(registry_snapshot(&path), before);
        let output = run_cli_with_home(&home, &install);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(!stdout_str(&output).contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        let saved = registry_snapshot(&path);
        let document: Value = serde_json::from_slice(&saved.0).unwrap();
        assert_eq!(document["mcpServers"]["remote"], valid);
        let output = run_cli_with_home(&home, &list);
        assert!(output.status.success(), "{}", stderr_str(&output));
        assert!(!stdout_str(&output).contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        let catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = catalog["servers"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let local = rows.iter().find(|row| row["name"] == "probe").unwrap();
        assert_eq!(local["command"], "/bin/echo");
        let peer = rows.iter().find(|row| row["name"] == "remote").unwrap();
        assert_eq!(peer["transport"], "streamable-http");
        assert_eq!(peer["endpoint"], "https://example.invalid/<redacted-route>");
        assert_eq!(peer["credentials_configured"], true);
        assert_eq!(peer["enabled"], false);
        assert_eq!(registry_snapshot(&path), saved);
    }
}

#[test]
fn flat_cline_oauth_metadata_survives_install_and_is_redacted_by_list() {
    use serde_json::{Value, json};

    let (home, path) = private_registry("cline", cline_path);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let remote = json!({
        "type":"sse", "url":"https://example.invalid/",
        "oauth":["private-state", {"private-key":true}]
    });
    let seed = |peer: &Value| {
        let document = json!({"mcpServers":{"remote":peer}});
        write_secure_config_fixture(&path, document.to_string());
        registry_snapshot(&path)
    };
    let preview = preview_args("cline");
    let install = install_args("cline");
    let list = ["list", "--target", "cline", "-f", "json"];
    let mut invalid = remote.clone();
    invalid["oauth"] = json!(vec!["private-state"; 256]);
    let before = seed(&invalid);
    for args in [&preview[..], &install, &list] {
        let output = run_cli_with_home(&home, args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-"));
        assert_eq!(registry_snapshot(&path), before);
    }

    let before = seed(&remote);
    let output = run_cli_with_home(&home, &preview);
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(stdout_str(&output).starts_with("Dry-run: proposed update"));
    assert!(!stdout_str(&output).contains("private-"));
    assert!(!stderr_str(&output).contains("private-"));
    assert_eq!(registry_snapshot(&path), before);
    let output = run_cli_with_home(&home, &install);
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(!stdout_str(&output).contains("private-"));
    assert!(!stderr_str(&output).contains("private-"));
    let saved = registry_snapshot(&path);
    let document: Value = serde_json::from_slice(&saved.0).unwrap();
    assert_eq!(document["mcpServers"]["remote"], remote);
    assert_eq!(
        document["mcpServers"]["probe"]["transport"]["type"],
        "stdio"
    );
    for format in ["json", "yaml", "table"] {
        let output = run_cli_with_home(
            &home,
            &["list", "--target", "cline", "-f", format, "--verbose"],
        );
        assert!(output.status.success(), "{format} {}", stderr_str(&output));
        let rendered = stdout_str(&output);
        assert!(rendered.contains("https://example.invalid/"));
        assert!(!rendered.contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        if format == "table" {
            assert!(
                rendered.lines().any(|line| {
                    line.contains("remote | sse") && line.ends_with("| configured")
                })
            );
        } else {
            let catalog: Value = if format == "json" {
                serde_json::from_str(&rendered).unwrap()
            } else {
                serde_yaml::from_str(&rendered).unwrap()
            };
            let rows = catalog["servers"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            let peer = rows.iter().find(|row| row["name"] == "remote").unwrap();
            assert_eq!(peer["credentials_configured"], true);
            assert_eq!(peer["transport"], "sse");
            assert!(peer.get("oauth").is_none());
        }
        assert_eq!(registry_snapshot(&path), saved);
    }
}

#[test]
fn list_requires_named_entries_across_installed_and_custom_files() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let installed = ["list", "--target", target, "-f", "json"];
        let custom = ["list", "--config", path.to_str().unwrap(), "-f", "json"];
        let named = serde_json::json!({
            "command":"/bin/echo", "args":[], "env":{"DATA":"private-canary"},
            "cwd":"/", "disabled":false
        });
        let positional = serde_json::json!(["/bin/echo",[],{"DATA":"private-canary"},"/",false]);
        for (entry, valid) in [(named, true), (positional, false)] {
            let document = serde_json::json!({"mcpServers":{"probe":entry}});
            write_secure_config_fixture(&path, document.to_string());
            let before = registry_snapshot(&path);
            for args in [&installed, &custom] {
                let output = run_cli_with_home(&home, args);
                assert!(!stdout_str(&output).contains("private-canary"));
                assert!(!stderr_str(&output).contains("private-canary"));
                assert_eq!(output.status.success(), valid, "{target}");
                if valid {
                    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(result["servers"].as_array().unwrap().len(), 1);
                    assert_eq!(result["servers"][0]["command"], "/bin/echo");
                    assert_eq!(result["servers"][0]["env"]["DATA"], "<redacted>");
                } else {
                    assert!(output.stdout.is_empty());
                    assert!(stderr_str(&output).contains("schema validation failed"));
                }
                assert_eq!(registry_snapshot(&path), before);
            }
            if !valid {
                let output = run_cli_with_home(&home, &install_args(target));
                assert!(!output.status.success());
                assert!(stderr_str(&output).contains("must be a JSON object"));
                assert!(!stderr_str(&output).contains("private-canary"));
                assert_eq!(registry_snapshot(&path), before);
            }
        }
    }
}

#[test]
fn install_list_ambiguous_json_preserves_state() {
    let cases = [
        r#"{"mcpServers":{"old":{"command":"private-canary"}},"mcp\u0053ervers":{}}"#,
        r#"{"mcpServers":{"private-canary":{},"private-canary":{}}}"#,
        r#"{"mcpServers":{"probe":{"command":"/old","env":{"X":"private-canary","\u0058":"b"}}}}"#,
        r#"{"mcpServers":{},"extra":[{"private-canary":1,"private-canary":2}]}"#,
        r#"{"mcpServers":{},"private-canary":{"$serde_json::private::Number":"32"}}"#,
        r#"{"mcpServers":{},"private-canary":{"\u0024serde_json::private::RawValue":"32"}}"#,
    ];
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        for (index, input) in cases.iter().enumerate() {
            write_secure_config_fixture(&path, *input);
            let before = registry_snapshot(&path);
            let list = ["list", "--target", target, "--format", "json", "-v"];
            let mut custom = list.to_vec();
            custom.extend(["--config", path.to_str().unwrap()]);
            for args in [
                &list[..],
                &custom,
                &preview_args(target),
                &install_args(target),
            ] {
                let output = run_cli_with_home(&home, args);
                assert!(!output.status.success(), "{target} case {index}");
                assert!(output.stdout.is_empty(), "{target} case {index}");
                let error = stderr_str(&output);
                assert!(!error.contains("private-canary"));
                assert!(
                    error.contains("duplicate JSON object member")
                        || error.contains("reserved by the value decoder"),
                    "{target} case {index} failed for an unrelated reason"
                );
                assert_eq!(registry_snapshot(&path), before, "{target} case {index}");
            }
        }
    }
}

#[test]
fn install_list_preserves_unambiguous_json() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let input = r#"{
            "mcp\u0053ervers":{},
            "servers":{"local":{"command":"/bin/echo"}},
            "extra":[{"X":"$serde_json::private::Number"},{"X":"$serde_json::private::RawValue"}]
        }"#;
        write_secure_config_fixture(&path, input);
        let install = run_cli_with_home(&home, &install_args(target));
        assert!(install.status.success(), "{target}");
        let saved: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        let original: serde_json::Value = serde_json::from_str(input).unwrap();
        assert_eq!(saved["extra"], original["extra"]);
        assert_eq!(saved["servers"], original["servers"]);
        assert!(saved["mcpServers"]["probe"].is_object());
        let list = ["list", "--target", target, "--format", "json", "-v"];
        let mut custom = list.to_vec();
        custom.extend(["--config", path.to_str().unwrap()]);
        for args in [&list[..], &custom] {
            let output = run_cli_with_home(&home, args);
            assert!(output.status.success(), "{target}");
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["servers"][0]["name"], "probe");
        }
        let project = run_cli_with_home(
            &home,
            &[
                "list",
                "--config",
                path.to_str().unwrap(),
                "--format",
                "json",
            ],
        );
        assert!(project.status.success(), "{target}");
        let result: serde_json::Value = serde_json::from_slice(&project.stdout).unwrap();
        assert_eq!(result["servers"][0]["name"], "local");
    }
}

#[test]
fn install_rejects_unreadable_output() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        write_secure_config_fixture(&path, r#"{"mcpServers":{}}"#);
        let before = registry_snapshot(&path);
        for name in [
            "$serde_json::private::Number",
            "$serde_json::private::RawValue",
        ] {
            let mut args = install_args(target);
            args[5] = name;
            let mut preview = args.to_vec();
            preview.push("--dry-run");
            for invocation in [&args[..], &preview] {
                let output = run_cli_with_home(&home, invocation);
                assert!(!output.status.success(), "{target}");
                assert!(stderr_str(&output).contains("reserved by the value decoder"));
                assert_eq!(registry_snapshot(&path), before, "{target}");
            }
        }
    }
}

#[test]
fn list_custom_toml_respects_client_registry_precedence() {
    let home = mktemp_home("toml-precedence");
    let path = home.join("both.toml");
    write_secure_config_fixture(
        &path,
        "[servers.local]\ncommand='/bin/echo'\n[mcpServers.installed]\ncommand='/bin/echo'",
    );
    let base = [
        "list",
        "--config",
        path.to_str().unwrap(),
        "--format",
        "json",
    ];
    for expected in ["local", "installed"] {
        let mut args = base.to_vec();
        if expected == "installed" {
            args.extend(["--target", "cursor"]);
        }
        let output = run_cli_with_home(&home, &args);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], expected);
    }
}

fn native_registry() -> serde_json::Value {
    serde_json::json!({
        "mcpServers": {
            "local": {"command":"/bin/echo","env":{"TOKEN":"private-canary"}},
            "remote": {"type":"http","url":"https://modern.example/private-canary"},
            "both": {
                "command":"/bin/cat",
                "disabled":true,
                "http":{
                    "policy":"Auto",
                    "modernPost":"https://modern.example/private-canary",
                    "legacySse":"https://legacy.example/sse?token=private-canary",
                    "legacyMessagePost":"https://post.example/private-canary",
                    "credentialPartition":"private-canary",
                    "securityPartition":"private-canary",
                    "transportProfile":"private-canary",
                    "policyGeneration":1,
                    "configurationGeneration":1,
                    "legacyReceiptGeneration":1
                }
            }
        }
    })
}

#[test]
fn list_round_trips_native_client_transports() {
    const MODERN: &str = "https://modern.example/<redacted-route>";
    const LEGACY: &str = "https://legacy.example/<redacted-route>";
    let home = mktemp_home("native-round-trip");
    for policy in ["Auto", "ModernOnly", "LegacyOnly"] {
        let mut registry = native_registry();
        registry["mcpServers"]["both"]["http"]["policy"] = policy.into();
        let config =
            fastmcp_client::mcp_config::McpConfig::from_json(&registry.to_string()).unwrap();
        for (file, source) in [
            ("native.json", config.to_json().unwrap()),
            ("native.toml", config.to_toml().unwrap()),
        ] {
            let path = home.join(file);
            write_secure_config_fixture(&path, source);
            let before = registry_snapshot(&path);
            for format in ["json", "table"] {
                let args = [
                    "list",
                    "--config",
                    path.to_str().unwrap(),
                    "-v",
                    "-f",
                    format,
                ];
                let output = run_cli_with_home(&home, &args);
                assert!(output.status.success(), "{file}: {}", stderr_str(&output));
                assert_eq!(registry_snapshot(&path), before);
                assert!(!stdout_str(&output).contains("private-canary"));
                assert!(!stdout_str(&output).contains("post.example"));
                assert!(!stderr_str(&output).contains("private-canary"));
                if format == "table" {
                    assert!(stdout_str(&output).contains("/bin/cat"));
                    assert!(stdout_str(&output).contains("modern.example"));
                    assert_eq!(
                        stdout_str(&output).contains("legacy.example"),
                        policy != "ModernOnly"
                    );
                    continue;
                }
                let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(result["redacted"], true);
                let rows = result["servers"].as_array().unwrap();
                let mut expected = vec![
                    ("local", "stdio", "/bin/echo", true),
                    ("remote", "streamable-http", MODERN, true),
                    ("both", "stdio", "/bin/cat", false),
                ];
                if policy != "LegacyOnly" {
                    expected.push(("both", "streamable-http", MODERN, false));
                }
                if policy != "ModernOnly" {
                    expected.push(("both", "sse", LEGACY, false));
                }
                assert_eq!(rows.len(), expected.len());
                for (name, transport, destination, enabled) in expected {
                    let row = rows
                        .iter()
                        .find(|row| row["name"] == name && row["transport"] == transport)
                        .unwrap();
                    let field = if transport == "stdio" {
                        "command"
                    } else {
                        "endpoint"
                    };
                    assert_eq!(row[field], destination);
                    assert_eq!(row["enabled"], enabled);
                }
            }
        }
    }
}

#[test]
fn list_rejects_invalid_native_bundles() {
    let home = mktemp_home("native-invalid");
    let path = home.join("native.json");
    for (key, value) in [
        ("legacyMessagePost", serde_json::Value::Null),
        (
            "modernPost",
            "https://user:private-canary@modern.example/".into(),
        ),
        ("modernPost", "https://post.example/private-canary".into()),
        ("legacySse", "https://legacy.example/#private-canary".into()),
        ("policy", "invalid".into()),
        ("policy", serde_json::json!({"Auto":null})),
        ("unknown", "private-canary".into()),
    ] {
        let mut registry = native_registry();
        registry["mcpServers"]["both"]["http"][key] = value;
        write_secure_config_fixture(&path, registry.to_string());
        let before = registry_snapshot(&path);
        let output = run_cli_with_home(
            &home,
            &["list", "--config", path.to_str().unwrap(), "-f", "json"],
        );
        assert!(!output.status.success(), "{key}");
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-canary"));
        assert_eq!(registry_snapshot(&path), before);
    }
    // Explicit client profiles must never inherit native bundle semantics.
    write_secure_config_fixture(&path, native_registry().to_string());
    let before = registry_snapshot(&path);
    for (target, _) in CLIENTS {
        let output = run_cli_with_home(
            &home,
            &[
                "list",
                "--config",
                path.to_str().unwrap(),
                "--target",
                target,
                "-f",
                "json",
            ],
        );
        assert!(!output.status.success(), "{target}");
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-canary"));
        assert_eq!(registry_snapshot(&path), before);
    }
}

#[test]
fn list_recognizes_client_file_dialects() {
    let home = mktemp_home("list-dialects");
    create_secure_fixture_directory(&home, &home.join(".vscode"));
    for (file, source, target, transport) in [
        (
            "native.toml",
            "[mcp_servers.probe]\ncommand='/bin/echo'\nenv={X='private-canary'}",
            None,
            "stdio",
        ),
        (
            "native.TOML",
            "[mcp_servers.probe]\ntype='http'\nurl='https://example.invalid/private-canary'",
            None,
            "streamable-http",
        ),
        (
            "native.json",
            r#"{"mcp_servers":{"probe":{"type":"stdio","command":"/bin/echo"}}}"#,
            None,
            "stdio",
        ),
        (
            ".vscode/mcp.json",
            r#"{"servers":{/*private-canary*/"probe":{"type":"stdio","command":"/bin/echo",},},}"#,
            None,
            "stdio",
        ),
        (
            "editor.JSONC",
            "\u{feff}{//comment\n\"servers\":{\"probe\":{\"type\":\"http\",\"url\":\"https://example.invalid/private-canary\",}}}",
            None,
            "streamable-http",
        ),
        (
            "cursor.jsonc",
            r#"{/*editor*/"mcpServers":{"probe":{"command":"/bin/echo","envFile":".env",}}}"#,
            Some("cursor"),
            "stdio",
        ),
    ] {
        let path = home.join(file);
        write_secure_config_fixture(&path, source);
        let before = registry_snapshot(&path);
        let mut args = vec!["list", "--config", path.to_str().unwrap(), "-f", "json"];
        if let Some(target) = target {
            args.extend(["--target", target]);
        }
        let output = run_cli_with_home(&home, &args);
        assert!(output.status.success(), "{file}: {}", stderr_str(&output));
        assert_eq!(registry_snapshot(&path), before);
        assert!(!stdout_str(&output).contains("private-canary"));
        assert!(!stderr_str(&output).contains("private-canary"));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        let entry = &result["servers"][0];
        assert_eq!(entry["name"], "probe");
        assert_eq!(entry["transport"], transport);
        if transport == "stdio" {
            assert_eq!(entry["command"], "/bin/echo");
        } else {
            assert_eq!(
                entry["endpoint"],
                "https://example.invalid/<redacted-route>"
            );
        }
    }
}

#[test]
fn list_refuses_ambiguous_dialect_controls() {
    let home = mktemp_home("list-invalid-dialects");
    create_secure_fixture_directory(&home, &home.join(".vscode"));
    for (file, source) in [
        ("native.toml", "[mcp_servers]\n[mcpServers]"),
        ("native.json", r#"{"mcp_servers":{},"mcpServers":{}}"#),
        (
            "native.json",
            r#"{"servers":{/*comment*/"probe":{"command":"s"}}}"#,
        ),
        ("native.jsonc", r#"{"servers":{}/*private-canary"#),
        (
            "native.jsonc",
            r#"{"servers":{"probe":{"command":"s","env":{"KEY":"private-canary","K\u0045Y":"v"}}}}"#,
        ),
        (
            "native.jsonc",
            r#"{"servers":{"probe":{"command":"s","env":{"$serde_json::private::Number":"1"}}}}"#,
        ),
        (
            ".vscode/mcp.json",
            r#"{"servers":{"probe":{"command":"\u0024{input:private-canary}"}}}"#,
        ),
        (
            ".vscode/mcp.json",
            r#"{"servers":{},"inputs":[{"id":"private-canary"}]}"#,
        ),
    ] {
        let path = home.join(file);
        write_secure_config_fixture(&path, source);
        let before = registry_snapshot(&path);
        let output = run_cli_with_home(
            &home,
            &["list", "--config", path.to_str().unwrap(), "-f", "json"],
        );
        assert!(!output.status.success(), "{file}");
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-canary"));
        assert_eq!(registry_snapshot(&path), before, "{file}");
        if file == ".vscode/mcp.json" {
            let targeted = run_cli_with_home(
                &home,
                &[
                    "list",
                    "--config",
                    path.to_str().unwrap(),
                    "--target",
                    "cursor",
                ],
            );
            assert!(!targeted.status.success());
            assert!(targeted.stdout.is_empty());
            assert!(!stderr_str(&targeted).contains("private-canary"));
            assert!(stderr_str(&targeted).contains("unsupported VS Code configuration"));
            assert_eq!(registry_snapshot(&path), before);
        }
    }

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        for source in [
            r#"{"mcp_servers":{}}"#,
            r#"{"mcp_servers":{},"mcpServers":{}}"#,
        ] {
            write_secure_config_fixture(&path, source);
            let before = registry_snapshot(&path);
            let install = install_args(target);
            let list = ["list", "--target", target, "-f", "json"];
            for args in [&install[..], &list[..]] {
                let output = run_cli_with_home(&home, args);
                assert!(!output.status.success(), "{target}");
                assert!(stderr_str(&output).contains("mcp_servers"));
                assert_eq!(registry_snapshot(&path), before, "{target}");
            }
        }
    }
}

#[test]
fn list_targeted_toml_uses_the_selected_client_profile() {
    let home = mktemp_home("toml-target");
    let path = home.join("client.toml");
    let json_path = home.join("client.json");
    for (target, transport, entry) in [
        (
            "claude",
            "stdio",
            "type='stdio'\ncommand='/bin/echo'\nargs=['private-canary']",
        ),
        (
            "cursor",
            "stdio",
            "command='/bin/echo'\nenvFile='.env'\nenv={X='private-canary'}",
        ),
        (
            "cursor",
            "streamable-http",
            "type='http'\nurl='https://example.invalid/private-canary'\nheaders={X='private-canary'}",
        ),
        (
            "cline",
            "stdio",
            "timeout=60\n[mcpServers.probe.transport]\ntype='stdio'\ncommand='/bin/echo'\nenv={X='private-canary'}",
        ),
        (
            "cline",
            "streamable-http",
            "[mcpServers.probe.transport]\ntype='streamableHttp'\nurl='https://example.invalid/private-canary'",
        ),
    ] {
        let table = format!("[mcpServers.probe]\n{entry}");
        let value: toml::Value = toml::from_str(&table).unwrap();
        write_secure_config_fixture(&json_path, serde_json::to_vec(&value).unwrap());
        write_secure_config_fixture(&path, format!("release=2026-01-01\n{table}"));
        let list = |file: &Path| {
            let before = registry_snapshot(file);
            let output = run_cli_with_home(
                &home,
                &[
                    "list",
                    "--config",
                    file.to_str().unwrap(),
                    "--target",
                    target,
                    "-f",
                    "json",
                ],
            );
            assert_eq!(registry_snapshot(file), before);
            assert!(!stdout_str(&output).contains("private-canary"));
            assert!(!stderr_str(&output).contains("private-canary"));
            assert!(output.status.success(), "{target}: {}", stderr_str(&output));
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let result = list(&path);
        assert_eq!(result, list(&json_path));
        assert_eq!(result["servers"][0]["name"], "probe");
        assert_eq!(result["servers"][0]["transport"], transport);
        if transport == "stdio" {
            assert_eq!(result["servers"][0]["command"], "/bin/echo");
        } else {
            assert_eq!(
                result["servers"][0]["endpoint"],
                "https://example.invalid/<redacted-route>"
            );
        }
    }
}

#[test]
fn list_targeted_toml_rejects_lossy_or_invalid_entries() {
    let home = mktemp_home("toml-invalid");
    let path = home.join("client.toml");
    for (target, extra) in [
        ("cline", "metadata={value=nan}"),
        ("cline", "metadata={value=inf}"),
        ("cline", "metadata={value=2026-01-01}"),
        ("cline", "metadata={'$serde_json::private::Number'='123'}"),
        ("cline", "timeout=3601"),
        ("cursor", "envFile=''"),
        ("claude", "envFile='.env'"),
    ] {
        write_secure_config_fixture(
            &path,
            format!("[mcpServers.probe]\ncommand='/bin/echo'\nenv={{X='private-canary'}}\n{extra}"),
        );
        let before = registry_snapshot(&path);
        let output = run_cli_with_home(
            &home,
            &[
                "list",
                "--config",
                path.to_str().unwrap(),
                "--target",
                target,
                "-f",
                "json",
            ],
        );
        assert!(!output.status.success(), "{target} accepted {extra}");
        assert!(output.stdout.is_empty());
        assert!(!stderr_str(&output).contains("private-canary"));
        assert_eq!(registry_snapshot(&path), before);
    }
}

#[test]
fn install_environment_limit_is_checked_after_policy_merge() {
    for (target, client_path) in CLIENTS {
        for (count, replace_policy) in [(255, false), (255, true), (256, false)] {
            let (home, path) = private_registry(target, client_path);
            create_secure_fixture_directory(&home, path.parent().unwrap());
            let mut env = serde_json::Map::new();
            for index in 0..count {
                env.insert(format!("K{index}"), serde_json::json!("private-value"));
            }
            if replace_policy {
                env.insert("FASTMCP_PROTOCOL_POLICY".into(), serde_json::json!("auto"));
            }
            let transport = serde_json::json!({"type":"stdio","command":"/bin/echo","env":env});
            let entry = if target == "cline" {
                serde_json::json!({"transport": transport})
            } else {
                transport
            };
            let doc = serde_json::json!({"mcpServers":{"probe":entry}});
            write_secure_config_fixture(&path, doc.to_string());
            let list = ["list", "--target", target, "--format", "json"];
            assert!(run_cli_with_home(&home, &list).status.success(), "{target}");
            let before = registry_snapshot(&path);
            let preview = run_cli_with_home(&home, &preview_args(target));
            assert!(!stdout_str(&preview).contains("private-value"));
            assert!(!stderr_str(&preview).contains("private-value"));
            assert_eq!(registry_snapshot(&path), before);
            if count == 256 {
                assert!(!preview.status.success(), "{target}");
                assert!(preview.stdout.is_empty());
                assert!(stderr_str(&preview).contains("environment contains more than 256"));
            } else {
                let transport = preview_transport(&preview, target);
                assert_eq!(transport["env"].as_object().unwrap().len(), 256);
                assert_eq!(transport["env"]["K254"], "<redacted>");
                assert_eq!(transport["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
            }
            let output = run_cli_with_home(&home, &install_args(target));
            assert!(!stdout_str(&output).contains("private-value"));
            assert!(!stderr_str(&output).contains("private-value"));
            if count == 256 {
                assert!(!output.status.success(), "{target}");
                assert!(stderr_str(&output).contains("environment contains more than 256"));
                assert_eq!(registry_snapshot(&path), before, "{target}");
            } else {
                assert!(output.status.success(), "{target}");
                let saved: serde_json::Value =
                    serde_json::from_str(&read_to_string(&path)).unwrap();
                let entry = &saved["mcpServers"]["probe"];
                let env = &entry.get("transport").unwrap_or(entry)["env"];
                assert_eq!(env.as_object().unwrap().len(), 256);
                assert_eq!(env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
                assert_eq!(env["K254"], "private-value");
                let installed = registry_snapshot(&path);
                let repeated = run_cli_with_home(&home, &install_args(target));
                assert!(repeated.status.success(), "{target}");
                assert_eq!(registry_snapshot(&path), installed, "{target}");
            }
            assert!(run_cli_with_home(&home, &list).status.success(), "{target}");
        }
    }
}

#[test]
fn install_and_list_refuse_unusable_stdio_launch_fields() {
    use serde_json::json;

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let list = ["list", "--target", target, "--format", "json", "--verbose"];
        let mut install = install_args(target).to_vec();
        install.extend(["--cwd", "Montréal office", "--", "", "chapter=2"]);
        let installed = run_cli_with_home(&home, &install);
        assert!(installed.status.success(), "{}", stderr_str(&installed));
        let valid: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        let entry = &valid["mcpServers"]["probe"];
        let launch = entry.get("transport").unwrap_or(entry);
        assert_eq!(launch["command"], "/bin/echo");
        assert_eq!(launch["args"], json!(["", "chapter=2"]));
        assert_eq!(launch["cwd"], "Montréal office");
        let listed = run_cli_with_home(&home, &list);
        assert!(listed.status.success(), "{}", stderr_str(&listed));
        let output: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        assert_eq!(output["servers"][0]["name"], "probe");

        // Change just one field of the actual installed config. Neither list
        // nor a same-name reinstall may print or replace this invalid entry.
        for (field, value) in [
            ("command", json!("private-command\0suffix")),
            ("args", json!(["", "private-argument\0suffix"])),
            ("cwd", json!("private-directory\0suffix")),
            ("cwd", json!("")),
        ] {
            let mut malformed = valid.clone();
            let entry = &mut malformed["mcpServers"]["probe"];
            if target == "cline" {
                entry["transport"][field] = value;
            } else {
                entry[field] = value;
            }
            write_secure_config_fixture(&path, malformed.to_string());
            let before = registry_snapshot(&path);
            for args in [&list[..], &install[..]] {
                let failed = run_cli_with_home(&home, args);
                assert!(!failed.status.success(), "{target} {field} {}", args[0]);
                assert!(failed.stdout.is_empty());
                assert!(!stderr_str(&failed).contains("private-"));
                assert_eq!(registry_snapshot(&path), before);
            }
        }
    }
}

#[test]
fn install_and_list_require_process_representable_environment_entries() {
    use serde_json::json;

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let seed = |key: &str, value: &str| {
            let transport = json!({
                "type": "stdio", "command": "/bin/echo", "env": {(key): value}
            });
            let entry = if target == "cline" {
                json!({"transport": transport})
            } else {
                transport
            };
            write_secure_config_fixture(&path, json!({"mcpServers": {"probe": entry}}).to_string());
        };
        let list = ["list", "--target", target, "--format", "json", "--verbose"];
        let install = install_args(target);
        for (key, value) in [
            ("", "private-value"),
            ("MCP_PROJECT=private-key", "private-value"),
            ("MCP_PROJECT\0private-key", "private-value"),
            ("MCP_PROJECT", "private-value\0suffix"),
            ("FASTMCP_PROTOCOL_POLICY", "private-value\0suffix"),
        ] {
            seed(key, value);
            let before = registry_snapshot(&path);
            for args in [&list[..], &install[..]] {
                let output = run_cli_with_home(&home, args);
                assert!(!output.status.success(), "{target} {}", args[0]);
                assert!(output.stdout.is_empty(), "{target} {}", args[0]);
                let error = stderr_str(&output);
                assert!(!error.contains("private-"));
                assert!(
                    error.contains("invalid stdio environment entry"),
                    "{target}"
                );
                assert_eq!(registry_snapshot(&path), before, "{target} {}", args[0]);
            }
        }

        let value = "Montréal office/phase=2";
        seed("MCP_PROJECT", value);
        let installed = run_cli_with_home(&home, &install);
        assert!(installed.status.success(), "{}", stderr_str(&installed));
        let saved: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        let entry = &saved["mcpServers"]["probe"];
        let env = &entry.get("transport").unwrap_or(entry)["env"];
        assert_eq!(env["MCP_PROJECT"], value);
        assert_eq!(env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
        let output = run_cli_with_home(&home, &list);
        assert!(output.status.success(), "{}", stderr_str(&output));
        let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(listed["servers"][0]["env"]["MCP_PROJECT"], "<redacted>");
        assert!(!stdout_str(&output).contains(value));
    }
}

#[test]
fn list_refuses_invalid_stdio_policy_until_install_repairs_it() {
    use fastmcp_client::mcp_config::McpConfig;
    use serde_json::{Value, json};

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let entry = |policy: &str| {
            let launch = json!({
                "type": "stdio", "command": "/bin/echo",
                "env": {"FASTMCP_PROTOCOL_POLICY": policy, "KEEP": "private-value"}
            });
            if target == "cline" {
                json!({"transport": launch})
            } else {
                launch
            }
        };
        let registry = json!({"mcpServers": {
            "first": entry("modern-only"), "probe": entry("private-typo")
        }});
        write_secure_config_fixture(&path, registry.to_string());
        let before = registry_snapshot(&path);
        let error = McpConfig::from_file(&path).unwrap_err();
        assert!(!error.to_string().contains("private-"));
        let custom = [
            "list",
            "--config",
            path.to_str().unwrap(),
            "-f",
            "json",
            "--verbose",
        ];
        let targeted = ["list", "--target", target, "-f", "json", "--verbose"];
        for args in [custom, targeted] {
            let output = run_cli_with_home(&home, &args);
            assert!(!output.status.success(), "{target}");
            assert!(output.stdout.is_empty(), "{target}");
            assert!(!stderr_str(&output).contains("private-"));
            assert_eq!(registry_snapshot(&path), before);
        }

        let preview = run_cli_with_home(&home, &preview_args(target));
        assert!(stdout_str(&preview).starts_with("Dry-run: proposed update"));
        assert!(!stdout_str(&preview).contains("private-"));
        assert!(!stderr_str(&preview).contains("private-"));
        let projected = preview_transport(&preview, target);
        assert_eq!(projected["env"]["FASTMCP_PROTOCOL_POLICY"], "<redacted>");
        assert_eq!(registry_snapshot(&path), before);
        let installed = run_cli_with_home(&home, &install_args(target));
        assert!(installed.status.success(), "{}", stderr_str(&installed));
        assert!(!stdout_str(&installed).contains("private-"));
        assert!(!stderr_str(&installed).contains("private-"));
        let saved = registry_snapshot(&path);
        let document: Value = serde_json::from_slice(&saved.0).unwrap();
        assert_eq!(
            document["mcpServers"]["first"],
            registry["mcpServers"]["first"]
        );
        let config = McpConfig::from_file(&path).unwrap();
        let server = config.get_server("probe").unwrap();
        assert_eq!(server.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
        assert_eq!(server.env["KEEP"], "private-value");
        for args in [custom, targeted] {
            let output = run_cli_with_home(&home, &args);
            assert!(output.status.success(), "{}", stderr_str(&output));
            assert!(!stdout_str(&output).contains("private-"));
            assert!(!stderr_str(&output).contains("private-"));
            let listed: Value = serde_json::from_slice(&output.stdout).unwrap();
            let rows = listed["servers"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            let probe = rows.iter().find(|row| row["name"] == "probe").unwrap();
            assert_eq!(probe["env"], projected["env"]);
            assert_eq!(registry_snapshot(&path), saved);
        }
    }
}

#[test]
fn install_rejects_malformed_environment_without_mutation() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        for fields in [
            serde_json::json!({"env":["private-value"]}),
            serde_json::json!({"env":{"KEEP":"private-value","INVALID":123}}),
            serde_json::json!({"env":{"FASTMCP_PROTOCOL_POLICY":["private-value"]}}),
            serde_json::json!({"disabled":"private-value"}),
            serde_json::json!({"args":["private-value",1]}),
            serde_json::json!({"cwd":["private-value"]}),
            serde_json::json!({"command":["private-value"]}),
            serde_json::json!({"url":["private-value"]}),
            serde_json::json!({"headers":{"X":["private-value"]}}),
            serde_json::json!({"auth":"private-value"}),
        ] {
            let mut entry = serde_json::json!({"command":"/bin/echo"});
            entry
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let doc = serde_json::json!({"mcpServers":{"probe":entry}});
            write_secure_config_fixture(&path, doc.to_string());
            let before = registry_snapshot(&path);
            let output = run_cli_with_home(&home, &install_args(target));
            assert!(!output.status.success(), "{target}");
            assert!(!stdout_str(&output).contains("private-value"));
            assert!(!stderr_str(&output).contains("private-value"));
            assert_eq!(registry_snapshot(&path), before, "{target}");
        }
    }
}

#[test]
fn install_cline_merges_disjoint_environment_and_refuses_conflicts() {
    for shared in ["private-value", "private-conflict"] {
        let (home, path) = private_registry("cline", cline_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let doc = serde_json::json!({"mcpServers":{"probe":{
            "env":{"FLAT":"a","SHARED":"private-value","FASTMCP_PROTOCOL_POLICY":"auto"},
            "transport":{"type":"stdio","command":"/bin/echo",
                "env":{"NESTED":"b","SHARED":shared,"FASTMCP_PROTOCOL_POLICY":"legacy-only"}}
        }}});
        write_secure_config_fixture(&path, doc.to_string());
        let before = registry_snapshot(&path);
        let preview = run_cli_with_home(&home, &preview_args("cline"));
        assert_eq!(registry_snapshot(&path), before);
        assert!(!stdout_str(&preview).contains("private-"));
        assert!(!stderr_str(&preview).contains("private-"));
        let output = run_cli_with_home(&home, &install_args("cline"));
        assert!(!stdout_str(&output).contains("private-"));
        assert!(!stderr_str(&output).contains("private-"));
        if shared == "private-conflict" {
            assert!(!preview.status.success());
            assert!(preview.stdout.is_empty());
            assert!(stderr_str(&preview).contains("conflicting flat and nested"));
            assert!(!output.status.success());
            assert!(stderr_str(&output).contains("conflicting flat and nested"));
            assert_eq!(registry_snapshot(&path), before);
        } else {
            let transport = preview_transport(&preview, "cline");
            assert_eq!(
                transport["env"],
                serde_json::json!({
                    "FLAT":"<redacted>", "NESTED":"<redacted>", "SHARED":"<redacted>",
                    "FASTMCP_PROTOCOL_POLICY":"<redacted>"
                })
            );
            assert!(output.status.success());
            let saved: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
            let entry = &saved["mcpServers"]["probe"];
            assert!(entry.get("env").is_none());
            assert_eq!(
                entry["transport"]["env"],
                serde_json::json!({"FLAT":"a","NESTED":"b","SHARED":"private-value",
                    "FASTMCP_PROTOCOL_POLICY":"modern-only"})
            );
            let list = run_cli_with_home(&home, &["list", "--target", "cline", "--format", "json"]);
            assert!(list.status.success());
        }
    }
}

#[test]
fn list_discovers_native_user_registry_without_changing_explicit_selection() {
    let home = mktemp_home("user-registry");
    let user = home.join(".config/mcp/config.json");
    let project = home.join("mcp.json");
    create_secure_fixture_directory(&home, user.parent().unwrap());
    let mut registry = native_registry();
    let local = &mut registry["mcpServers"]["local"];
    local["command"] = "/bin/sh".into();
    local["args"] = serde_json::json!(["-c", "printf ran > unexpected-user-launch"]);
    write_secure_config_fixture(&user, registry.to_string());
    write_secure_config_fixture(
        &project,
        r#"{"servers":{"local":{"command":"project-command"}}}"#,
    );
    let before = registry_snapshot(&user);
    for format in ["json", "yaml", "table"] {
        let output = run_cli_with_home(&home, &["list", "-v", "-f", format]);
        assert!(output.status.success());
        assert!(!stdout_str(&output).contains("private-canary"));
        assert!(!stderr_str(&output).contains("private-canary"));
        assert!(!stderr_str(&output).contains("failed to load"));
        if format == "table" {
            assert!(stdout_str(&output).contains("FastMCP (user)"));
            assert!(stdout_str(&output).contains("modern.example"));
            continue;
        }
        let document: serde_json::Value = if format == "json" {
            serde_json::from_slice(&output.stdout).unwrap()
        } else {
            serde_yaml::from_slice(&output.stdout).unwrap()
        };
        let rows = document["servers"].as_array().unwrap();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0]["source"], "Project (mcp.json)");
        assert_eq!(rows[0]["name"], "local");
        assert_eq!(rows[0]["command"], "project-command");
        let expected = [
            ("both", "stdio"),
            ("both", "streamable-http"),
            ("both", "sse"),
            ("local", "stdio"),
            ("remote", "streamable-http"),
        ];
        for (row, (name, transport)) in rows[1..].iter().zip(expected) {
            assert_eq!(row["source"], "FastMCP (user)");
            assert_eq!(row["name"], name);
            assert_eq!(row["transport"], transport);
            assert_eq!(row["enabled"], name != "both");
        }
        assert_eq!(rows[4]["env"]["TOKEN"], "<redacted>");
        assert_eq!(rows[4]["command"], "/bin/sh");
        assert_eq!(document["redacted"], true);
        assert_eq!(document["truncated"], false);
    }
    for (flag, value, count) in [
        ("--target", "cursor", 0),
        ("--config", project.to_str().unwrap(), 1),
    ] {
        let output = run_cli_with_home(&home, &["list", flag, value, "-f", "json"]);
        assert!(output.status.success());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), count);
        assert!(!stdout_str(&output).contains("FastMCP (user)"));
    }
    assert!(!home.join("unexpected-user-launch").exists());
    assert_eq!(registry_snapshot(&user), before);
}

#[test]
fn list_isolates_a_rejected_user_registry_and_keeps_project_rows() {
    let home = mktemp_home("invalid-user-registry");
    let user = home.join(".config/mcp/config.json");
    create_secure_fixture_directory(&home, user.parent().unwrap());
    write_secure_config_fixture(
        &home.join("mcp.json"),
        r#"{"servers":{"project":{"command":"/bin/echo"}}}"#,
    );
    let list = || run_cli_with_home(&home, &["list", "-f", "json"]);
    let absent = list();
    assert!(absent.status.success());
    assert!(!stderr_str(&absent).contains("failed to load user config"));
    let mut bytes = br#"{"mcpServers":{"first":{"command":"/bin/echo"}}}"#.to_vec();
    bytes.resize(1024 * 1024, b' ');
    write_secure_config_fixture(&user, &bytes);
    let exact = list();
    assert!(exact.status.success());
    let result: serde_json::Value = serde_json::from_slice(&exact.stdout).unwrap();
    assert_eq!(result["servers"].as_array().unwrap().len(), 2);
    assert_eq!(result["servers"][1]["name"], "first");
    bytes.push(b' ');
    for invalid in [
        bytes,
        br#"{"mcpServers":{"first":{"command":"ok"},"private-canary":{"command":" "}}}"#.to_vec(),
    ] {
        write_secure_config_fixture(&user, invalid);
        let before = registry_snapshot(&user);
        let output = list();
        assert!(output.status.success());
        assert!(stderr_str(&output).contains("failed to load user config"));
        assert!(!stderr_str(&output).contains("private-canary"));
        assert!(!stdout_str(&output).contains("private-canary"));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], "project");
        let explicit = run_cli_with_home(&home, &["list", "--target", "cursor"]);
        assert!(explicit.status.success());
        assert!(!stderr_str(&explicit).contains("failed to load user config"));
        assert_eq!(registry_snapshot(&user), before);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn list_prefers_absolute_xdg_for_the_native_user_registry() {
    let home = mktemp_home("user-registry-xdg");
    let xdg = home.join("alternate");
    for (base, name) in [(home.join(".config"), "fallback"), (xdg.clone(), "xdg")] {
        let path = base.join("mcp/config.json");
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let document = serde_json::json!({"mcpServers":{(name):{"command":"/bin/echo"}}});
        write_secure_config_fixture(&path, document.to_string());
    }
    let relative = Path::new("alternate");
    for (base, name) in [(xdg.as_path(), "xdg"), (relative, "fallback")] {
        let output = run_cli_with_config_home(&home, base, &["list", "-f", "json"]);
        assert!(output.status.success());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], name);
        assert_eq!(result["servers"][0]["source"], "FastMCP (user)");
    }
}

#[test]
fn list_discovers_client_project_registries_without_changing_explicit_selection() {
    let (home, cursor) = private_registry("cursor", cursor_path);
    let installed = run_cli_with_home(&home, &install_args("cursor"));
    assert!(installed.status.success(), "{}", stderr_str(&installed));
    let root = home.join("mcp.json");
    let native = home.join(".mcp/config.json");
    let vscode = home.join(".vscode/mcp.json");
    create_secure_fixture_directory(&home, native.parent().unwrap());
    create_secure_fixture_directory(&home, vscode.parent().unwrap());
    write_secure_config_fixture(&root, r#"{"servers":{"root":{"command":"root-server"}}}"#);
    write_secure_config_fixture(&native, native_registry().to_string());
    write_secure_config_fixture(
        &vscode,
        r#"{"servers":{/* local duplicate */"local":{
            "command":"/bin/sh","args":["-c","printf ran > unexpected-launch"],
        },},}"#,
    );
    let paths = [&cursor, &root, &native, &vscode];
    let before = paths.map(|path| registry_snapshot(path));
    let output = run_cli_with_home(&home, &["list", "--format", "json", "--verbose"]);
    assert!(!stdout_str(&output).contains("private-canary"));
    assert!(!stderr_str(&output).contains("private-canary"));
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(!stderr_str(&output).contains("failed to load project config"));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = result["servers"].as_array().unwrap();
    let expected = [
        ("Cursor", "probe", "stdio"),
        ("Project (mcp.json)", "root", "stdio"),
        ("Project (.mcp/config.json)", "both", "stdio"),
        ("Project (.mcp/config.json)", "both", "streamable-http"),
        ("Project (.mcp/config.json)", "both", "sse"),
        ("Project (.mcp/config.json)", "local", "stdio"),
        ("Project (.mcp/config.json)", "remote", "streamable-http"),
        ("Project (.vscode/mcp.json)", "local", "stdio"),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, (source, name, transport)) in rows.iter().zip(expected) {
        assert_eq!(row["source"], source);
        assert_eq!(row["name"], name);
        assert_eq!(row["transport"], transport);
        assert_eq!(row["enabled"], name != "both");
    }
    assert_eq!(
        rows[3]["endpoint"],
        "https://modern.example/<redacted-route>"
    );
    assert_eq!(
        rows[4]["endpoint"],
        "https://legacy.example/<redacted-route>"
    );
    assert_eq!(rows[5]["env"]["TOKEN"], "<redacted>");
    assert_eq!(rows[7]["command"], "/bin/sh");
    assert_eq!(result["redacted"], true);

    for (flag, value, name) in [
        ("--target", "cursor", "probe"),
        ("--config", root.to_str().unwrap(), "root"),
    ] {
        let selected = run_cli_with_home(&home, &["list", flag, value, "-f", "json"]);
        assert!(selected.status.success(), "{}", stderr_str(&selected));
        let result: serde_json::Value = serde_json::from_slice(&selected.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], name);
    }
    assert!(!home.join("unexpected-launch").exists());
    assert_eq!(paths.map(|path| registry_snapshot(path)), before);
}

#[test]
fn list_isolates_invalid_project_registries_without_partial_rows() {
    let home = mktemp_home("project-invalid");
    let native = home.join(".mcp/config.json");
    let vscode = home.join(".vscode/mcp.json");
    create_secure_fixture_directory(&home, native.parent().unwrap());
    create_secure_fixture_directory(&home, vscode.parent().unwrap());
    // The three native servers contribute five transports. Fill the rest,
    // then add only whitespace to reach the exact byte limit.
    let mut expanded = native_registry();
    let registry = expanded["mcpServers"].as_object_mut().unwrap();
    for index in 0..251 {
        registry.insert(
            format!("cmd-{index}"),
            serde_json::json!({"command":"/bin/echo"}),
        );
    }
    let mut oversized = expanded.to_string().into_bytes();
    oversized.resize(1024 * 1024, b' ');
    write_secure_config_fixture(&native, &oversized);
    let accepted = run_cli_with_home(&home, &["list", "--format", "json"]);
    assert!(accepted.status.success());
    assert!(!stderr_str(&accepted).contains("failed to load project config"));
    let result: serde_json::Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(result["servers"].as_array().unwrap().len(), 256);
    assert_eq!(result["servers"][255]["name"], "remote");
    assert!(!stdout_str(&accepted).contains("private-canary"));

    // Independently cross each limit. The extra server still leaves only
    // 255 names, so rejection must count the expanded transports.
    oversized.push(b' ');
    expanded["mcpServers"]["extra"] = serde_json::json!({"command":"extra"});
    write_secure_config_fixture(
        &vscode,
        r#"{"servers":{"survivor":{"command":"/bin/echo"},}}"#,
    );
    let survivor = registry_snapshot(&vscode);
    for contents in [
        br#"{"servers":{"private-canary":"#.to_vec(),
        br#"{"servers":{"partial":{"command":"ok"},"private-canary":{"command":" "}}}"#.to_vec(),
        br#"{"servers":{"a":{"command":"first"},"\u0061":{"command":"second"}}}"#.to_vec(),
        br#"{"servers":{"a":{"command":"first"}},"mcpServers":{}}"#.to_vec(),
        br#"{"mcpServers":{"a":["stdio","private-canary"]}}"#.to_vec(),
        br#"{"mcpServers":{},"extra":[{"k":"private-canary","\u006b":"second"}]}"#.to_vec(),
        br#"{"mcpServers":{},"extra":{"\u0024serde_json::private::RawValue":"1"}}"#.to_vec(),
        oversized,
        expanded.to_string().into_bytes(),
    ] {
        write_secure_config_fixture(&native, contents);
        let before = registry_snapshot(&native);
        let output = run_cli_with_home(&home, &["list", "--format", "json"]);
        assert!(!stdout_str(&output).contains("private-canary"));
        assert!(!stderr_str(&output).contains("private-canary"));
        assert!(output.status.success());
        assert!(stderr_str(&output).contains("failed to load project config at .mcp/config.json"));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["servers"].as_array().unwrap().len(), 1);
        assert_eq!(result["servers"][0]["name"], "survivor");
        assert_eq!(registry_snapshot(&native), before);
        assert_eq!(registry_snapshot(&vscode), survivor);
    }
}

#[test]
fn list_skips_unreadable_project_paths_without_opening_a_fifo() {
    use std::os::unix::fs::FileTypeExt as _;

    let home = mktemp_home("project-special");
    let fifo = home.join(".mcp/config.json");
    create_secure_fixture_directory(&home, fifo.parent().unwrap());
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let shared = home.join("shared");
    create_secure_fixture_directory(&home, &shared);
    write_secure_config_fixture(
        &shared.join("mcp.json"),
        r#"{"servers":{"decoy":{"command":"unreachable"}}}"#,
    );
    std::os::unix::fs::symlink(&shared, home.join(".vscode")).unwrap();
    write_secure_config_fixture(
        &home.join("mcp.toml"),
        "[servers.survivor]\ncommand='/bin/echo'",
    );
    // No writer. A blocking open would trip the subprocess deadline.
    let output = run_cli_with_home(&home, &["list", "--format", "json"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    for path in [".mcp/config.json", ".vscode/mcp.json"] {
        assert!(stderr_str(&output).contains(&format!("failed to load project config at {path}")));
    }
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["servers"].as_array().unwrap().len(), 1);
    assert_eq!(result["servers"][0]["name"], "survivor");
    assert!(fifo.symlink_metadata().unwrap().file_type().is_fifo());
    assert!(home.join(".vscode").is_symlink());
}

#[test]
fn list_warns_only_for_present_but_unreadable_project_configs() {
    let home = mktemp_home("project-config");
    let args = ["list", "--format", "json"];
    let absent = run_cli_with_home(&home, &args);
    assert!(absent.status.success());
    assert!(!stderr_str(&absent).contains("failed to load project config"));
    std::os::unix::fs::symlink(home.join("missing.json"), home.join("mcp.json")).unwrap();
    write_secure_config_fixture(
        &home.join("mcp.toml"),
        "[servers.local]\ncommand='/bin/echo'",
    );
    let output = run_cli_with_home(&home, &args);
    assert!(output.status.success());
    assert!(stderr_str(&output).contains("failed to load project config"));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["servers"][0]["name"], "local");
    assert!(home.join("mcp.json").is_symlink());
}

#[test]
fn install_list_preserves_unrelated_environment_without_printing_values() {
    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        create_secure_fixture_directory(&home, path.parent().unwrap());
        let transport = serde_json::json!({
            "type": "stdio", "command": "/old", "env": {"KEEP": "private-value"}
        });
        let entry = if target == "cline" {
            serde_json::json!({"transport": transport})
        } else {
            transport
        };
        let document = serde_json::json!({"mcpServers": {"probe": entry}});
        write_secure_config_fixture(&path, document.to_string());
        let before = registry_snapshot(&path);
        let preview = run_cli_with_home(&home, &preview_args(target));
        assert_eq!(registry_snapshot(&path), before);
        assert!(stdout_str(&preview).starts_with("Dry-run: proposed update"));
        let projected = preview_transport(&preview, target);
        assert_eq!(
            projected["env"],
            serde_json::json!({"KEEP":"<redacted>", "FASTMCP_PROTOCOL_POLICY":"<redacted>"})
        );
        let install = run_cli_with_home(&home, &install_args(target));
        assert!(install.status.success(), "{target} merge failed");
        let saved: serde_json::Value = serde_json::from_str(&read_to_string(&path)).unwrap();
        let entry = &saved["mcpServers"]["probe"];
        let environment = &entry.get("transport").unwrap_or(entry)["env"];
        assert_eq!(environment["KEEP"], "private-value");
        assert_eq!(environment["FASTMCP_PROTOCOL_POLICY"], "modern-only");
        let installed = registry_snapshot(&path);
        let repeat = run_cli_with_home(&home, &preview_args(target));
        assert!(stdout_str(&repeat).starts_with("Dry-run: already configured"));
        assert_eq!(preview_transport(&repeat, target), projected);
        assert_eq!(registry_snapshot(&path), installed);
        let list = run_cli_with_home(
            &home,
            &["list", "--target", target, "--format", "json", "-v"],
        );
        assert!(list.status.success(), "{target} list failed");
        let result: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
        assert_eq!(result["servers"][0]["env"]["KEEP"], "<redacted>");
        for output in [preview, install, repeat, list] {
            assert!(!stdout_str(&output).contains("private-value"));
            assert!(!stderr_str(&output).contains("private-value"));
        }
    }
}

#[test]
fn list_isolates_redirected_installed_registries() {
    use std::os::unix::fs::PermissionsExt as _;

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let parent = path.parent().unwrap();
        create_secure_fixture_directory(&home, parent);
        let launch = serde_json::json!({"type":"stdio","command":"/bin/echo"});
        let entry = if target == "cline" {
            serde_json::json!({"transport":launch})
        } else {
            launch
        };
        let document = serde_json::json!({"mcpServers":{"private-canary":entry}});
        write_secure_config_fixture(&path, document.to_string());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let project = home.join("mcp.json");
        write_secure_config_fixture(&project, r#"{"servers":{"local":{"command":"/bin/echo"}}}"#);
        let before = registry_snapshot(&path);
        let list = ["list", "--target", target, "-f", "json"];
        let direct = run_cli_with_home(&home, &list);
        assert!(direct.status.success(), "{target}");
        let result: serde_json::Value = serde_json::from_slice(&direct.stdout).unwrap();
        assert_eq!(result["servers"][0]["name"], "private-canary");
        assert_eq!(registry_snapshot(&path), before);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o400);

        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let shared = run_cli_with_home(&home, &list);
        assert_eq!(shared.status.code(), Some(1), "{target}");
        assert!(shared.stdout.is_empty());
        assert!(stderr_str(&shared).contains("writable by another group"));
        assert!(!stderr_str(&shared).contains("private-canary"));
        assert_eq!(registry_snapshot(&path), before);
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Change only how the installed path reaches this same registry.
        let moved = home.join("moved");
        let detached = home.join("detached");
        std::fs::rename(parent, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, parent).unwrap();
        for dangling in [false, true] {
            let location = if dangling {
                std::fs::rename(&moved, &detached).unwrap();
                &detached
            } else {
                &moved
            };
            let explicit = run_cli_with_home(&home, &list);
            assert_eq!(explicit.status.code(), Some(1), "{target}");
            assert!(explicit.stdout.is_empty());
            let all = run_cli_with_home(&home, &["list", "-f", "json"]);
            assert!(all.status.success(), "{target}");
            assert!(stderr_str(&all).contains("failed to load"));
            for output in [&explicit, &all] {
                let diagnostic = stderr_str(output);
                assert!(diagnostic.contains("non-symlink"), "{diagnostic}");
                assert!(!diagnostic.contains("Refusing to write"));
                assert!(!diagnostic.contains("private-canary"));
                assert!(!stdout_str(output).contains("private-canary"));
            }
            let result: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
            assert_eq!(result["servers"].as_array().unwrap().len(), 1);
            assert_eq!(result["servers"][0]["name"], "local");
            let actual = location.join(path.file_name().unwrap());
            assert_eq!(registry_snapshot(&actual), before);
            assert_eq!(
                actual.metadata().unwrap().permissions().mode() & 0o777,
                0o400
            );
            assert_eq!(std::fs::read_link(parent).unwrap(), moved);
        }
        assert!(!moved.exists());
    }
}

#[test]
fn list_distinguishes_an_absent_client_from_a_dangling_config() {
    let (home, path) = private_registry("cursor", cursor_path);
    let args = ["list", "--target", "cursor", "--format", "json"];
    let absent = run_cli_with_home(&home, &args);
    assert!(absent.status.success());
    let result: serde_json::Value = serde_json::from_slice(&absent.stdout).unwrap();
    assert_eq!(result["servers"], serde_json::json!([]));
    create_secure_fixture_directory(&home, path.parent().unwrap());
    std::os::unix::fs::symlink(home.join("missing.json"), &path).unwrap();
    let invalid = run_cli_with_home(&home, &args);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(path.is_symlink());
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_claude_modifies_config_and_creates_backup() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let home = mktemp_home("install-claude");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());

    let original = r#"{"mcpServers":{"existing":{"command":"x","args":[]}}}"#;
    write_secure_config_fixture(&path, original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let original_metadata = std::fs::metadata(&path).unwrap();

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );
    assert!(output.status.success(), "stderr: {}", stderr_str(&output));

    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(bak.exists(), "expected backup file {bak:?} to exist");
    assert_eq!(read_to_string(&bak), original);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let installed_metadata = std::fs::metadata(&path).unwrap();
    let backup_metadata = std::fs::metadata(&bak).unwrap();
    assert_eq!(installed_metadata.uid(), original_metadata.uid());
    assert_eq!(installed_metadata.gid(), original_metadata.gid());
    assert_eq!(backup_metadata.uid(), original_metadata.uid());
    assert_eq!(backup_metadata.gid(), original_metadata.gid());

    let new_content = read_to_string(&path);
    let json: serde_json::Value = serde_json::from_str(&new_content).unwrap();
    let servers = json
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .expect("mcpServers must be an object");
    assert!(servers.contains_key("existing"));
    assert!(servers.contains_key("my-server"));
    assert!(servers["my-server"].get("cwd").is_none());

    let first_install_bytes = std::fs::read(&path).expect("read first installed config");
    let second_output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );
    assert!(
        second_output.status.success(),
        "stderr: {}",
        stderr_str(&second_output)
    );
    assert!(stdout_str(&second_output).contains("no changes or backup were needed"));
    assert_eq!(
        std::fs::read(&path).expect("read idempotent installed config"),
        first_install_bytes
    );
    assert_eq!(read_to_string(&bak), original);
    let second_backup = PathBuf::from(format!("{}.bak.1", path.display()));
    assert!(
        !second_backup.exists(),
        "idempotent install must not create another backup"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_semantic_noop_preserves_noncanonical_bytes_without_backup() {
    let home = mktemp_home("install-semantic-noop");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"my-server":{"env":{"FASTMCP_PROTOCOL_POLICY":"auto"},"command":"/bin/echo"}},"metadata":{"format":"keep-me"}}"#;
    write_secure_config_fixture(&path, original);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(output.status.success(), "stderr: {}", stderr_str(&output));
    assert!(stdout_str(&output).contains("no changes or backup were needed"));
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let backup = PathBuf::from(format!("{}.bak", path.display()));
    assert!(!backup.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_uses_a_versioned_backup_without_overwriting_the_primary() {
    let home = mktemp_home("install-versioned-backup");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    let primary_backup_contents = b"preexisting backup must remain unchanged";
    write_secure_config_fixture(&path, original);
    let primary_backup = PathBuf::from(format!("{}.bak", path.display()));
    write_secure_config_fixture(&primary_backup, primary_backup_contents);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(output.status.success(), "stderr: {}", stderr_str(&output));
    assert_eq!(
        std::fs::read(&primary_backup).unwrap(),
        primary_backup_contents
    );
    let versioned_backup = PathBuf::from(format!("{}.bak.1", path.display()));
    assert_eq!(std::fs::read(&versioned_backup).unwrap(), original);
}

#[test]
fn e2e_install_rejects_multiply_linked_config_without_mutation() {
    let home = mktemp_home("install-hardlink");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&path, original);
    let alias = path.with_file_name("linked-config.json");
    std::fs::hard_link(&path, &alias).unwrap();
    let before = registry_snapshot(&path);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("multiply linked"));
    assert_eq!(registry_snapshot(&path), before);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(std::fs::read(&alias).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[test]
fn e2e_install_rejects_special_mode_bits_without_mutation() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = mktemp_home("install-special-mode");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&path, original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4640)).unwrap();
    let before = registry_snapshot(&path);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("set-user-ID"));
    assert_eq!(registry_snapshot(&path), before);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[test]
fn e2e_install_rejects_group_writable_config_without_mutation() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = mktemp_home("install-group-writable");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&path, original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    let before = registry_snapshot(&path);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("group-writable"));
    assert_eq!(registry_snapshot(&path), before);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[test]
fn e2e_install_rejects_unprotected_shared_parent_without_mutation() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = mktemp_home("install-shared-parent");
    let path = claude_path(&home);
    let parent = path.parent().unwrap();
    create_secure_fixture_directory(&home, parent);
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&path, original);
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    let before = registry_snapshot(&path);
    let install = ["install", "my-server", "/bin/echo", "--target", "claude"];
    let mut preview = install.to_vec();
    preview.push("--dry-run");
    for args in [&preview[..], &install] {
        let output = run_cli_with_home(&home, args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(stderr_str(&output).contains("writable by another group or user"));
        assert_eq!(registry_snapshot(&path), before);
    }
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn install_and_preview_refuse_default_acl_before_creating_or_changing_files() {
    // Linux UAPI linux/posix_acl{,_xattr}.h. A version 2 default ACL with
    // owner rwx, group --- and other --- needs no named users or groups.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions) in [(0x01_u16, 7_u16), (0x04, 0), (0x20, 0)] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&permissions.to_le_bytes());
        acl.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    let attribute = "system.posix_acl_default";
    let target = "cursor";
    for existing in [false, true] {
        let (home, path) = private_registry(target, cursor_path);
        let args = install_args(target);
        let observed = if existing {
            let installed = run_cli_with_home(&home, &args);
            assert!(installed.status.success(), "{}", stderr_str(&installed));
            path.clone()
        } else {
            // A missing .cursor directory must not redirect the reader to
            // this deliberately malformed mcp.json in its parent.
            let decoy = home.join("mcp.json");
            write_secure_config_fixture(&decoy, b"invalid-registry-canary");
            decoy
        };
        let parent = observed.parent().unwrap();
        let before = registry_snapshot(&observed);
        let mut change = args;
        change[5] = "other";
        let mut preview = change.to_vec();
        preview.push("--dry-run");
        let clean = run_cli_with_home(&home, &preview);
        assert!(clean.status.success(), "{}", stderr_str(&clean));
        assert!(stdout_str(&clean).contains("proposed update to"));
        assert_eq!(registry_snapshot(&observed), before);

        rustix::fs::setxattr(parent, attribute, &acl, rustix::fs::XattrFlags::empty())
            .expect("the Linux test filesystem must support default POSIX ACLs");
        for invocation in [&preview[..], &change[..]] {
            let denied = run_cli_with_home(&home, invocation);
            assert!(!denied.status.success());
            assert!(denied.stdout.is_empty());
            assert!(stderr_str(&denied).contains("default POSIX ACL"));
            assert_eq!(registry_snapshot(&observed), before);
        }
        if existing {
            for invocation in [preview_args(target), args.to_vec()] {
                let noop = run_cli_with_home(&home, &invocation);
                assert!(noop.status.success(), "{}", stderr_str(&noop));
                assert!(stdout_str(&noop).contains("already configured"));
                assert_eq!(registry_snapshot(&observed), before);
            }
        } else {
            assert!(!path.parent().unwrap().exists());
        }
        let mut actual = vec![0_u8; acl.len()];
        let read = rustix::fs::getxattr(parent, attribute, &mut actual).unwrap();
        assert_eq!(read, acl.len());
        assert_eq!(actual, acl);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_read_and_semantic_noop_accept_xattrs_but_replacement_fails_closed() {
    const VALUE: &[u8] = b"preserve-me";

    let home = mktemp_home("install-xattr");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    #[cfg(feature = "legacy-2024-11-05")]
    let original = br#"{"mcpServers":{"my-server":{"env":{"FASTMCP_PROTOCOL_POLICY":"auto"},"command":"/bin/echo"}}}"#;
    #[cfg(not(feature = "legacy-2024-11-05"))]
    let original = br#"{"mcpServers":{"my-server":{"env":{"FASTMCP_PROTOCOL_POLICY":"modern-only"},"command":"/bin/echo"}}}"#;
    write_secure_config_fixture(&path, original);
    let before = registry_snapshot(&path);
    let change = ["install", "other-server", "/bin/echo", "--target", "claude"];
    let noop = ["install", "my-server", "/bin/echo", "--target", "claude"];
    let preview = |install: &[&str]| {
        let mut args = install.to_vec();
        args.push("--dry-run");
        run_cli_with_home(&home, &args)
    };
    let proposed = preview(&change);
    assert!(proposed.status.success(), "{}", stderr_str(&proposed));
    assert!(stdout_str(&proposed).contains("proposed update to"));
    assert_eq!(registry_snapshot(&path), before);

    // The same update must be refused once the file carries an attribute.
    // A host without user xattrs cannot exercise this case.
    let attribute = "user.fastmcp-test";
    rustix::fs::setxattr(&path, attribute, VALUE, rustix::fs::XattrFlags::CREATE)
        .expect("the Linux test filesystem must support user extended attributes");
    let assert_preserved = || {
        assert_eq!(registry_snapshot(&path), before);
        let mut buffer = [0_u8; VALUE.len()];
        let size = rustix::fs::getxattr(&path, attribute, &mut buffer).unwrap();
        assert_eq!(size, VALUE.len());
        assert_eq!(buffer.as_slice(), VALUE);
    };
    assert_preserved();
    let rejected = preview(&change);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    assert!(stderr_str(&rejected).contains("extended attributes"));
    assert_preserved();

    let list_output = run_cli_with_home(&home, &["list", "--target", "claude", "--format", "json"]);
    assert!(
        list_output.status.success(),
        "read-only list stderr: {}",
        stderr_str(&list_output)
    );
    assert_preserved();

    let unchanged = preview(&noop);
    assert!(unchanged.status.success(), "{}", stderr_str(&unchanged));
    assert!(stdout_str(&unchanged).contains("already configured"));
    assert_preserved();
    let noop_output = run_cli_with_home(&home, &noop);
    assert!(
        noop_output.status.success(),
        "semantic no-op stderr: {}",
        stderr_str(&noop_output)
    );
    assert!(stdout_str(&noop_output).contains("no changes or backup were needed"));
    assert_preserved();

    let mutation_output = run_cli_with_home(&home, &change);
    let xattr_names_after = {
        let mut names = vec![0_u8; 4096];
        rustix::fs::listxattr(&path, &mut names)
            .map(|written| String::from_utf8_lossy(&names[..written]).into_owned())
    };
    assert!(
        !mutation_output.status.success(),
        "replacement of an xattr-bearing config must fail closed; stdout: {}; stderr: {}; xattrs now: {xattr_names_after:?}",
        stdout_str(&mutation_output),
        stderr_str(&mutation_output)
    );
    assert!(stderr_str(&mutation_output).contains("extended attributes"));
    assert_eq!(mutation_output.status.code(), Some(1));
    assert!(mutation_output.stdout.is_empty());
    assert_preserved();
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_claude_install_and_list_share_xdg_config_path() {
    let home = mktemp_home("claude-xdg-home");
    let config_home = mktemp_home("claude-xdg-config");
    let expected_path = claude_path_in_config_home(&config_home);
    let legacy_home_path = claude_path(&home);

    let install_output = run_cli_with_config_home(
        &home,
        &config_home,
        &["install", "xdg-server", "/bin/echo", "--target", "claude"],
    );
    assert!(
        install_output.status.success(),
        "install stderr: {}",
        stderr_str(&install_output)
    );
    assert!(expected_path.exists());
    assert!(!legacy_home_path.exists());

    let list_output = run_cli_with_config_home(
        &home,
        &config_home,
        &["list", "--target", "claude", "--format", "json"],
    );
    assert!(
        list_output.status.success(),
        "list stderr: {}",
        stderr_str(&list_output)
    );
    let listed: serde_json::Value =
        serde_json::from_str(&stdout_str(&list_output)).expect("parse list output");
    let servers = listed["servers"].as_array().expect("servers array");
    assert!(
        servers
            .iter()
            .any(|server| server["name"].as_str() == Some("xdg-server"))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_claude_dry_run_does_not_touch_files() {
    let home = mktemp_home("install-claude-dry");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());

    let original = r#"{"mcpServers":{"existing":{"command":"x","args":[]}}}"#;
    write_secure_config_fixture(&path, original);

    let output = run_cli_with_home(
        &home,
        &[
            "install",
            "--dry-run",
            "my-server",
            "/bin/echo",
            "--target",
            "claude",
        ],
    );
    assert!(output.status.success(), "stderr: {}", stderr_str(&output));
    assert!(stdout_str(&output).contains("Dry-run: proposed update"));

    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(!bak.exists(), "dry-run must not create a backup");
    assert_eq!(read_to_string(&path), original);
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_cursor_modifies_config_and_creates_backup() {
    let home = mktemp_home("install-cursor");
    let path = cursor_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());

    let original = r#"{"mcpServers":{"existing":{"command":"x","args":[]},"my-server":{"type":"http","url":"https://example.invalid/mcp","headers":{"Authorization":"Bearer stale"},"auth":{"mode":"stale"},"oauth":{"clientId":"stale"},"envFile":".env.local","command":"stale"}}}"#;
    write_secure_config_fixture(&path, original);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "cursor"],
    );
    assert!(output.status.success(), "stderr: {}", stderr_str(&output));

    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(bak.exists(), "expected backup file {bak:?} to exist");
    assert_eq!(read_to_string(&bak), original);

    let new_content = read_to_string(&path);
    let json: serde_json::Value = serde_json::from_str(&new_content).unwrap();
    let servers = json
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .expect("mcpServers must be an object");
    assert!(servers.contains_key("existing"));
    assert!(servers.contains_key("my-server"));
    let installed = servers["my-server"]
        .as_object()
        .expect("installed Cursor entry must be an object");
    assert_eq!(installed.get("type"), Some(&serde_json::json!("stdio")));
    assert_eq!(
        installed.get("command"),
        Some(&serde_json::json!("/bin/echo"))
    );
    assert_eq!(
        installed.get("envFile"),
        Some(&serde_json::json!(".env.local"))
    );
    for stale in ["url", "headers", "auth", "oauth", "transportType"] {
        assert!(
            !installed.contains_key(stale),
            "stale Cursor field: {stale}"
        );
    }
    assert!(!installed.contains_key("cwd"));
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_cline_clears_transport_ownership_and_preserves_generic_metadata() {
    let home = mktemp_home("install-cline");
    let path = cline_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());

    let original = r#"{"otherSetting":{"keep":true},"mcpServers":{"existing":{"transport":{"type":"stdio","command":"x","args":[]}},"my-server":{"transport":{"type":"stdio","command":"stale-command","args":["stale"],"cwd":"/stale","env":{"STALE":"1"}},"type":"stdio","transportType":"stdio","command":"legacy-command","args":["legacy"],"cwd":"/legacy","env":{"LEGACY":"1"},"url":"https://example.invalid/stale","headers":{"X-Stale":"value"},"auth":{"mode":"stale"},"disabled":false,"autoApprove":["echo"],"timeout":120,"remoteConfigured":true,"oauth":{"clientId":"preserve-me"},"metadata":{"owner":"preserve-me"}}}}"#;
    write_secure_config_fixture(&path, original);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "cline"],
    );
    assert!(output.status.success(), "stderr: {}", stderr_str(&output));

    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(bak.exists(), "expected backup file {bak:?} to exist");
    assert_eq!(read_to_string(&bak), original);

    let new_content = read_to_string(&path);
    let json: serde_json::Value = serde_json::from_str(&new_content).unwrap();
    assert_eq!(json["otherSetting"]["keep"], true);
    assert!(json.get("cline.mcpServers").is_none());

    let servers = json
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .expect("mcpServers must be an object");
    assert!(servers.contains_key("existing"));
    assert!(servers.contains_key("my-server"));
    let installed = servers["my-server"]
        .as_object()
        .expect("installed Cline entry must be an object");
    assert_eq!(installed["transport"]["type"], "stdio");
    assert_eq!(installed["transport"]["command"], "/bin/echo");
    assert_eq!(installed["transport"]["args"], serde_json::json!([]));
    assert_eq!(installed["autoApprove"], serde_json::json!(["echo"]));
    assert_eq!(installed["timeout"], 120);
    assert_eq!(installed["metadata"]["owner"], "preserve-me");
    assert!(
        installed.get("remoteConfigured").is_none(),
        "a local install must clear the remote-sync ownership marker"
    );
    assert!(
        installed.get("oauth").is_none(),
        "OAuth state belongs to the replaced transport"
    );
    for stale in [
        "type",
        "transportType",
        "command",
        "args",
        "cwd",
        "env",
        "url",
        "headers",
        "auth",
    ] {
        assert!(!installed.contains_key(stale), "stale Cline field: {stale}");
    }

    let list_output = run_cli_with_home(&home, &["list", "--target", "cline", "--format", "json"]);
    assert!(
        list_output.status.success(),
        "stderr: {}",
        stderr_str(&list_output)
    );
    let listed: serde_json::Value = serde_json::from_str(&stdout_str(&list_output)).unwrap();
    let listed_server = listed["servers"]
        .as_array()
        .and_then(|servers| servers.iter().find(|server| server["name"] == "my-server"))
        .expect("updated Cline server must be listable");
    assert_eq!(listed_server["command"], "/bin/echo");

    let before_noop = read_to_string(&path);
    let noop = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "cline"],
    );
    assert!(noop.status.success(), "stderr: {}", stderr_str(&noop));
    assert!(stdout_str(&noop).contains("already configured"));
    assert_eq!(read_to_string(&path), before_noop);
    let second_backup = PathBuf::from(format!("{}.bak.1", path.display()));
    assert!(
        !second_backup.exists(),
        "semantic no-op must not create a backup"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_cline_honors_settings_data_and_cline_directory_precedence() {
    let home = mktemp_home("install-cline-overrides");
    let direct = home.join("direct/settings.json");
    let data_dir = home.join("data-override");
    let cline_dir = home.join("cline-override");
    let data_settings = data_dir.join("settings/cline_mcp_settings.json");
    let cline_settings = cline_dir.join("data/settings/cline_mcp_settings.json");

    let direct_output = run_cli_with_cline_overrides(
        &home,
        Some(&direct),
        Some(&data_dir),
        Some(&cline_dir),
        &["install", "direct", "/bin/echo", "--target", "cline"],
    );
    assert!(
        direct_output.status.success(),
        "stderr: {}",
        stderr_str(&direct_output)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&read_to_string(&direct)).unwrap()["mcpServers"]
            ["direct"]["transport"]["command"],
        "/bin/echo"
    );
    assert!(!data_settings.exists());
    assert!(!cline_settings.exists());

    let data_output = run_cli_with_cline_overrides(
        &home,
        None,
        Some(&data_dir),
        Some(&cline_dir),
        &["install", "data", "/bin/echo", "--target", "cline"],
    );
    assert!(
        data_output.status.success(),
        "stderr: {}",
        stderr_str(&data_output)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&read_to_string(&data_settings)).unwrap()["mcpServers"]
            ["data"]["transport"]["type"],
        "stdio"
    );
    assert!(!cline_settings.exists());

    let cline_output = run_cli_with_cline_overrides(
        &home,
        None,
        None,
        Some(&cline_dir),
        &["install", "cline", "/bin/echo", "--target", "cline"],
    );
    assert!(
        cline_output.status.success(),
        "stderr: {}",
        stderr_str(&cline_output)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&read_to_string(&cline_settings)).unwrap()["mcpServers"]
            ["cline"]["transport"]["type"],
        "stdio"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_missing_config_creates_new_without_backup() {
    let home = mktemp_home("install-missing-config");
    let path = claude_path(&home);
    assert!(!path.exists());

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );
    assert!(output.status.success(), "stderr: {}", stderr_str(&output));

    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(
        !bak.exists(),
        "no backup should be created for a new config"
    );

    let new_content = read_to_string(&path);
    let json: serde_json::Value = serde_json::from_str(&new_content).unwrap();
    let servers = json
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .expect("mcpServers must be an object");
    assert!(servers.contains_key("my-server"));

    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "new installation configs must begin with secret-safe permissions"
    );
    assert_eq!(
        std::fs::metadata(home.join(".config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "new parent directories must be owner-only"
    );
    assert_eq!(
        std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "the immediate config parent must be owner-only"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_restores_exact_secure_modes_under_maximally_restrictive_umask() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = mktemp_home("install-restrictive-umask");
    let path = claude_path(&home);
    let output = run_cli_with_home_and_umask(
        &home,
        "0777",
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(output.status.success(), "stderr: {}", stderr_str(&output));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "the published config must be exactly owner-readable and owner-writable"
    );
    for directory in [home.join(".config"), home.join(".config/Claude")] {
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700,
            "new parent directory {} must be exactly owner-only",
            directory.display()
        );
    }
    let retained_stage_exists = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".fastmcp-stage-")
        });
    assert!(
        !retained_stage_exists,
        "a successful publication must not leave a staging name behind"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_refuses_unsupported_per_server_fields_consistently_with_list() {
    let home = mktemp_home("install-extension-cwd");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{
        "mcpServers": {
            "my-server": {
                "command": "/old/server",
                "args": ["--old"],
                "cwd": "/old/cwd",
                "clientExtension": {"transportHint": "keep-me"}
            }
        },
        "clientRootExtension": true
    }"#;
    write_secure_config_fixture(&path, original);

    let output = run_cli_with_home(
        &home,
        &[
            "install",
            "-C",
            "/srv/my-server",
            "my-server",
            "/bin/echo",
            "--target",
            "claude",
        ],
    );

    assert!(!output.status.success());
    assert!(
        stderr_str(&output).contains("unsupported or malformed per-server fields"),
        "stderr: {}",
        stderr_str(&output)
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());

    let list = run_cli_with_home(&home, &["list", "--target", "claude", "--format", "json"]);
    assert!(!list.status.success());
    assert!(stderr_str(&list).contains("schema validation failed"));
    assert!(list.stdout.is_empty(), "failed list output must be atomic");
    assert_eq!(std::fs::read(&path).unwrap(), original);
}

#[test]
fn e2e_install_rejects_read_only_config_without_mutation() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = mktemp_home("install-read-only");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&path, original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = registry_snapshot(&path);

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("read-only"));
    assert_eq!(registry_snapshot(&path), before);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[test]
fn install_and_preview_keep_read_only_noops_and_refuse_real_changes() {
    use std::os::unix::fs::PermissionsExt as _;

    for (target, client_path) in CLIENTS {
        let (home, path) = private_registry(target, client_path);
        let mut install = install_args(target);
        assert!(run_cli_with_home(&home, &install).status.success());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let before = registry_snapshot(&path);
        for command in ["/bin/echo", "/bin/true"] {
            install[6] = command;
            let mut preview = install.to_vec();
            preview.push("--dry-run");
            for args in [&preview[..], &install] {
                let output = run_cli_with_home(&home, args);
                if command == "/bin/echo" {
                    assert!(output.status.success(), "{target}");
                    assert!(stdout_str(&output).contains("already configured"));
                } else {
                    assert_eq!(output.status.code(), Some(1), "{target}");
                    assert!(output.stdout.is_empty());
                    assert!(stderr_str(&output).contains("read-only"));
                }
                assert_eq!(registry_snapshot(&path), before);
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o400);
            }
        }
    }
}

#[test]
fn e2e_install_rejects_symlink_config_without_mutating_target() {
    use std::os::unix::fs::symlink;

    let home = mktemp_home("install-symlink");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());
    let target = home.join("real-config.json");
    let original = br#"{"mcpServers":{"existing":{"command":"x"}}}"#;
    write_secure_config_fixture(&target, original);
    symlink(&target, &path).unwrap();

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );

    assert!(!output.status.success());
    assert!(stderr_str(&output).contains("symbolic links are not accepted"));
    assert_eq!(std::fs::read(&target).unwrap(), original);
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_invalid_json_fails_cleanly() {
    const SECRET: &str = "INSTALL_JSON_CREDENTIAL_MUST_NOT_LEAK";

    let home = mktemp_home("install-invalid-json");
    let path = claude_path(&home);
    create_secure_fixture_directory(&home, path.parent().unwrap());

    write_secure_config_fixture(
        &path,
        format!(r#"{{"mcpServers":{{"bad":{{"command":"{SECRET}""#),
    );

    let output = run_cli_with_home(
        &home,
        &["install", "my-server", "/bin/echo", "--target", "claude"],
    );
    assert!(!output.status.success(), "expected non-zero exit");

    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("config") || stderr.contains("JSON") || stderr.contains("parse"),
        "expected metadata-only parse error (stderr={} bytes; content redacted)",
        stderr.len()
    );
    assert!(!stderr.contains(SECRET));
    assert!(stderr.contains("category:"));
    assert!(stderr.contains("line:"));
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_dry_run_redacts_arguments_and_sanitizes_names_and_paths() {
    const POSITIONAL_SECRET: &str = "DRY_RUN_POSITIONAL_CREDENTIAL_MUST_NOT_LEAK";
    const ATTACHED_SECRET: &str = "DRY_RUN_ATTACHED_CREDENTIAL_MUST_NOT_LEAK";
    const SHORT_SECRET: &str = "DRY_RUN_SHORT_CREDENTIAL_MUST_NOT_LEAK";

    let home = mktemp_home("install-dry-control-\u{1b}[31m");
    let output = run_cli_with_home(
        &home,
        &[
            "install",
            "--dry-run",
            "--target",
            "claude",
            "preview-\u{1b}[32m",
            "/bin/echo",
            "--",
            POSITIONAL_SECRET,
            "--token=DRY_RUN_ATTACHED_CREDENTIAL_MUST_NOT_LEAK",
            "-HDRY_RUN_SHORT_CREDENTIAL_MUST_NOT_LEAK",
        ],
    );
    assert!(output.status.success());
    assert!(
        output.stderr.is_empty(),
        "expected no stderr, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = stdout_str(&output);
    for secret in [POSITIONAL_SECRET, ATTACHED_SECRET, SHORT_SECRET] {
        assert!(!stdout.contains(secret));
    }
    assert!(!stdout.contains('\u{1b}'));
    assert!(stdout.contains("\\x1B"));
    assert!(stdout.len() < 24 * 1024);

    let json_start = stdout.find('{').expect("dry-run JSON object");
    let preview: serde_json::Value =
        serde_json::from_str(&stdout[json_start..]).expect("parse dry-run JSON");
    let server = preview["mcpServers"]
        .as_object()
        .and_then(|servers| servers.values().next())
        .expect("one preview server");
    assert_eq!(
        server["args"],
        serde_json::json!(["<redacted>", "--<option>=<redacted>", "-<option><redacted>"])
    );
    assert!(server.get("cwd").is_none());

    let path = claude_path(&home);
    assert!(!path.exists(), "dry-run must not create a config file");
}

#[cfg(target_os = "linux")]
#[test]
fn e2e_install_success_sanitizes_and_bounds_name_and_path() {
    let home = mktemp_home("install-success-control-\u{1b}[31m");
    let server_name = format!("name-\u{1b}[32m-{}", "x".repeat(8 * 1024));

    let output = run_cli_with_home(
        &home,
        &["install", &server_name, "/bin/echo", "--target", "claude"],
    );
    assert!(output.status.success());
    let stderr = stderr_str(&output);
    assert!(stderr.contains("owner-only parent directories"));
    assert!(!stderr.contains('\u{1b}'));
    let stdout = stdout_str(&output);
    assert!(!stdout.contains('\u{1b}'));
    assert!(stdout.contains("\\x1B"));
    assert!(stdout.contains("...[truncated]"));
    assert!(stdout.len() < 16 * 1024);

    let config: serde_json::Value =
        serde_json::from_str(&read_to_string(&claude_path(&home))).unwrap();
    assert!(
        config["mcpServers"]
            .as_object()
            .is_some_and(|servers| servers.contains_key(&server_name))
    );
}
