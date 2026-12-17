//! Issue #119: Server protocol revision qualification and production-vs-adapter
//! wire parity tests using an independent raw wire client (no `fastmcp-client`).
//!
//! Exercises:
//! 1. Both advertised server protocol revisions (`2026-07-28` and `2024-11-05`)
//!    over live HTTP, SSE, and stdio against BOTH a production `Server` and
//!    the live `conformance_server` adapter binary.
//! 2. Unsupported revisions (`2025-03-26`, `2025-06-18`, `2025-11-25`,
//!    `2099-01-01`, plus `2024-11-05` on the modern surface) and malformed
//!    revisions (empty, whitespace, control characters, non-string, missing,
//!    header/body mismatch) across both eras.
//! 3. Initialization, revision negotiation, discovery, tool invocation, errors,
//!    response representation negotiation (JSON vs SSE), MRTR retry semantics
//!    (including exact reproduction of both official-suite warnings and proof
//!    that state-bearing retries ignore extra keys and re-request partial
//!    missing inputs), and cancellation / disconnect during an in-flight tool
//!    call.
//! 4. Direct wire comparison between a default production `Server` and the
//!    `conformance_server` adapter, pinning both shared protocol behavior and
//!    documented adapter-specific differences (fixture catalog + installed
//!    `ConformanceTaskSupervisor`).

#![allow(clippy::needless_pass_by_value)]
#![recursion_limit = "256"]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use asupersync::types::CancelKind;
use fastmcp_core::block_on;
use fastmcp_protocol::{
    FINAL_PROTOCOL_VERSION, UNSUPPORTED_PROTOCOL_VERSION_ERROR_CODE,
    protocol_policy::{LEGACY_PROTOCOL_VERSION, ProtocolPolicy},
};
use fastmcp_rust::modern::MrtrCompletedInputs;
use fastmcp_rust::prelude::*;
use fastmcp_rust::{
    CompleteResult, ContentBlock, ExactJsonValue, FinalCallToolResult, FinalToolOutcome,
    InputRequiredResult, ResultMeta, StdioTransport, exact_json_from_serde,
};
use fastmcp_server::{HttpServerShutdown, ServerBuilder, ToolHandler};
use serde_json::{Value, json};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const SERVER_TIMEOUT_SECS: u64 = 60;
const HANDLER_WATCHDOG: Duration = Duration::from_secs(15);

const UNSUPPORTED_INTERMEDIATE_REVISIONS: &[&str] =
    &["2025-03-26", "2025-06-18", "2025-11-25", "2099-01-01"];

// ============================================================================
// Independent raw HTTP/1.1 + SSE wire client (no fastmcp-client dependency)
// ============================================================================

#[derive(Debug)]
struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "expected JSON body (HTTP {}): {error}; raw={:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn sse_json_messages(&self) -> Vec<Value> {
        let text = String::from_utf8_lossy(&self.body);
        let mut messages = Vec::new();
        for block in text.split("\n\n") {
            let data: String = block
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n");
            if !data.is_empty()
                && let Ok(parsed) = serde_json::from_str::<Value>(&data)
            {
                messages.push(parsed);
            }
        }
        messages
    }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = raw.windows(2).position(|window| window == b"\r\n") {
        let size_line = std::str::from_utf8(&raw[..pos])
            .expect("chunk size line must be UTF-8")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .unwrap_or_else(|error| panic!("invalid chunk size {size_line:?}: {error}"));
        raw = &raw[pos + 2..];
        if size == 0 {
            break;
        }
        assert!(raw.len() >= size, "truncated chunk payload");
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size..];
        if raw.starts_with(b"\r\n") {
            raw = &raw[2..];
        }
    }
    out
}

fn parse_http_response(bytes: &[u8]) -> RawHttpResponse {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing HTTP header terminator in {:?}",
                String::from_utf8_lossy(bytes)
            )
        });
    let head = std::str::from_utf8(&bytes[..header_end]).expect("HTTP headers must be UTF-8");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status");
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let raw_body = &bytes[header_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn send_raw_http(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResponse {
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)
        .unwrap_or_else(|error| panic!("connect {address} failed: {error}"));
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();

    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    parse_http_response(&response)
}

fn modern_meta(version: &str, capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": capabilities,
        "io.modelcontextprotocol/clientInfo": {
            "name": "independent-qualification-client",
            "version": "1.0.0",
        },
    })
}

fn post_modern(
    address: SocketAddr,
    id: i64,
    method: &str,
    mut params: Value,
    accept: &str,
    version: &str,
    mcp_name: Option<&str>,
) -> RawHttpResponse {
    if let Some(object) = params.as_object_mut()
        && !object.contains_key("_meta")
    {
        object.insert(
            "_meta".to_owned(),
            modern_meta(
                version,
                json!({"elicitation": {"form": {}}, "sampling": {}, "roots": {}}),
            ),
        );
    }
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))
    .unwrap();
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Accept", accept),
        ("MCP-Protocol-Version", version),
        ("Mcp-Method", method),
    ];
    if let Some(name) = mcp_name {
        headers.push(("Mcp-Name", name));
    }
    send_raw_http(address, "POST", "/mcp", &headers, &body)
}

/// Opens a raw exact-2024 SSE stream (`GET /sse`), reads the `endpoint` event,
/// and returns the live SSE socket, its accumulated buffer, and the POST path.
struct RawLegacySseSession {
    address: SocketAddr,
    stream: TcpStream,
    buffer: Vec<u8>,
    messages_path: String,
    next_event_offset: usize,
}

impl RawLegacySseSession {
    fn open(address: SocketAddr) -> Self {
        let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)
            .unwrap_or_else(|error| panic!("connect {address} for /sse failed: {error}"));
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        let req = format!(
            "GET /sse HTTP/1.1\r\nHost: {address}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut buffer = Vec::new();
        let deadline = Instant::now() + IO_TIMEOUT;
        let endpoint_uri = loop {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for legacy SSE endpoint event; got: {:?}",
                String::from_utf8_lossy(&buffer)
            );
            let mut chunk = [0_u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => panic!(
                    "legacy SSE closed before endpoint event: {:?}",
                    String::from_utf8_lossy(&buffer)
                ),
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => panic!("legacy SSE read error: {error}"),
            }
            if let Some(header_end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let body_text = String::from_utf8_lossy(&buffer[header_end + 4..]);
                if let Some(block_end) = body_text.find("\n\n") {
                    let block = &body_text[..block_end];
                    if block.contains("event: endpoint") {
                        let data = block
                            .lines()
                            .find_map(|line| line.strip_prefix("data:"))
                            .expect("endpoint SSE event must carry data:")
                            .trim()
                            .to_owned();
                        break (data, header_end + 4 + block_end + 2);
                    }
                }
            }
        };

        let (endpoint_data, next_event_offset) = endpoint_uri;
        let messages_path = if let Some(rest) = endpoint_data.strip_prefix("http://") {
            let slash = rest
                .find('/')
                .expect("full endpoint URL must carry path segment");
            rest[slash..].to_owned()
        } else {
            endpoint_data
        };

        Self {
            address,
            stream,
            buffer,
            messages_path,
            next_event_offset,
        }
    }

    fn post_json(&self, payload: &Value) -> RawHttpResponse {
        let body = serde_json::to_vec(payload).unwrap();
        send_raw_http(
            self.address,
            "POST",
            &self.messages_path,
            &[("Content-Type", "application/json")],
            &body,
        )
    }

    fn read_response_for_id(&mut self, expected_id: i64) -> Value {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            while let Some(rel_end) = self.buffer[self.next_event_offset..]
                .windows(2)
                .position(|window| window == b"\n\n")
            {
                let block = String::from_utf8_lossy(
                    &self.buffer[self.next_event_offset..self.next_event_offset + rel_end],
                )
                .into_owned();
                self.next_event_offset += rel_end + 2;
                let data: String = block
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .map(str::trim_start)
                    .collect::<Vec<_>>()
                    .join("\n");
                if data.is_empty() {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_str::<Value>(&data)
                    && parsed.get("id").and_then(Value::as_i64) == Some(expected_id)
                {
                    return parsed;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SSE response id={expected_id}; buffer={:?}",
                String::from_utf8_lossy(&self.buffer)
            );
            let mut chunk = [0_u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => panic!("legacy SSE stream closed while waiting for id={expected_id}"),
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => panic!("legacy SSE read failed: {error}"),
            }
        }
    }
}

// ============================================================================
// Production Server fixtures (no ConformanceTaskSupervisor, ordinary Server)
// ============================================================================

fn complete_text(text: impl Into<String>) -> FinalToolOutcome {
    FinalToolOutcome::Complete(CompleteResult::new(
        FinalCallToolResult {
            content: vec![ContentBlock::text(text.into())],
            is_error: false,
            structured_content: None,
        },
        ResultMeta::empty(),
    ))
}

fn build_input_required(requests: Value) -> McpResult<InputRequiredResult> {
    let exact = exact_json_from_serde(&requests)
        .map_err(|error| McpError::invalid_params(error.to_string()))?;
    let ExactJsonValue::Object(map) = exact else {
        return Err(McpError::internal_error("input requests must be an object"));
    };
    InputRequiredResult::new(Some(map), None, ResultMeta::empty())
        .map_err(|error| McpError::invalid_params(error.to_string()))
}

#[tool(name = "test_simple_text", description = "Returns simple text content")]
fn prod_simple_text(ctx: &McpContext) -> McpResult<Vec<Content>> {
    ctx.checkpoint()?;
    Ok(vec![Content::text(
        "This is a simple text response for testing.",
    )])
}

#[tool(
    name = "test_error_handling",
    description = "Tests tool error reporting"
)]
fn prod_error_handling(ctx: &McpContext) -> McpResult<Vec<Content>> {
    ctx.checkpoint()?;
    Err(McpError::tool_error(
        "This tool intentionally returns an error for testing",
    ))
}

#[tool(
    name = "test_input_required_result_elicitation",
    description = "Asks for the user's name, then greets them"
)]
fn prod_elicitation(
    completed_inputs: Option<&MrtrCompletedInputs>,
) -> McpResult<fastmcp_rust::FinalToolOutcome> {
    if let Some(inputs) = completed_inputs
        && let Some(name) = inputs
            .elicitation("user_name")?
            .and_then(|result| result.get_string("name").map(str::to_owned))
    {
        return Ok(complete_text(format!("Hello, {name}!")));
    }
    Ok(FinalToolOutcome::InputRequired(build_input_required(
        json!({
            "user_name": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "What is your name?",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"name": {"type": "string"}},
                        "required": ["name"],
                    },
                },
            },
        }),
    )?))
}

#[tool(
    name = "test_input_required_result_multiple_inputs",
    description = "Requests user_name and roots in one MRTR round"
)]
fn prod_multiple_inputs(
    completed_inputs: Option<&MrtrCompletedInputs>,
) -> McpResult<fastmcp_rust::FinalToolOutcome> {
    if let Some(inputs) = completed_inputs {
        let name = inputs
            .elicitation("user_name")?
            .and_then(|result| result.get_string("name").map(str::to_owned));
        let roots = inputs.roots("client_roots")?;
        if let (Some(name), Some(roots)) = (name, roots) {
            return Ok(complete_text(format!(
                "Hello {name}; roots={}",
                roots.roots.len()
            )));
        }
    }
    Ok(FinalToolOutcome::InputRequired(build_input_required(
        json!({
            "user_name": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "What is your name?",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"name": {"type": "string"}},
                        "required": ["name"],
                    },
                },
            },
            "client_roots": {
                "method": "roots/list",
                "params": {},
            },
        }),
    )?))
}

#[resource(
    uri = "test://static-text",
    description = "Static text resource",
    mime_type = "text/plain"
)]
fn prod_static_text(ctx: &McpContext) -> McpResult<String> {
    ctx.checkpoint()?;
    Ok("This is the content of the static text resource.".to_owned())
}

#[prompt(name = "test_simple_prompt", description = "A simple prompt")]
fn prod_simple_prompt(ctx: &McpContext) -> McpResult<Vec<PromptMessage>> {
    ctx.checkpoint()?;
    Ok(vec![PromptMessage {
        role: Role::User,
        content: Content::text("This is a simple prompt for testing."),
    }])
}

#[derive(Default)]
struct CancelProbe {
    entered: AtomicBool,
    release: AtomicBool,
    observed_cancel: AtomicBool,
    exited: AtomicBool,
}

impl CancelProbe {
    fn reset(&self) {
        self.entered.store(false, Ordering::Release);
        self.release.store(false, Ordering::Release);
        self.observed_cancel.store(false, Ordering::Release);
        self.exited.store(false, Ordering::Release);
    }
}

struct BlockingCancelTool {
    name: &'static str,
    probe: Arc<CancelProbe>,
    emit_progress: bool,
}

impl ToolHandler for BlockingCancelTool {
    fn definition(&self) -> Tool {
        Tool {
            name: self.name.to_owned(),
            description: Some("Blocks cooperatively until cancelled or released".to_owned()),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            icon: None,
            version: None,
            tags: Vec::new(),
            annotations: None,
        }
    }

    fn call(&self, ctx: &McpContext, _arguments: Value) -> McpResult<Vec<Content>> {
        let started = Instant::now();
        self.probe.entered.store(true, Ordering::Release);
        if self.emit_progress {
            ctx.report_progress_with_total(0.0, 100.0, Some("started"));
        }
        let mut tick = 0_u64;
        while !self.probe.release.load(Ordering::Acquire) {
            if ctx.is_cancelled() {
                self.probe.observed_cancel.store(true, Ordering::Release);
                break;
            }
            if started.elapsed() >= HANDLER_WATCHDOG {
                break;
            }
            tick += 1;
            if self.emit_progress && tick.is_multiple_of(10) {
                ctx.report_progress_with_total(50.0, 100.0, Some("waiting"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.probe.exited.store(true, Ordering::Release);
        Ok(vec![Content::text(format!("{}-finished", self.name))])
    }
}

#[derive(Default)]
struct ServerControl {
    stopping: bool,
    cx: Option<Cx>,
}

struct RunningProductionServer {
    address: SocketAddr,
    control: Arc<Mutex<ServerControl>>,
    thread: Option<JoinHandle<()>>,
    blocking_probe: Arc<CancelProbe>,
    streaming_probe: Arc<CancelProbe>,
}

impl RunningProductionServer {
    fn start() -> Self {
        let control = Arc::new(Mutex::new(ServerControl::default()));
        let blocking_probe = Arc::new(CancelProbe::default());
        let streaming_probe = Arc::new(CancelProbe::default());
        let worker_control = Arc::clone(&control);
        let worker_blocking = Arc::clone(&blocking_probe);
        let worker_streaming = Arc::clone(&streaming_probe);
        let (tx, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            asupersync::runtime::RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .blocking_threads(2, 8)
                .build()
                .unwrap()
                .block_on(async move {
                    let cx = Cx::current().unwrap();
                    let mut serving = cx
                        .spawn(move |server_cx| async move {
                            {
                                let mut guard = worker_control.lock().unwrap();
                                guard.cx = Some(server_cx.clone());
                                if guard.stopping {
                                    return None;
                                }
                            }
                            let server =
                                ServerBuilder::new("production-qualification-server", "1.0.0")
                                    .request_timeout(SERVER_TIMEOUT_SECS)
                                    .tool(ProdSimpleText)
                                    .tool(ProdErrorHandling)
                                    .tool(ProdElicitation)
                                    .tool(ProdMultipleInputs)
                                    .tool(BlockingCancelTool {
                                        name: "blocking_wait",
                                        probe: worker_blocking,
                                        emit_progress: false,
                                    })
                                    .tool(BlockingCancelTool {
                                        name: "streaming_wait",
                                        probe: worker_streaming,
                                        emit_progress: true,
                                    })
                                    .resource(ProdStaticTextResource)
                                    .prompt(ProdSimplePromptPrompt)
                                    .build();
                            let bound = Box::pin(server.bind_http(&server_cx, "127.0.0.1:0"))
                                .await
                                .unwrap();
                            let local = bound.local_addr().unwrap();
                            if tx.send(local).is_err() {
                                return None;
                            }
                            Some(Box::pin(bound.serve(&server_cx)).await)
                        })
                        .unwrap();
                    if let Some(shutdown) = serving.join(&cx).await.unwrap()
                        && let HttpServerShutdown::Nonquiescent(shutdown) = shutdown.unwrap()
                    {
                        shutdown.settle(&cx).await.unwrap();
                    }
                });
        });
        let address = rx
            .recv_timeout(STARTUP_TIMEOUT)
            .expect("production server must bind within startup bound");
        Self {
            address,
            control,
            thread: Some(thread),
            blocking_probe,
            streaming_probe,
        }
    }
}

impl Drop for RunningProductionServer {
    fn drop(&mut self) {
        self.blocking_probe.release.store(true, Ordering::Release);
        self.streaming_probe.release.store(true, Ordering::Release);
        let cx = {
            let mut guard = self.control.lock().unwrap();
            guard.stopping = true;
            guard.cx.clone()
        };
        if let Some(cx) = cx {
            cx.cancel_with(CancelKind::User, Some("qualification test complete"));
        }
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

struct RunningConformanceAdapter {
    address: SocketAddr,
    child: Child,
}

impl RunningConformanceAdapter {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("reserve free loopback port");
        let address = listener.local_addr().expect("loopback local_addr");
        drop(listener);

        let mut child = Command::new(env!("CARGO_BIN_EXE_conformance_server"))
            .arg(address.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn conformance_server binary");

        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait().expect("poll conformance_server") {
                panic!("conformance_server exited prematurely before binding: {status}");
            }
            if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for conformance_server on {address}"
            );
            thread::sleep(Duration::from_millis(25));
        }

        Self { address, child }
    }
}

impl Drop for RunningConformanceAdapter {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_until(label: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + IO_TIMEOUT;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        thread::sleep(Duration::from_millis(5));
    }
}

// ============================================================================
// Raw stdio JSON-lines helper (no fastmcp-client dependency)
// ============================================================================

#[derive(Clone, Default)]
struct CaptureOutput(Arc<Mutex<Vec<u8>>>);

impl Write for CaptureOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn run_raw_stdio(policy: ProtocolPolicy, lines: &[Value]) -> Vec<Value> {
    let server = ServerBuilder::new("stdio-qualification-server", "1.0.0")
        .protocol_policy(policy)
        .expect("valid protocol policy")
        .tool(ProdSimpleText)
        .tool(ProdErrorHandling)
        .resource(ProdStaticTextResource)
        .prompt(ProdSimplePromptPrompt)
        .build();

    let mut input = String::new();
    for line in lines {
        input.push_str(&line.to_string());
        input.push('\n');
    }
    let output = CaptureOutput::default();
    let transport = StdioTransport::new(Cursor::new(input.into_bytes()), output.clone());
    let run_result = block_on(async move {
        let cx = Cx::current().expect("ambient Cx");
        let mut pump = cx
            .spawn_blocking(move |pump_cx| {
                server.run_transport_returning_with_cx(&pump_cx, transport)
            })
            .expect("spawn stdio pump");
        pump.join(&cx).await.expect("join stdio pump")
    });
    assert!(run_result.is_ok(), "raw stdio run failed: {run_result:?}");
    let written = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    written
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("server stdout line is JSON"))
        .collect()
}

// ============================================================================
// Test 1: 2026-07-28 production Server vs conformance_server wire parity +
//         exact reproduction/explanation of all 3 official-suite non-successes
// ============================================================================

#[test]
fn modern_2026_07_28_production_vs_conformance_adapter_wire_parity() {
    let prod = RunningProductionServer::start();
    let adapter = RunningConformanceAdapter::start();

    let mut discovered_servers = Vec::new();
    for (label, address, expected_server_name, is_adapter) in [
        (
            "production",
            prod.address,
            "production-qualification-server",
            false,
        ),
        (
            "conformance_server",
            adapter.address,
            "fastmcp-rust-conformance",
            true,
        ),
    ] {
        // 1. server/discover
        let discover = post_modern(
            address,
            1,
            "server/discover",
            json!({}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            None,
        );
        assert_eq!(discover.status, 200, "{label} discover status");
        let discover_json = discover.json();
        assert_eq!(discover_json["id"], 1, "{label}");
        assert!(
            discover_json.get("error").is_none(),
            "{label}: {discover_json}"
        );
        assert_eq!(
            discover_json["result"]["resultType"], "complete",
            "{label}: {discover_json}"
        );
        assert_eq!(
            discover_json["result"]["supportedVersions"],
            json!([FINAL_PROTOCOL_VERSION]),
            "{label}: {discover_json}"
        );
        assert_eq!(
            discover_json["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            expected_server_name,
            "{label}: {discover_json}"
        );
        assert!(
            discover_json["result"]["capabilities"]["tools"].is_object(),
            "{label}: {discover_json}"
        );
        assert!(
            discover_json["result"]["capabilities"]["resources"].is_object(),
            "{label}: {discover_json}"
        );
        assert!(
            discover_json["result"]["capabilities"]["prompts"].is_object(),
            "{label}: {discover_json}"
        );
        // Both production Server and conformance_server advertise the Tasks
        // extension under default features (`tasks`), while only the adapter
        // installs `ConformanceTaskSupervisor` and its synthetic fixture catalog.
        assert!(
            discover_json["result"]["capabilities"]["extensions"]
                .get("io.modelcontextprotocol/tasks")
                .is_some(),
            "{label}: expected io.modelcontextprotocol/tasks capability: {discover_json}"
        );
        discovered_servers.push(discover_json);

        // 2. Discovery: tools/list, resources/list, prompts/list
        let tools_list = post_modern(
            address,
            2,
            "tools/list",
            json!({}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            None,
        );
        assert_eq!(tools_list.status, 200, "{label}");
        let tools_json = tools_list.json();
        assert_eq!(tools_json["result"]["resultType"], "complete", "{label}");
        let tool_names: Vec<&str> = tools_json["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(tool_names.contains(&"test_simple_text"), "{label}");
        assert!(tool_names.contains(&"test_error_handling"), "{label}");
        // Adapter-specific catalog distinction: conformance_server registers the
        // synthetic fixture tools (e.g., `test_trigger_tool_change`, `slow_compute`)
        // that are absent from a plain production Server.
        assert_eq!(
            tool_names.contains(&"test_trigger_tool_change"),
            is_adapter,
            "{label}: adapter-specific trigger fixture presence mismatch"
        );
        assert_eq!(
            tool_names.contains(&"slow_compute"),
            is_adapter,
            "{label}: adapter-specific ConformanceTaskSupervisor fixture presence mismatch"
        );

        // 3. Accept negotiation explaining `server-sse-multiple-streams:server-sse-streams-functional` (INFO):
        // Equal-quality `Accept: text/event-stream, application/json` returns application/json;
        // explicit `Accept: text/event-stream` returns text/event-stream SSE.
        let equal_accept = post_modern(
            address,
            3,
            "tools/list",
            json!({}),
            "text/event-stream, application/json",
            FINAL_PROTOCOL_VERSION,
            None,
        );
        assert_eq!(equal_accept.status, 200, "{label}");
        assert!(
            equal_accept
                .header("content-type")
                .is_some_and(|ct| ct.contains("application/json")),
            "{label} equal-quality Accept must select application/json, got {:?}",
            equal_accept.header("content-type")
        );

        let sse_only = post_modern(
            address,
            4,
            "tools/list",
            json!({}),
            "text/event-stream",
            FINAL_PROTOCOL_VERSION,
            None,
        );
        assert_eq!(sse_only.status, 200, "{label}");
        assert!(
            sse_only
                .header("content-type")
                .is_some_and(|ct| ct.contains("text/event-stream")),
            "{label} explicit SSE Accept must return text/event-stream, got {:?}",
            sse_only.header("content-type")
        );
        let sse_messages = sse_only.sse_json_messages();
        assert!(
            sse_messages
                .iter()
                .any(|msg| msg["id"] == 4 && msg["result"]["resultType"] == "complete"),
            "{label}: SSE stream missing complete tools/list response: {sse_messages:?}"
        );

        // 4. Tool invocation: success + in-band execution error + unknown tool + removed initialize
        let simple = post_modern(
            address,
            5,
            "tools/call",
            json!({"name": "test_simple_text", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_simple_text"),
        );
        assert_eq!(simple.status, 200, "{label}");
        let simple_json = simple.json();
        assert_eq!(simple_json["result"]["resultType"], "complete", "{label}");
        assert_eq!(
            simple_json["result"]["content"][0]["text"],
            "This is a simple text response for testing.",
            "{label}"
        );

        let tool_err = post_modern(
            address,
            6,
            "tools/call",
            json!({"name": "test_error_handling", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_error_handling"),
        );
        assert_eq!(tool_err.status, 200, "{label}");
        let tool_err_json = tool_err.json();
        assert_eq!(tool_err_json["result"]["isError"], json!(true), "{label}");
        assert!(tool_err_json.get("error").is_none(), "{label}");

        let unknown_tool = post_modern(
            address,
            7,
            "tools/call",
            json!({"name": "nonexistent_tool", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("nonexistent_tool"),
        );
        let unknown_tool_json = unknown_tool.json();
        assert_eq!(unknown_tool_json["error"]["code"], -32602, "{label}");

        let removed_init = post_modern(
            address,
            8,
            "initialize",
            json!({}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            None,
        );
        assert_eq!(removed_init.status, 404, "{label}");
        assert_eq!(removed_init.json()["error"]["code"], -32601, "{label}");

        // 5. MRTR non-success reproduction + state-bearing proof:
        // (a) Unsolicited inputResponses without requestState (exact shape sent by
        //     alpha.10 `input-required-result-ignore-extra-params` and
        //     `input-required-result-missing-input-response`) -> -32602 fail-closed.
        for (req_id, input_responses) in [
            (
                9,
                json!({
                    "user_name": {"action": "accept", "content": {"name": "Alice"}},
                    "unknown_extra_key": {"action": "accept", "content": {"foo": "bar"}},
                    "another_unexpected": {"action": "accept", "content": {"baz": 123}},
                }),
            ),
            (
                10,
                json!({
                    "wrong_key": {"action": "accept", "content": {"data": "wrong"}},
                }),
            ),
        ] {
            let unsolicited = post_modern(
                address,
                req_id,
                "tools/call",
                json!({
                    "name": "test_input_required_result_elicitation",
                    "arguments": {},
                    "inputResponses": input_responses,
                }),
                "application/json",
                FINAL_PROTOCOL_VERSION,
                Some("test_input_required_result_elicitation"),
            );
            let err_json = unsolicited.json();
            assert_eq!(err_json["error"]["code"], -32602, "{label}: {err_json}");
            assert_eq!(
                err_json["error"]["message"], "final MRTR inputResponses require requestState",
                "{label}: {err_json}"
            );
        }

        // (b) Round 1 -> Round 2 WITH framework-issued requestState + extra unrecognized keys:
        //     BOTH production Server and conformance_server ignore extra keys and complete!
        let r1 = post_modern(
            address,
            11,
            "tools/call",
            json!({"name": "test_input_required_result_elicitation", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_elicitation"),
        );
        assert_eq!(r1.status, 200, "{label}");
        let r1_json = r1.json();
        assert_eq!(r1_json["result"]["resultType"], "input_required", "{label}");
        let state = r1_json["result"]["requestState"]
            .as_str()
            .expect("framework-issued requestState")
            .to_owned();

        let r2_with_extra = post_modern(
            address,
            12,
            "tools/call",
            json!({
                "name": "test_input_required_result_elicitation",
                "arguments": {},
                "requestState": state,
                "inputResponses": {
                    "user_name": {"action": "accept", "content": {"name": "Alice"}},
                    "unknown_extra_key": {"action": "accept", "content": {"foo": "bar"}},
                    "another_unexpected": {"action": "accept", "content": {"baz": 123}},
                },
            }),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_elicitation"),
        );
        assert_eq!(r2_with_extra.status, 200, "{label}");
        let r2_json = r2_with_extra.json();
        assert_eq!(
            r2_json["result"]["resultType"], "complete",
            "{label}: {r2_json}"
        );
        assert_eq!(
            r2_json["result"]["content"][0]["text"], "Hello, Alice!",
            "{label}: {r2_json}"
        );

        // (c) Round 1 -> zero-progress retry with requestState refuses without burning state,
        //     then valid retry with the SAME requestState succeeds.
        let r1b = post_modern(
            address,
            13,
            "tools/call",
            json!({"name": "test_input_required_result_elicitation", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_elicitation"),
        );
        let state_b = r1b.json()["result"]["requestState"]
            .as_str()
            .expect("requestState")
            .to_owned();
        let zero_progress = post_modern(
            address,
            14,
            "tools/call",
            json!({
                "name": "test_input_required_result_elicitation",
                "arguments": {},
                "requestState": state_b,
                "inputResponses": {
                    "wrong_key": {"action": "accept", "content": {"data": "wrong"}},
                },
            }),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_elicitation"),
        );
        let zp_json = zero_progress.json();
        assert_eq!(zp_json["error"]["code"], -32602, "{label}: {zp_json}");
        assert_eq!(
            zp_json["error"]["message"], "Invalid MRTR input request or response map",
            "{label}: {zp_json}"
        );
        let preserved_retry = post_modern(
            address,
            15,
            "tools/call",
            json!({
                "name": "test_input_required_result_elicitation",
                "arguments": {},
                "requestState": state_b,
                "inputResponses": {
                    "user_name": {"action": "accept", "content": {"name": "Bob"}},
                },
            }),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_elicitation"),
        );
        assert_eq!(preserved_retry.status, 200, "{label}");
        assert_eq!(
            preserved_retry.json()["result"]["content"][0]["text"],
            "Hello, Bob!",
            "{label}"
        );

        // (d) Partial progress on multi-input MRTR re-requests remaining missing input(s).
        let multi_r1 = post_modern(
            address,
            16,
            "tools/call",
            json!({"name": "test_input_required_result_multiple_inputs", "arguments": {}}),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_multiple_inputs"),
        );
        let multi_r1_json = multi_r1.json();
        assert_eq!(
            multi_r1_json["result"]["resultType"], "input_required",
            "{label}: {multi_r1_json}"
        );
        let state_1 = multi_r1_json["result"]["requestState"]
            .as_str()
            .expect("multi round 1 state")
            .to_owned();
        let multi_r2 = post_modern(
            address,
            17,
            "tools/call",
            json!({
                "name": "test_input_required_result_multiple_inputs",
                "arguments": {},
                "requestState": state_1,
                "inputResponses": {
                    "user_name": {"action": "accept", "content": {"name": "Ada"}},
                },
            }),
            "application/json",
            FINAL_PROTOCOL_VERSION,
            Some("test_input_required_result_multiple_inputs"),
        );
        let multi_r2_json = multi_r2.json();
        assert_eq!(
            multi_r2_json["result"]["resultType"], "input_required",
            "{label}: partial retry must re-request remaining inputs: {multi_r2_json}"
        );
        let remaining_requests = multi_r2_json["result"]["inputRequests"]
            .as_object()
            .expect("re-requested inputRequests object");
        assert!(
            !remaining_requests.contains_key("user_name"),
            "{label}: already-answered input must not be re-requested"
        );
        assert!(
            remaining_requests.contains_key("client_roots"),
            "{label}: missing input must be re-requested"
        );
    }

    assert_eq!(
        discovered_servers[0]["result"]["supportedVersions"],
        discovered_servers[1]["result"]["supportedVersions"],
        "production Server and conformance_server must advertise identical supportedVersions"
    );
}

// ============================================================================
// Test 2: Unsupported & malformed revisions on 2026-07-28 (HTTP + stdio)
// ============================================================================

#[test]
fn modern_2026_07_28_unsupported_and_malformed_revisions_http_and_stdio() {
    let prod = RunningProductionServer::start();
    let adapter = RunningConformanceAdapter::start();

    let all_unsupported = [
        LEGACY_PROTOCOL_VERSION,
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
        "2099-01-01",
    ];

    for (label, address) in [
        ("production", prod.address),
        ("conformance_server", adapter.address),
    ] {
        // Unsupported matching revisions -> HTTP 400 + -32022 + canonical supported/requested data
        for (idx, revision) in all_unsupported.iter().enumerate() {
            let resp = post_modern(
                address,
                100 + i64::try_from(idx).unwrap(),
                "server/discover",
                json!({}),
                "application/json",
                revision,
                None,
            );
            assert_eq!(resp.status, 400, "{label} unsupported {revision}");
            let body = resp.json();
            assert_eq!(
                body["error"]["code"],
                json!(UNSUPPORTED_PROTOCOL_VERSION_ERROR_CODE),
                "{label} {revision}: {body}"
            );
            assert_eq!(
                body["error"]["data"],
                json!({
                    "supported": [FINAL_PROTOCOL_VERSION],
                    "requested": revision,
                }),
                "{label} {revision}: {body}"
            );
        }

        // Malformed HTTP revisions:
        // 1. Header/body mismatch -> HTTP 400, -32020
        let mismatch_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "server/discover",
            "params": {"_meta": modern_meta("2025-11-25", json!({}))},
        }))
        .unwrap();
        let mismatch = send_raw_http(
            address,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("MCP-Protocol-Version", FINAL_PROTOCOL_VERSION),
                ("Mcp-Method", "server/discover"),
            ],
            &mismatch_body,
        );
        assert_eq!(mismatch.status, 400, "{label} header/body mismatch");
        assert_eq!(mismatch.json()["error"]["code"], -32020, "{label}");

        // 2. Missing MCP-Protocol-Version header -> HTTP 400, -32020
        let valid_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "server/discover",
            "params": {"_meta": modern_meta(FINAL_PROTOCOL_VERSION, json!({}))},
        }))
        .unwrap();
        let missing_hdr = send_raw_http(
            address,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("Mcp-Method", "server/discover"),
            ],
            &valid_body,
        );
        assert_eq!(missing_hdr.status, 400, "{label} missing version header");
        assert_eq!(missing_hdr.json()["error"]["code"], -32020, "{label}");

        // 3. Empty version header + empty body version -> HTTP 400, -32020
        let empty_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "server/discover",
            "params": {"_meta": modern_meta("", json!({}))},
        }))
        .unwrap();
        let empty = send_raw_http(
            address,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("MCP-Protocol-Version", ""),
                ("Mcp-Method", "server/discover"),
            ],
            &empty_body,
        );
        assert_eq!(empty.status, 400, "{label} empty version");
        assert_eq!(empty.json()["error"]["code"], -32020, "{label}");

        // 4. Non-string body version (number / null) -> HTTP 400, -32602
        for (req_id, bad_val) in [(204, json!(2026)), (205, Value::Null)] {
            let bad_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": bad_val,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            }))
            .unwrap();
            let resp = send_raw_http(
                address,
                "POST",
                "/mcp",
                &[
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json"),
                    ("MCP-Protocol-Version", FINAL_PROTOCOL_VERSION),
                    ("Mcp-Method", "server/discover"),
                ],
                &bad_body,
            );
            assert_eq!(resp.status, 400, "{label} non-string version");
            assert_eq!(resp.json()["error"]["code"], -32602, "{label}");
        }

        // 5. Missing _meta completely -> HTTP 400, -32602
        let no_meta_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 206,
            "method": "server/discover",
            "params": {},
        }))
        .unwrap();
        let no_meta = send_raw_http(
            address,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("MCP-Protocol-Version", FINAL_PROTOCOL_VERSION),
                ("Mcp-Method", "server/discover"),
            ],
            &no_meta_body,
        );
        assert_eq!(no_meta.status, 400, "{label} missing _meta");
        assert_eq!(no_meta.json()["error"]["code"], -32602, "{label}");
    }

    // Modern stdio: unsupported valid tokens get -32022; malformed strings/non-strings get -32602;
    // valid 2026-07-28 succeeds on the exact same connection.
    let mut stdio_requests = Vec::new();
    for (idx, revision) in all_unsupported.iter().enumerate() {
        stdio_requests.push(json!({
            "jsonrpc": "2.0",
            "id": 300 + i64::try_from(idx).unwrap(),
            "method": "server/discover",
            "params": {"_meta": modern_meta(revision, json!({}))},
        }));
    }
    for (idx, malformed) in [
        json!(""),
        json!("   "),
        json!(" 2026-07-28"),
        json!("2026-07-28\n"),
        json!(2026),
        Value::Null,
    ]
    .iter()
    .enumerate()
    {
        stdio_requests.push(json!({
            "jsonrpc": "2.0",
            "id": 400 + i64::try_from(idx).unwrap(),
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": malformed,
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        }));
    }
    stdio_requests.push(json!({
        "jsonrpc": "2.0",
        "id": 500,
        "method": "server/discover",
        "params": {"_meta": modern_meta(FINAL_PROTOCOL_VERSION, json!({}))},
    }));

    let responses = run_raw_stdio(ProtocolPolicy::ModernOnly, &stdio_requests);
    let by_id = |id: i64| -> &Value {
        responses
            .iter()
            .find(|msg| msg.get("id").and_then(Value::as_i64) == Some(id))
            .unwrap_or_else(|| panic!("missing stdio response for id={id}: {responses:?}"))
    };

    for (idx, revision) in all_unsupported.iter().enumerate() {
        let resp = by_id(300 + i64::try_from(idx).unwrap());
        assert_eq!(
            resp["error"]["code"],
            json!(UNSUPPORTED_PROTOCOL_VERSION_ERROR_CODE),
            "stdio unsupported {revision}: {resp}"
        );
        assert_eq!(
            resp["error"]["data"],
            json!({"supported": [FINAL_PROTOCOL_VERSION], "requested": revision}),
            "stdio unsupported {revision}: {resp}"
        );
    }
    for idx in 0..6 {
        let resp = by_id(400 + idx);
        assert_eq!(
            resp["error"]["code"], -32602,
            "stdio malformed idx={idx} must be -32602, not -32022: {resp}"
        );
    }
    let ok = by_id(500);
    assert_eq!(ok["result"]["resultType"], "complete", "{ok}");
    assert_eq!(
        ok["result"]["supportedVersions"],
        json!([FINAL_PROTOCOL_VERSION]),
        "{ok}"
    );
}

// ============================================================================
// Test 3: 2024-11-05 independent client on production Server + conformance_server
//         (HTTP/SSE + stdio: init, negotiation, malformed, discovery, tools, errors)
// ============================================================================

#[test]
fn legacy_2024_11_05_production_vs_conformance_adapter_http_sse_and_stdio() {
    let prod = RunningProductionServer::start();
    let adapter = RunningConformanceAdapter::start();

    for (label, address, expected_server_name) in [
        (
            "production",
            prod.address,
            "production-qualification-server",
        ),
        (
            "conformance_server",
            adapter.address,
            "fastmcp-rust-conformance",
        ),
    ] {
        // 1. Exact 2024-11-05 lifecycle + malformed refusal before init + discovery + tools + errors
        let mut session = RawLegacySseSession::open(address);

        // Malformed initialize revisions MUST be rejected (-32600) without initializing the session.
        for (idx, malformed) in [
            json!(""),
            json!("   "),
            json!(" 2024-11-05"),
            json!("2024-11-05\r\n"),
            json!(2025),
            json!(true),
            Value::Null,
        ]
        .iter()
        .enumerate()
        {
            let id = 10 + i64::try_from(idx).unwrap();
            let post = session.post_json(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": {
                    "protocolVersion": malformed,
                    "capabilities": {},
                    "clientInfo": {"name": "independent-2024-client", "version": "1.0.0"},
                },
            }));
            // Exact-2024 HTTP POST /messages rejects invalid envelopes at ingress
            // with HTTP 400 before mutating session lifecycle state.
            assert_eq!(
                post.status, 400,
                "{label} malformed 2024 initialize {malformed:?} must fail with HTTP 400"
            );
        }

        // Valid 2024-11-05 initialize still succeeds on the unmutated session.
        let init_post = session.post_json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "independent-2024-client", "version": "1.0.0"},
            },
        }));
        assert!(
            init_post.status == 202 || init_post.status == 200,
            "{label} init status={}",
            init_post.status
        );
        let init_resp = session.read_response_for_id(1);
        assert_eq!(
            init_resp["result"]["protocolVersion"], LEGACY_PROTOCOL_VERSION,
            "{label}: {init_resp}"
        );
        assert_eq!(
            init_resp["result"]["serverInfo"]["name"], expected_server_name,
            "{label}: {init_resp}"
        );
        assert!(init_resp["result"]["capabilities"]["tools"].is_object());

        let notif_post = session.post_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }));
        assert!(
            notif_post.status == 202 || notif_post.status == 200,
            "{label} initialized notification status={}",
            notif_post.status
        );

        // tools/list
        let _ = session.post_json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
        let list_resp = session.read_response_for_id(2);
        let names: Vec<&str> = list_resp["result"]["tools"]
            .as_array()
            .expect("2024 tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"test_simple_text"), "{label}");
        assert!(names.contains(&"test_error_handling"), "{label}");

        // tools/call success
        let _ = session.post_json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "test_simple_text", "arguments": {}},
        }));
        let call_resp = session.read_response_for_id(3);
        assert_eq!(
            call_resp["result"]["content"][0]["text"],
            "This is a simple text response for testing.",
            "{label}: {call_resp}"
        );
        assert!(
            call_resp["result"].get("resultType").is_none(),
            "{label}: exact 2024 result must not emit 2026 resultType: {call_resp}"
        );

        // tools/call in-band error
        let _ = session.post_json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "test_error_handling", "arguments": {}},
        }));
        let err_call = session.read_response_for_id(4);
        assert_eq!(
            err_call["result"]["isError"],
            json!(true),
            "{label}: {err_call}"
        );

        // unknown tool on exact-2024 (`-32601` MethodNotFound; distinct from modern 2026-07-28 `-32602`)
        let _ = session.post_json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "no_such_tool", "arguments": {}},
        }));
        assert_eq!(
            session.read_response_for_id(5)["error"]["code"],
            -32601,
            "{label}"
        );

        let modern_on_legacy = session.post_json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "server/discover",
        }));
        assert_eq!(
            modern_on_legacy.status, 400,
            "{label}: modern-only method must be rejected at exact-2024 POST ingress"
        );

        // 2. Unsupported intermediate revision proposals negotiate back to 2024-11-05
        for proposal in UNSUPPORTED_INTERMEDIATE_REVISIONS {
            let mut neg = RawLegacySseSession::open(address);
            let _ = neg.post_json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": proposal,
                    "capabilities": {},
                    "clientInfo": {"name": "negotiation-client", "version": "1.0.0"},
                },
            }));
            let resp = neg.read_response_for_id(1);
            assert_eq!(
                resp["result"]["protocolVersion"], LEGACY_PROTOCOL_VERSION,
                "{label} proposal {proposal} must negotiate to 2024-11-05: {resp}"
            );
            let _ = neg.post_json(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }));
            let _ = neg.post_json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "test_simple_text", "arguments": {}},
            }));
            let ok = neg.read_response_for_id(2);
            assert_eq!(
                ok["result"]["content"][0]["text"], "This is a simple text response for testing.",
                "{label} proposal {proposal} post-negotiation call: {ok}"
            );
        }
    }

    // 3. Raw stdio 2024-11-05 (Auto policy): exact, negotiated proposals, and malformed proposals
    for proposal in [
        LEGACY_PROTOCOL_VERSION,
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
        "2099-01-01",
    ] {
        let responses = run_raw_stdio(
            ProtocolPolicy::Auto,
            &[
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": proposal,
                        "capabilities": {},
                        "clientInfo": {"name": "stdio-2024-client", "version": "1.0.0"},
                    },
                }),
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "test_simple_text", "arguments": {}},
                }),
            ],
        );
        assert_eq!(responses.len(), 2, "stdio {proposal}: {responses:?}");
        assert_eq!(
            responses[0]["result"]["protocolVersion"], LEGACY_PROTOCOL_VERSION,
            "stdio {proposal}: {responses:?}"
        );
        assert_eq!(
            responses[1]["result"]["content"][0]["text"],
            "This is a simple text response for testing.",
            "stdio {proposal}: {responses:?}"
        );
    }

    for malformed in [
        json!(""),
        json!("   "),
        json!(" 2024-11-05"),
        json!("2024-11-05\r\n"),
        json!(2025),
    ] {
        let responses = run_raw_stdio(
            ProtocolPolicy::Auto,
            &[json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "initialize",
                "params": {
                    "protocolVersion": malformed,
                    "capabilities": {},
                    "clientInfo": {"name": "stdio-malformed-client", "version": "1.0.0"},
                },
            })],
        );
        assert_eq!(responses.len(), 1, "{malformed:?}: {responses:?}");
        assert_eq!(
            responses[0]["error"]["code"], -32600,
            "stdio malformed {malformed:?}: {responses:?}"
        );
    }
}

// ============================================================================
// Test 4: Cancellation and client disconnect during an in-flight tool call
// ============================================================================

#[test]
fn disconnect_and_cancellation_during_inflight_tool_call() {
    let prod = RunningProductionServer::start();
    let adapter = RunningConformanceAdapter::start();

    // 1. Production Server (2026-07-28 HTTP SSE): client drops mid-flight while
    //    `streaming_wait` emits progress; server observes disconnect and cancels
    //    the handler cooperatively while serving a subsequent call cleanly.
    prod.streaming_probe.reset();
    {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "streaming_wait",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "progressToken": "disconnect-probe",
                },
            },
        }))
        .unwrap();
        let mut peer = TcpStream::connect_timeout(&prod.address, IO_TIMEOUT).unwrap();
        peer.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nMCP-Protocol-Version: {FINAL_PROTOCOL_VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: streaming_wait\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            prod.address,
            body.len()
        );
        peer.write_all(req.as_bytes()).unwrap();
        peer.write_all(&body).unwrap();
        peer.flush().unwrap();

        wait_until("streaming_wait handler entry", || {
            prod.streaming_probe.entered.load(Ordering::Acquire)
        });
        assert!(!prod.streaming_probe.observed_cancel.load(Ordering::Acquire));
        // Allow initial SSE progress frame to reach the peer socket receive
        // buffer, then drop unread so the kernel emits TCP RST on disconnect.
        thread::sleep(Duration::from_millis(50));
        drop(peer);
    }
    wait_until("streaming_wait observing client disconnect", || {
        prod.streaming_probe.observed_cancel.load(Ordering::Acquire)
    });
    wait_until("streaming_wait cooperative exit", || {
        prod.streaming_probe.exited.load(Ordering::Acquire)
    });
    let healthy_after_disconnect = post_modern(
        prod.address,
        702,
        "tools/call",
        json!({"name": "test_simple_text", "arguments": {}}),
        "application/json",
        FINAL_PROTOCOL_VERSION,
        Some("test_simple_text"),
    );
    assert_eq!(healthy_after_disconnect.status, 200);
    assert_eq!(
        healthy_after_disconnect.json()["result"]["content"][0]["text"],
        "This is a simple text response for testing."
    );

    // 2. Live conformance_server adapter (2026-07-28 HTTP): disconnect mid-flight
    //    during `test_tool_with_progress`, then verify server remains healthy.
    {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 703,
            "method": "tools/call",
            "params": {
                "name": "test_tool_with_progress",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": FINAL_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "progressToken": "disconnect-probe",
                },
            },
        }))
        .unwrap();
        let mut peer = TcpStream::connect_timeout(&adapter.address, IO_TIMEOUT).unwrap();
        peer.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nMCP-Protocol-Version: {FINAL_PROTOCOL_VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: test_tool_with_progress\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            adapter.address,
            body.len()
        );
        peer.write_all(req.as_bytes()).unwrap();
        peer.write_all(&body).unwrap();
        peer.flush().unwrap();
        thread::sleep(Duration::from_millis(25));
        drop(peer);
    }
    let adapter_healthy = post_modern(
        adapter.address,
        704,
        "tools/call",
        json!({"name": "test_simple_text", "arguments": {}}),
        "application/json",
        FINAL_PROTOCOL_VERSION,
        Some("test_simple_text"),
    );
    assert_eq!(adapter_healthy.status, 200);
    assert_eq!(
        adapter_healthy.json()["result"]["content"][0]["text"],
        "This is a simple text response for testing."
    );

    // 3. Production Server (2024-11-05 HTTP/SSE): explicit `notifications/cancelled`
    //    cancels an in-flight `blocking_wait` tool call and keeps session alive.
    prod.blocking_probe.reset();
    let mut legacy = RawLegacySseSession::open(prod.address);
    let _ = legacy.post_json(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": LEGACY_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "cancel-2024-client", "version": "1.0.0"},
        },
    }));
    assert_eq!(
        legacy.read_response_for_id(1)["result"]["protocolVersion"],
        LEGACY_PROTOCOL_VERSION
    );
    let _ = legacy.post_json(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    }));

    let blocking_address = prod.address;
    let blocking_path = legacy.messages_path.clone();
    let blocking_post = thread::spawn(move || {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 801,
            "method": "tools/call",
            "params": {"name": "blocking_wait", "arguments": {}},
        }))
        .unwrap();
        send_raw_http(
            blocking_address,
            "POST",
            &blocking_path,
            &[("Content-Type", "application/json")],
            &body,
        )
    });
    wait_until("2024 blocking_wait entry", || {
        prod.blocking_probe.entered.load(Ordering::Acquire)
    });
    assert!(!prod.blocking_probe.observed_cancel.load(Ordering::Acquire));

    let cancel_post = legacy.post_json(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {
            "requestId": 801,
            "reason": "client cancelled in-flight tool call",
        },
    }));
    assert!(
        cancel_post.status == 202 || cancel_post.status == 200,
        "notifications/cancelled status={}",
        cancel_post.status
    );
    wait_until(
        "2024 blocking_wait observing notifications/cancelled",
        || prod.blocking_probe.observed_cancel.load(Ordering::Acquire),
    );
    wait_until("2024 blocking_wait cooperative exit", || {
        prod.blocking_probe.exited.load(Ordering::Acquire)
    });
    let blocking_post_resp = blocking_post.join().expect("join blocking_wait POST");
    assert!(
        blocking_post_resp.status == 202 || blocking_post_resp.status == 200,
        "blocking_wait POST status={}",
        blocking_post_resp.status
    );

    // Session remains healthy after cancelling request 801.
    let _ = legacy.post_json(&json!({
        "jsonrpc": "2.0",
        "id": 802,
        "method": "tools/call",
        "params": {"name": "test_simple_text", "arguments": {}},
    }));
    assert_eq!(
        legacy.read_response_for_id(802)["result"]["content"][0]["text"],
        "This is a simple text response for testing."
    );
}
