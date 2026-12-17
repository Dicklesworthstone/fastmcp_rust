//! LEG-HTTP-01 B — exact `2024-11-05` GET+SSE origin/auth security, framing,
//! backpressure, and deterministic close.
//!
//! External consumer of the shipped `fastmcp_client` public surface, reached as
//! a downstream crate reaches it — never `use super::` and never a
//! `#[cfg(test)]` module (PL-3). Every case drives the real
//! `LegacySseHttpClient` over real loopback sockets.
//!
//! # The bounds here are measured, never declared
//!
//! The acceptance criteria forbid copied-constant evidence, and the transport's
//! limits are private to it. So the line bound is found by **doubling a real SSE
//! data line until the shipped transport refuses it**, and the observation
//! records the accepted/refused bracket rather than asserting an exact number
//! the probe never established. If the transport's bound moves, this moves with
//! it; nothing is hand-synced.
//!
//! # Framing
//!
//! Every streaming body is `Transfer-Encoding: chunked` with a terminating
//! `0\r\n\r\n`. A response head carrying neither `Content-Length` nor
//! `Transfer-Encoding` frames an EMPTY body in asupersync, so an under-asserting
//! case would pass against a stream that never delivered anything.

use std::future::{Future, poll_fn};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::TcpListener as AsyncTcpListener;
use asupersync::runtime::{Runtime, RuntimeBuilder, reactor::create_reactor};
use asupersync::time::{TimerDriverHandle, VirtualClock};
use asupersync::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder};
use asupersync::{CancelKind, Cx};
use fastmcp_client::http_auth::BoundBearerCredential;
use fastmcp_client::http_executor::{
    ClientHttpConnection, ClientHttpConnectionError, LegacySseHttpClient, LegacySseHttpClientError,
    ModernHttpClient, ModernHttpClientError, ModernHttpExecutorError,
};
use fastmcp_client::{
    CanonicalHttpUrl, ClientBuilder, ClientProtocolPlan, LEG_HTTP_01_B_EVALUATOR_MANIFEST_V1,
    LimitConflict, ObservedLimit, ProtocolPolicy, RequestTimeoutPolicy, RequestTimeoutSource,
    frozen_limits, leg_http_01_b_manifest_digest, ordered_rows,
};
use fastmcp_protocol::{
    ClientCapabilities, ClientInfo, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, RequestId,
};

/// Largest line the probe will attempt. The frozen guarded floor is 8 MiB + 8 B,
/// so a transport that admits this has no line conflict to record.
const PROBE_CEILING_BYTES: usize = 8 * 1024 * 1024 + 8;

/// TEST-ONLY private CA and `localhost`/`127.0.0.1`/`::1` leaf, valid 2020-2049,
/// the same fixture chain the OAuth challenge target uses.
const TEST_ROOT: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBgzCCASmgAwIBAgICA+kwCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMCcxJTAjBgNVBAMMHEZhc3RNQ1AgT0F1dGggVEVTVCBPTkxZIFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5t2O8JZ0hNjgI38E9Ov6i6mKoDRGo\nApMsykFkvgb6Zm9/5gCZ90eIKw7aWgK6iNs7lbtVY9mysZBIqm6pKQO2o0UwQzAS\nBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU6QNI\nrmvMiLoV3jIoCyohXARwI8gwCgYIKoZIzj0EAwIDSAAwRQIgCKOrW3vhzUJ2EyuY\nvQUTdqGFhy0zEHj4ITFLvXPz1X8CIQCLKD4EKCvS/zkBSu/6uee1WV9d97UpK3yW\nX/aCEJ5+hA==\n-----END CERTIFICATE-----\n";
const TEST_LEAF: &[u8] = b"-----BEGIN CERTIFICATE-----\nMIIBjjCCATSgAwIBAgICA+owCgYIKoZIzj0EAwIwJzElMCMGA1UEAwwcRmFzdE1D\nUCBPQXV0aCBURVNUIE9OTFkgUm9vdDAeFw0yMDAxMDEwMDAwMDBaFw00OTEyMzEw\nMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\nAwEHA0IABPPKylLna9VpWAlpshHBhSsQHNOv3BaEGX4HSBhHiBVel0ce+qfHF15O\n0T63Zlp7TtxlMdEY+rPpgioSFDQVadijYzBhMAwGA1UdEwEB/wQCMAAwLAYDVR0R\nBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQM\nMAoGCCsGAQUFBwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA\n6qrAr2qp/t6K62T9Et2mUU/zfd4kJb+ekyoAim1yTFcCICb6SdVY2fg15/SXf0vE\nIvYelqtTk8FQInCEcIxvfF3m\n-----END CERTIFICATE-----\n";
const TEST_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcCe44IBKhbw+D/s7\nBjDHOOV0g+EoxFno7VJGKhJeer2hRANCAATzyspS52vVaVgJabIRwYUrEBzTr9wW\nhBl+B0gYR4gVXpdHHvqnxxdeTtE+t2Zae07cZTHRGPqz6YIqEhQ0FWnY\n-----END PRIVATE KEY-----\n";

/// Drives two futures on one task until both finish.
async fn pair<L: Future, R: Future>(left: L, right: R) -> (L::Output, R::Output) {
    let mut left = Box::pin(left);
    let mut right = Box::pin(right);
    let mut one = None;
    let mut two = None;
    poll_fn(|task| {
        if one.is_none()
            && let Poll::Ready(result) = left.as_mut().poll(task)
        {
            one = Some(result);
        }
        if two.is_none()
            && let Poll::Ready(result) = right.as_mut().poll(task)
        {
            two = Some(result);
        }
        match (one.take(), two.take()) {
            (Some(one), Some(two)) => Poll::Ready((one, two)),
            (left_result, right_result) => {
                one = left_result;
                two = right_result;
                Poll::Pending
            }
        }
    })
    .await
}

fn runtime_block_on<F: std::future::Future>(future: F) -> F::Output {
    RuntimeBuilder::current_thread()
        .build()
        .expect("the test owns its caller runtime")
        .block_on(future)
}

fn client_info() -> ClientInfo {
    ClientInfo {
        name: "leg-http-01-b-client".to_owned(),
        version: "1.0.0".to_owned(),
    }
}

fn plan(modern: &str, sse: &str, message: &str) -> ClientProtocolPlan {
    let url = |value: &str| CanonicalHttpUrl::parse(value).expect("fixture target is canonical");
    ClientProtocolPlan::http(
        ProtocolPolicy::Auto,
        Some(url(modern)),
        Some(url(sse)),
        Some(url(message)),
        "credential-partition-leg-http-01-b".to_owned(),
        "security-partition-leg-http-01-b".to_owned(),
        "native-h1-leg-http-01-b".to_owned(),
        1,
        1,
        0,
    )
    .expect("the dual-era plan is accepted")
}

fn accept_bounded(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(20);
    listener.set_nonblocking(true).expect("set nonblocking");
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("set blocking");
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .expect("bound reads");
                stream
                    .set_write_timeout(Some(Duration::from_secs(20)))
                    .expect("bound writes");
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "timed out awaiting a connection");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("unexpected accept error: {error}"),
        }
    }
}

fn read_head(stream: &mut TcpStream) -> String {
    let mut wire = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read request");
        assert!(read > 0, "peer closed before a complete request head");
        wire.extend_from_slice(&chunk[..read]);
        if let Some(end) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&wire[..end + 4]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().expect("numeric length"))
                })
                .unwrap_or(0);
            while wire.len() < end + 4 + length {
                let read = stream.read(&mut chunk).expect("read request body");
                assert!(read > 0, "peer closed before the advertised body");
                wire.extend_from_slice(&chunk[..read]);
            }
            return head;
        }
    }
}

fn write_bounded(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("write head");
    stream.write_all(body).expect("write body");
    stream.flush().expect("flush");
}

/// Writes a redirect or bare status with no body.
fn write_status(stream: &mut TcpStream, status: u16, location: Option<&str>) {
    write!(stream, "HTTP/1.1 {status} Fixture\r\n").expect("write status");
    if let Some(location) = location {
        write!(stream, "Location: {location}\r\n").expect("write location");
    }
    write!(stream, "Content-Length: 0\r\nConnection: close\r\n\r\n").expect("write head end");
    stream.flush().expect("flush");
}

fn begin_sse(stream: &mut TcpStream) {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .expect("write SSE head");
    stream.flush().expect("flush SSE head");
}

/// Accepts a body write that lost a race with the client closing its end.
///
/// Once the response head is out, the client may leave at any byte: it closes
/// as soon as it reaches a typed refusal or has read the last message a case
/// asks for, while this peer is still writing the rest of its script. That
/// close is the behavior under test, not a fixture fault, so a peer-closed
/// error ends the write quietly. Every other I/O error still panics, and what
/// the client observed is asserted on the client side.
fn unless_client_left(written: std::io::Result<()>, what: &str) {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};

    if let Err(error) = written {
        assert!(
            matches!(
                error.kind(),
                BrokenPipe | ConnectionReset | ConnectionAborted
            ),
            "{what}: {error}"
        );
    }
}

/// Writes one chunk. A zero-length chunk would terminate the body, so it is
/// refused rather than silently ending the stream.
fn write_chunk(stream: &mut TcpStream, bytes: &[u8]) {
    assert!(!bytes.is_empty(), "a zero-length chunk would end the body");
    let written = write!(stream, "{:x}\r\n", bytes.len())
        .and_then(|()| stream.write_all(bytes))
        .and_then(|()| write!(stream, "\r\n"))
        .and_then(|()| stream.flush());
    unless_client_left(written, "write chunk");
}

fn end_sse(stream: &mut TcpStream) {
    let written = write!(stream, "0\r\n\r\n").and_then(|()| stream.flush());
    unless_client_left(written, "write terminating chunk");
}

fn endpoint_event(message_target: &str) -> Vec<u8> {
    format!("event: endpoint\ndata: {message_target}\n\n").into_bytes()
}

fn message_event(payload: &str) -> Vec<u8> {
    format!("event: message\ndata: {payload}\n\n").into_bytes()
}

/// What the fixture should do after the `endpoint` event.
#[derive(Debug, Clone)]
enum Script {
    /// Emit one well-formed message and close.
    OneMessage,
    /// Emit a single `data:` line of exactly this many payload bytes.
    DataLine(usize),
    /// Emit a second `endpoint` event, which must never be admitted.
    SecondEndpoint,
    /// Advertise a different message target than the configured one.
    MismatchedEndpoint(String),
    /// Send a first event that is not `endpoint`.
    FirstEventNotEndpoint,
    /// Close the stream before any `endpoint` event.
    CloseBeforeEndpoint,
    /// Answer the SSE GET with this status instead of a stream.
    SseStatus(u16, Option<String>),
}

struct Fixture {
    listener: TcpListener,
    modern: String,
    sse: String,
    message: String,
}

impl Fixture {
    fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture listener");
        let address = listener.local_addr().expect("read fixture address");
        Self {
            listener,
            modern: format!("http://{address}/mcp"),
            sse: format!("http://{address}/legacy-sse"),
            message: format!("http://{address}/legacy-message"),
        }
    }
}

/// Everything one legacy session observed.
///
/// Rendered as strings so a case can assert on a typed refusal without this
/// target needing to name every private error shape.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct SessionOutcome {
    /// `None` when the legacy lane never opened.
    configured: Option<String>,
    advertised: Option<String>,
    /// One rendered result per `next_message` call performed.
    messages: Vec<String>,
    /// Set when connect or lane selection refused.
    open_error: Option<String>,
}

impl SessionOutcome {
    fn opened(&self) -> bool {
        self.open_error.is_none()
    }
}

/// Runs one legacy session end to end.
///
/// The fixture answers the modern probe with the frozen eligible 404/empty
/// refusal so `Auto` selects the exact-2024 lane, then runs `script`. Every
/// await happens inside the caller runtime: a future doing socket I/O cannot be
/// driven by polling it with a noop waker, because nothing would advance the
/// reactor.
fn legacy_session(script: Script, reads: usize) -> SessionOutcome {
    legacy_session_with(script, reads, false)
}

/// As [`legacy_session`], but optionally cancels the CLIENT's context after the
/// lane opens and before the first read.
///
/// The client is given a context this function mints, never the ambient one, so
/// cancelling it cancels the client alone and leaves the runtime's own context
/// intact. `Cx::clone` would not do: it is an alias, so cancelling a clone would
/// take the ambient domain down with it.
fn legacy_session_with(script: Script, reads: usize, cancel_before_read: bool) -> SessionOutcome {
    let fixture = Fixture::bind();
    let (modern, sse, message) = (
        fixture.modern.clone(),
        fixture.sse.clone(),
        fixture.message.clone(),
    );
    let listener = fixture.listener;
    let message_for_server = message.clone();
    let (ready_tx, ready_rx) = mpsc::channel::<()>();

    let server = thread::spawn(move || {
        // 1. The disposable modern probe: the frozen eligible refusal.
        let mut probe = accept_bounded(&listener);
        let _ = read_head(&mut probe);
        write_bounded(&mut probe, 404, "text/plain", b"");
        drop(probe);

        // 2. The one legacy SSE GET.
        let mut sse_stream = accept_bounded(&listener);
        let head = read_head(&mut sse_stream);
        assert!(
            head.starts_with("GET /legacy-sse HTTP/1.1\r\n"),
            "the legacy lane must GET its configured SSE route: {head:?}"
        );
        assert!(
            !head.contains("MCP-Protocol-Version:"),
            "the exact-2024 GET must not carry modern routing headers"
        );

        if let Script::SseStatus(status, location) = &script {
            write_status(&mut sse_stream, *status, location.as_deref());
            let _ = ready_tx.send(());
            return;
        }

        begin_sse(&mut sse_stream);
        match &script {
            Script::FirstEventNotEndpoint => {
                write_chunk(
                    &mut sse_stream,
                    &message_event(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
                );
                end_sse(&mut sse_stream);
            }
            Script::CloseBeforeEndpoint => {
                write_chunk(&mut sse_stream, b": keepalive\n\n");
                end_sse(&mut sse_stream);
            }
            Script::MismatchedEndpoint(other) => {
                write_chunk(&mut sse_stream, &endpoint_event(other));
                end_sse(&mut sse_stream);
            }
            Script::OneMessage => {
                write_chunk(&mut sse_stream, &endpoint_event(&message_for_server));
                write_chunk(
                    &mut sse_stream,
                    &message_event(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#),
                );
                end_sse(&mut sse_stream);
            }
            Script::SecondEndpoint => {
                write_chunk(&mut sse_stream, &endpoint_event(&message_for_server));
                write_chunk(&mut sse_stream, &endpoint_event(&message_for_server));
                end_sse(&mut sse_stream);
            }
            Script::DataLine(size) => {
                write_chunk(&mut sse_stream, &endpoint_event(&message_for_server));
                write_chunk(
                    &mut sse_stream,
                    &message_event(&sized_jsonrpc_payload(*size)),
                );
                end_sse(&mut sse_stream);
            }
            Script::SseStatus(..) => unreachable!("handled above"),
        }
        let _ = ready_tx.send(());
    });

    let outcome = runtime_block_on(async {
        // A context minted for the client, not the ambient one.
        let cx = Cx::for_request();
        let mut outcome = SessionOutcome::default();
        let connected = ModernHttpClient::connect(
            &cx,
            plan(&modern, &sse, &message),
            client_info(),
            ClientCapabilities::default(),
        )
        .await;
        let mut legacy = match connected {
            Ok(selected) => match selected.into_legacy_sse() {
                Some(legacy) => legacy,
                None => {
                    outcome.open_error =
                        Some("the eligible refusal did not open the legacy lane".to_owned());
                    return outcome;
                }
            },
            Err(error) => {
                outcome.open_error = Some(format!("{error:?}"));
                return outcome;
            }
        };
        outcome.configured = Some(legacy.configured_message_post_target().to_owned());
        outcome.advertised = Some(legacy.advertised_message_post_target().to_owned());
        if cancel_before_read {
            cx.cancel_with(CancelKind::User, Some("leg-http-01-b row 10"));
        }
        for _ in 0..reads {
            let result = legacy.next_message(&cx).await;
            outcome.messages.push(format!("{result:?}"));
        }
        outcome
    });

    let _ = ready_rx.recv_timeout(Duration::from_secs(20));
    let _ = server.join();
    outcome
}

/// Builds a VALID JSON-RPC message whose `data:` payload is exactly `size`
/// bytes, so line length is the ONLY variable across probe sizes.
///
/// An earlier revision padded with raw `x` bytes. That payload is not JSON-RPC,
/// so every probe was refused by the decoder regardless of its length and the
/// search never admitted anything - the measurement was vacuous and the ratio
/// computed from it was an artifact of the first probe size, not a bound.
fn sized_jsonrpc_payload(size: usize) -> String {
    let envelope = r#"{"jsonrpc":"2.0","id":1,"result":{"pad":""}}"#;
    assert!(
        size >= envelope.len(),
        "a probe size must leave room for the JSON-RPC envelope ({} bytes)",
        envelope.len()
    );
    let pad = "x".repeat(size - envelope.len());
    format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"pad":"{pad}"}}}}"#)
}

/// What the shipped transport did with one sized line.
#[derive(Debug)]
enum LineProbe {
    /// Admitted and decoded as one JSON-RPC message.
    Admitted,
    /// Refused specifically because of its size.
    RefusedForSize,
    /// Anything else. Never counted as either, because a probe that cannot tell
    /// admission from refusal has measured nothing.
    Inconclusive(String),
}

/// Feeds one valid, sized `data:` line and classifies the transport's answer.
fn probe_line(size: usize) -> LineProbe {
    let outcome = legacy_session(Script::DataLine(size), 1);
    if !outcome.opened() {
        return LineProbe::Inconclusive(format!(
            "the legacy lane did not open: {:?}",
            outcome.open_error
        ));
    }
    let Some(observed) = outcome.messages.first() else {
        return LineProbe::Inconclusive("no read was performed".to_owned());
    };
    if observed.starts_with("Ok(Some(") {
        LineProbe::Admitted
    } else if observed.contains("SseLineTooLong") || observed.contains("SseEventTooLarge") {
        LineProbe::RefusedForSize
    } else {
        LineProbe::Inconclusive(observed.clone())
    }
}

/// Measures the shipped SSE line bound by doubling until a SIZE refusal.
///
/// Returns the accepted/refused bracket, or `None` when the transport admits the
/// frozen guarded floor and there is therefore no conflict to record.
///
/// Panics rather than returning a bracket when the transport never admits
/// anything or answers inconclusively: a conflict recorded against a measurement
/// that never happened is worse than no conflict, because the number in it is
/// evidence someone will act on.
fn measure_sse_line_bound() -> Option<ObservedLimit> {
    let mut accepted = 0_usize;
    let mut size = 1024_usize;
    while size <= PROBE_CEILING_BYTES {
        match probe_line(size) {
            LineProbe::Admitted => {
                accepted = size;
                size = size.saturating_mul(2);
            }
            LineProbe::RefusedForSize => {
                assert!(
                    accepted > 0,
                    "the transport refused {size} bytes for size without ever admitting a \
                     smaller line, so no bound was bracketed. A conflict computed from this \
                     would divide the frozen floor by the first probe size and report an \
                     artifact, not a measurement."
                );
                return Some(ObservedLimit::new(accepted as u64, size as u64));
            }
            LineProbe::Inconclusive(reason) => panic!(
                "the line probe at {size} bytes is INCONCLUSIVE ({reason}); it distinguishes \
                 neither admission nor a size refusal, so nothing may be recorded from it"
            ),
        }
    }
    None
}

/// One step a scripted legacy peer serves, in order, on one listener.
enum Step {
    /// The disposable modern probe, answered with the frozen eligible refusal.
    ModernProbe,
    /// A valid modern discovery, used to prove reconnect cannot change eras.
    ModernDiscovery,
    /// A legacy SSE GET answered with a chunked event stream that carries
    /// `extra_headers`, then `events`, and is then ended or held open.
    Stream {
        extra_headers: &'static [(&'static str, &'static str)],
        events: Vec<Vec<u8>>,
        end: bool,
    },
    /// Accepts the GET and retains its socket without writing a response head.
    HoldGet,
    /// A legacy SSE GET answered with a bare status.
    GetStatus(u16),
    /// Legacy SSE GETs, each answered with one `endpoint` event for the next
    /// session and then ended, until none arrives within the quiet window.
    EndingStreamsUntilQuiet,
    /// Refuses each new SSE GET until the client's finite retry bound stops I/O.
    RejectGetsUntilQuiet(u16),
    /// A message POST answered with `status` and `extra_headers`.
    Post {
        status: u16,
        extra_headers: &'static [(&'static str, &'static str)],
    },
    /// Accepts the POST and holds it after the supplied reply prefix.
    HoldPost(&'static [u8]),
    /// One chunk written on the most recently held stream.
    Write(Vec<u8>),
    /// Ends the most recently held stream.
    End,
    /// Waits for the client to close the most recently held stream.
    ExpectHeldClosed,
    /// Requires the old generation's socket to close before continuing the script.
    AssertHeldClosed,
    /// Checks callback retirement after the next generation's GET is observed.
    AssertNoActiveCallbacks(Arc<std::sync::atomic::AtomicUsize>),
    /// Waits until the test signals, so a later write lands at a chosen
    /// virtual time.
    Await(mpsc::Receiver<()>),
    /// Confirms all preceding writes before the test resumes the receiver.
    Signal(mpsc::Sender<()>),
}

/// Everything a scripted peer received.
#[derive(Debug, Default)]
struct PeerLog {
    /// Every request head, in arrival order.
    heads: Vec<String>,
    /// `(request line, body)` for every message POST.
    posts: Vec<(String, String)>,
    /// Heads of connections that arrived when none was scripted.
    unexpected: Vec<String>,
    /// Whether the client closed the held stream, when a step asked.
    held_closed_by_client: Option<bool>,
}

impl PeerLog {
    fn count(&self, request_line_prefix: &str) -> usize {
        self.heads
            .iter()
            .filter(|head| head.starts_with(request_line_prefix))
            .count()
    }

    fn gets(&self) -> usize {
        self.count("GET /legacy-sse ")
    }

    fn modern_probes(&self) -> usize {
        self.count("POST /mcp ")
    }

    /// Whether any exact-2024 request carried a header of this name. The one
    /// modern probe is a modern request and is excluded.
    fn legacy_carried(&self, name: &str) -> bool {
        self.heads
            .iter()
            .filter(|head| !head.starts_with("POST /mcp "))
            .any(|head| {
                head.lines().skip(1).any(|line| {
                    line.split_once(':')
                        .is_some_and(|(field, _)| field.trim().eq_ignore_ascii_case(name))
                })
            })
    }

    /// Asserts what every legacy exchange must hold: one modern probe and no
    /// other modern request, and legacy requests that carry no credential,
    /// no modern routing header, no 2025 session or replay state, no DELETE,
    /// and nothing the script did not expect.
    fn assert_legacy_hygiene(&self, case: &str) {
        self.assert_legacy_hygiene_for(case, ProtocolPolicy::Auto);
    }

    /// The same hygiene for a selected policy: `Auto` spends exactly one
    /// disposable modern probe, and `LegacyOnly` is forbidden from probing.
    fn assert_legacy_hygiene_for(&self, case: &str, policy: ProtocolPolicy) {
        assert_eq!(
            self.modern_probes(),
            usize::from(policy == ProtocolPolicy::Auto),
            "{case}: {policy:?} modern probe count"
        );
        for header in [
            "Authorization",
            "Mcp-Session-Id",
            "Last-Event-ID",
            "MCP-Protocol-Version",
        ] {
            assert!(
                !self.legacy_carried(header),
                "{case}: no legacy request may carry {header}"
            );
        }
        assert_eq!(self.count("DELETE "), 0, "{case}: no DELETE");
        assert!(
            self.unexpected.is_empty(),
            "{case}: unscripted connections {:?}",
            self.unexpected
        );
    }
}

/// Reads one request head and its `Content-Length` body.
fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut wire = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read request");
        assert!(read > 0, "peer closed before a complete request head");
        wire.extend_from_slice(&chunk[..read]);
        if let Some(end) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&wire[..end + 4]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().expect("numeric length"))
                })
                .unwrap_or(0);
            while wire.len() < end + 4 + length {
                let read = stream.read(&mut chunk).expect("read request body");
                assert!(read > 0, "peer closed before the advertised body");
                wire.extend_from_slice(&chunk[..read]);
            }
            let body = String::from_utf8_lossy(&wire[end + 4..end + 4 + length]).into_owned();
            return (head, body);
        }
    }
}

/// Accepts one connection if it arrives within `window`.
fn accept_within(listener: &TcpListener, window: Duration) -> Option<TcpStream> {
    listener.set_nonblocking(true).expect("set nonblocking");
    let deadline = Instant::now() + window;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("set blocking");
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .expect("bound reads");
                return Some(stream);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("unexpected accept error: {error}"),
        }
    }
}

fn begin_sse_with(stream: &mut TcpStream, extra_headers: &[(&str, &str)]) {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
    )
    .expect("write SSE head");
    for (name, value) in extra_headers {
        write!(stream, "{name}: {value}\r\n").expect("write extra header");
    }
    write!(stream, "\r\n").expect("end SSE head");
    stream.flush().expect("flush SSE head");
}

fn write_post_reply(stream: &mut TcpStream, status: u16, extra_headers: &[(&str, &str)]) {
    write!(stream, "HTTP/1.1 {status} Fixture\r\n").expect("write POST status");
    for (name, value) in extra_headers {
        write!(stream, "{name}: {value}\r\n").expect("write extra header");
    }
    write!(stream, "Content-Length: 0\r\nConnection: close\r\n\r\n").expect("end POST head");
    stream.flush().expect("flush POST reply");
}

/// A scripted legacy peer on its own listener thread.
struct Peer {
    modern: String,
    sse: String,
    message: String,
    server: thread::JoinHandle<PeerLog>,
}

impl Peer {
    /// Serves the steps `script` builds from the configured message target,
    /// then records any connection arriving in a final quiet window.
    fn serve(script: impl FnOnce(&str) -> Vec<Step>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind peer listener");
        let address = listener.local_addr().expect("read peer address");
        let modern = format!("http://{address}/mcp");
        let sse = format!("http://{address}/legacy-sse");
        let message = format!("http://{address}/legacy-message");
        let steps = script(&message);
        let session_base = message.clone();
        let server = thread::spawn(move || {
            let mut log = PeerLog::default();
            let mut held: Vec<TcpStream> = Vec::new();
            let mut next_session = 2_u32;
            for step in steps {
                match step {
                    Step::ModernProbe => {
                        let mut probe = accept_bounded(&listener);
                        let (head, _) = read_request(&mut probe);
                        log.heads.push(head);
                        write_bounded(&mut probe, 404, "text/plain", b"");
                    }
                    Step::ModernDiscovery => {
                        let mut probe = accept_bounded(&listener);
                        let (head, _) = read_request(&mut probe);
                        log.heads.push(head);
                        write_bounded(
                            &mut probe,
                            200,
                            "application/json",
                            br#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"private"}}"#,
                        );
                    }
                    Step::Stream {
                        extra_headers,
                        events,
                        end,
                    } => {
                        let mut stream = accept_bounded(&listener);
                        let (head, _) = read_request(&mut stream);
                        log.heads.push(head);
                        begin_sse_with(&mut stream, extra_headers);
                        for event in events {
                            write_chunk(&mut stream, &event);
                        }
                        if end {
                            end_sse(&mut stream);
                        } else {
                            held.push(stream);
                        }
                    }
                    Step::HoldGet => {
                        let mut stream = accept_bounded(&listener);
                        let (head, _) = read_request(&mut stream);
                        log.heads.push(head);
                        held.push(stream);
                    }
                    Step::GetStatus(status) => {
                        let mut stream = accept_bounded(&listener);
                        let (head, _) = read_request(&mut stream);
                        log.heads.push(head);
                        write_status(&mut stream, status, None);
                    }
                    Step::EndingStreamsUntilQuiet => {
                        while let Some(mut stream) =
                            accept_within(&listener, Duration::from_secs(2))
                        {
                            let (head, _) = read_request(&mut stream);
                            log.heads.push(head);
                            begin_sse_with(&mut stream, &[]);
                            write_chunk(
                                &mut stream,
                                &endpoint_event(&format!("{session_base}?session={next_session}")),
                            );
                            next_session += 1;
                            end_sse(&mut stream);
                        }
                    }
                    Step::RejectGetsUntilQuiet(status) => {
                        while let Some(mut stream) =
                            accept_within(&listener, Duration::from_secs(2))
                        {
                            let (head, _) = read_request(&mut stream);
                            assert!(head.starts_with("GET /legacy-sse "));
                            log.heads.push(head);
                            write_status(&mut stream, status, None);
                        }
                    }
                    Step::Post {
                        status,
                        extra_headers,
                    } => {
                        let mut post = accept_bounded(&listener);
                        let (head, body) = read_request(&mut post);
                        let request_line = head.lines().next().unwrap_or_default().to_owned();
                        log.heads.push(head);
                        log.posts.push((request_line, body));
                        write_post_reply(&mut post, status, extra_headers);
                    }
                    Step::HoldPost(prefix) => {
                        let mut post = accept_bounded(&listener);
                        let (head, body) = read_request(&mut post);
                        log.posts
                            .push((head.lines().next().unwrap().to_owned(), body));
                        log.heads.push(head);
                        post.write_all(prefix).expect("write partial POST reply");
                        post.flush().expect("flush partial reply");
                        held.push(post);
                    }
                    Step::Write(bytes) => {
                        let stream = held.last_mut().expect("a held stream to write");
                        write_chunk(stream, &bytes);
                    }
                    Step::End => {
                        let stream = held.last_mut().expect("a held stream to end");
                        end_sse(stream);
                    }
                    Step::ExpectHeldClosed => {
                        let stream = held.last_mut().expect("a held stream to watch");
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .expect("bound the close wait");
                        let mut byte = [0_u8; 1];
                        log.held_closed_by_client = Some(matches!(stream.read(&mut byte), Ok(0)));
                    }
                    Step::AssertHeldClosed => {
                        let stream = held.last_mut().expect("a held stream to retire");
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .expect("bound the generation retirement");
                        let mut byte = [0_u8; 1];
                        let closed = match stream.read(&mut byte) {
                            Ok(0) => true,
                            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                                true
                            }
                            _ => false,
                        };
                        log.held_closed_by_client = Some(closed);
                        assert!(
                            closed,
                            "the previous generation must close before the next step"
                        );
                    }
                    Step::AssertNoActiveCallbacks(active) => {
                        assert_eq!(
                            active.load(std::sync::atomic::Ordering::SeqCst),
                            0,
                            "a new GET must not overlap callbacks from an abandoned generation",
                        );
                    }
                    Step::Await(signal) => {
                        signal
                            .recv_timeout(Duration::from_secs(20))
                            .expect("the test signals the peer");
                    }
                    Step::Signal(signal) => {
                        signal.send(()).expect("the test awaits the peer's writes");
                    }
                }
            }
            while let Some(mut stray) = accept_within(&listener, Duration::from_millis(400)) {
                stray
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("bound the stray read");
                let mut head = [0_u8; 256];
                let read = stray.read(&mut head).unwrap_or(0);
                log.unexpected
                    .push(String::from_utf8_lossy(&head[..read]).into_owned());
            }
            log
        });
        Self {
            modern,
            sse,
            message,
            server,
        }
    }

    fn finish(self) -> PeerLog {
        self.server
            .join()
            .expect("the scripted peer must not panic")
    }
}

/// Opens the exact-2024 lane against `peer` through the public `Auto` path.
async fn open_legacy(cx: &Cx, peer: &Peer) -> Result<LegacySseHttpClient, String> {
    let selected = ModernHttpClient::connect(
        cx,
        plan(&peer.modern, &peer.sse, &peer.message),
        client_info(),
        ClientCapabilities::default(),
    )
    .await
    .map_err(|error| format!("{error:?}"))?;
    selected
        .into_legacy_sse()
        .ok_or_else(|| "the eligible refusal did not open the legacy lane".to_owned())
}

/// Asserts a stream-level refusal that the parser meets either while `connect`
/// still holds the frame that carried the endpoint event, or on the first
/// read if the offending bytes arrived in a later frame. Either way it is the
/// named typed refusal, and a lane that did open then refuses to POST to the
/// refused stream's target and stays on its first generation.
fn assert_refused_at_open_or_first_read(peer: &Peer, marker: &str) {
    let observed = runtime_block_on(async {
        let cx = Cx::for_request();
        match open_legacy(&cx, peer).await {
            Err(error) => (error, None),
            Ok(mut legacy) => {
                let refusal = format!("{:?}", legacy.next_message(&cx).await);
                let after = format!("{:?}", legacy.send(&cx, &ping(1)).await);
                (refusal, Some((after, legacy.stream_generation())))
            }
        }
    });
    assert!(
        observed.0.contains(marker),
        "{marker}: observed {}",
        observed.0
    );
    if let Some((after, generation)) = observed.1 {
        assert_eq!(after, "Err(StreamGenerationEnded)", "{marker}");
        assert_eq!(generation, 1, "{marker}");
    }
}

/// A runtime whose timers run on `clock`, which moves only when the test
/// advances it; sockets stay real.
fn virtual_runtime(clock: &Arc<VirtualClock>) -> Runtime {
    RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("create the reactor"))
        .with_timer_driver(TimerDriverHandle::with_virtual_clock(Arc::clone(clock)))
        .build()
        .expect("the test owns its virtual-time runtime")
}

/// Advances `clock` once the future paired with this one is already waiting.
async fn advance_after_yield(clock: &VirtualClock, nanos: u64) {
    let mut yielded = false;
    poll_fn(|task| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            task.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
    clock.advance(nanos);
}

/// A broken idle guard must fail this test rather than wait forever on a
/// virtual clock that deliberately stops at the boundary under examination.
async fn bounded_ready<F: Future>(future: F) -> F::Output {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut future = std::pin::pin!(future);
    poll_fn(|task| match future.as_mut().poll(task) {
        Poll::Ready(value) => Poll::Ready(value),
        Poll::Pending => {
            assert!(
                Instant::now() < deadline,
                "the ready-client operation must finish"
            );
            task.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

/// Completes the public ready-client lifecycle with an ordinary request policy
/// longer than the stream idle guard, isolating the stream-lifetime tests.
async fn open_ready_legacy(cx: &Cx, peer: &Peer) -> ClientHttpConnection {
    open_configured_ready_legacy(
        cx,
        peer,
        ProtocolPolicy::Auto,
        RequestTimeoutPolicy::new(Duration::from_secs(90), Duration::from_mins(15))
            .expect("the request policy leaves the stream guard independently observable"),
    )
    .await
}

async fn open_configured_ready_legacy(
    cx: &Cx,
    peer: &Peer,
    policy: ProtocolPolicy,
    timeout: RequestTimeoutPolicy,
) -> ClientHttpConnection {
    let url = |value: &str| CanonicalHttpUrl::parse(value).expect("canonical fixture URL");
    let protocol_plan = ClientProtocolPlan::http(
        policy,
        (policy == ProtocolPolicy::Auto).then(|| url(&peer.modern)),
        Some(url(&peer.sse)),
        Some(url(&peer.message)),
        "request-timeout-credentials".to_owned(),
        "request-timeout-security".to_owned(),
        "native-h1-request-timeout".to_owned(),
        1,
        1,
        0,
    )
    .expect("the selected legacy endpoint plan is valid");
    // connect_http_with_cx only opens the selected transport; the ready
    // client connect runs initialize and notifications/initialized, which the
    // peer script expects before it writes the ready marker.
    let mut connection = ClientBuilder::new()
        .protocol_plan(protocol_plan)
        .request_timeout_policy(timeout)
        .connect_http_client_with_cx(cx)
        .await
        .expect("the public builder completes exact-2024 initialization")
        .into_connection();
    bounded_ready(poll_fn(|_| match connection.take_legacy_notification() {
        Some(notification) => {
            assert_eq!(notification.method, "notifications/resources/list_changed");
            Poll::Ready(())
        }
        None => Poll::Pending,
    }))
    .await;
    connection
}

fn ready_peer_steps(message: &str, policy: ProtocolPolicy) -> Vec<Step> {
    let mut steps = Vec::new();
    if policy == ProtocolPolicy::Auto {
        steps.push(Step::ModernProbe);
    }
    steps.extend([
        Step::Stream {
            extra_headers: &[],
            events: vec![endpoint_event(message)],
            end: false,
        },
        Step::Post {
            status: 202,
            extra_headers: &[],
        },
        Step::Write(message_event(
            r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"request-policy-peer","version":"1"}}}"#,
        )),
        Step::Post {
            status: 202,
            extra_headers: &[],
        },
        Step::Write(ready_marker()),
    ]);
    steps
}

fn ready_marker() -> Vec<u8> {
    message_event(r#"{"jsonrpc":"2.0","method":"notifications/resources/list_changed"}"#)
}

/// Connects through the public ready-client API, retaining its lifecycle owner.
async fn reconnect_test_client(
    cx: &Cx,
    peer: &Peer,
    policy: ProtocolPolicy,
    timeout: RequestTimeoutPolicy,
    handlers: fastmcp_client::ReverseRequestHandlers,
) -> fastmcp_client::HttpClient {
    let url = |value: &str| CanonicalHttpUrl::parse(value).unwrap();
    let protocol_plan = ClientProtocolPlan::http(
        policy,
        (policy == ProtocolPolicy::Auto).then(|| url(&peer.modern)),
        Some(url(&peer.sse)),
        Some(url(&peer.message)),
        "reconnect-credentials".to_owned(),
        "reconnect-security".to_owned(),
        "native-h1-reconnect".to_owned(),
        1,
        1,
        0,
    )
    .unwrap();
    let mut client = ClientBuilder::new()
        .protocol_plan(protocol_plan)
        .request_timeout_policy(timeout)
        .reverse_request_handlers(handlers)
        .connect_http_client_with_cx(cx)
        .await
        .expect("the ready legacy client initializes");
    await_reconnect_ready_marker(&mut client).await;
    client
}

async fn await_reconnect_ready_marker(client: &mut fastmcp_client::HttpClient) {
    bounded_ready(poll_fn(|_| match client.take_legacy_notification() {
        Some(notification) => {
            assert_eq!(notification.method, "notifications/resources/list_changed");
            Poll::Ready(())
        }
        None => Poll::Pending,
    }))
    .await;
}

fn reconnect_initialization(id: i64, version: &str, name: &str) -> Vec<u8> {
    message_event(
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {"name": name, "version": "2"},
                "instructions": "instructions from the new session"
            }
        })
        .to_string(),
    )
}

fn reconnect_session_steps(message: &str, id: i64, name: &str) -> Vec<Step> {
    vec![
        Step::Stream {
            extra_headers: &[],
            events: vec![endpoint_event(message)],
            end: false,
        },
        Step::Post {
            status: 202,
            extra_headers: &[],
        },
        Step::Write(reconnect_initialization(id, "2024-11-05", name)),
        Step::Post {
            status: 202,
            extra_headers: &[],
        },
        Step::Write(ready_marker()),
    ]
}

fn reconnect_test_timeout() -> RequestTimeoutPolicy {
    RequestTimeoutPolicy::new(Duration::from_secs(5), Duration::from_secs(10)).unwrap()
}

#[test]
fn ready_legacy_http_reconnect_refreshes_session_preserves_callbacks_and_never_replays() {
    for policy in [ProtocolPolicy::Auto, ProtocolPolicy::LegacyOnly] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let handlers =
            fastmcp_client::ReverseRequestHandlers::new().with_roots_list(move |_, _, _| {
                callback_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(fastmcp_protocol::ListRootsResult::new(Vec::new())) })
            });
        let peer =
            Peer::serve(|message| {
                let mut steps = ready_peer_steps(&format!("{message}?session=first"), policy);
                steps.extend([
                Step::Post { status: 202, extra_headers: &[] },
                Step::Write(message_event(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#)),
                // This committed tools/call deliberately receives no response.
                Step::Post { status: 202, extra_headers: &[] },
                Step::AssertHeldClosed,
                Step::Stream {
                    extra_headers: &[],
                    events: vec![endpoint_event(&format!("{message}?session=second"))],
                    end: false,
                },
                Step::Post { status: 202, extra_headers: &[] },
                Step::Write(reconnect_initialization(3, "2024-11-05", "reconnected-peer")),
                Step::Post { status: 202, extra_headers: &[] },
                Step::Write(message_event(
                    r#"{"jsonrpc":"2.0","id":"reconnect-roots","method":"roots/list","params":{}}"#,
                )),
                Step::Post { status: 202, extra_headers: &[] },
                Step::Write(ready_marker()),
                Step::Post { status: 202, extra_headers: &[] },
                Step::Write(message_event(r#"{"jsonrpc":"2.0","id":4,"result":{}}"#)),
                Step::AssertHeldClosed,
            ]);
                steps
            });
        runtime_block_on(async {
            let cx = Cx::current().expect("the test owns the caller runtime");
            let mut client =
                reconnect_test_client(&cx, &peer, policy, reconnect_test_timeout(), handlers).await;
            client.ping(&cx).await.unwrap();
            let old_receiver = client.connection().legacy_persistent_receiver().unwrap();
            let mut old_request = client
                .connection_mut()
                .start_legacy_request(
                    &cx,
                    "tools/call",
                    serde_json::json!({"name": "side_effect_once", "arguments": {}}),
                    RequestId::Number(91),
                )
                .await
                .unwrap();
            let identity = client.client_info().clone();
            let capabilities = client.client_capabilities().clone();

            bounded_ready(client.reconnect_legacy_with_cx(&cx))
                .await
                .unwrap();
            assert_eq!(client.connection().protocol_plan().policy(), policy);
            assert_eq!(client.connection().protocol_version(), Some("2024-11-05"));
            assert_eq!(client.server_info().unwrap().name, "reconnected-peer");
            assert_eq!(
                client.instructions(),
                Some("instructions from the new session")
            );
            assert_eq!(
                serde_json::to_value(client.client_info()).unwrap(),
                serde_json::to_value(&identity).unwrap()
            );
            assert_eq!(
                serde_json::to_value(client.client_capabilities()).unwrap(),
                serde_json::to_value(&capabilities).unwrap()
            );
            assert_eq!(
                serde_json::to_value(client.legacy_server_capabilities().unwrap()).unwrap()["tools"]
                    ["listChanged"],
                true
            );
            assert!(matches!(
                bounded_ready(old_request.wait(&cx)).await,
                Err(ClientHttpConnectionError::LegacyPersistentReceiverStopped)
            ));
            assert!(matches!(
                old_receiver
                    .start_request(&cx, "ping", serde_json::json!({}), RequestId::Number(92))
                    .await,
                Err(ClientHttpConnectionError::LegacyPersistentReceiverStopped)
            ));
            await_reconnect_ready_marker(&mut client).await;
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            client.ping(&cx).await.unwrap();
            drop(client);
            drop(old_receiver);
            asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
        });
        let log = peer.finish();
        assert_eq!(log.gets(), 2);
        let messages: Vec<serde_json::Value> = log
            .posts
            .iter()
            .map(|(_, body)| serde_json::from_str(body).unwrap())
            .collect();
        let initialize: Vec<_> = messages
            .iter()
            .filter(|body| body["method"] == "initialize")
            .collect();
        assert_eq!(initialize.len(), 2);
        assert_eq!(initialize[0]["id"], 1);
        assert_eq!(initialize[1]["id"], 3);
        assert_eq!(initialize[0]["params"], initialize[1]["params"]);
        assert_eq!(
            messages
                .iter()
                .filter(|body| body["method"] == "tools/call")
                .count(),
            1
        );
        assert!(
            log.posts
                .iter()
                .filter(|(_, body)| body.contains("side_effect_once"))
                .all(|(line, _)| line.contains("?session=first"))
        );
        assert!(messages.iter().any(|body| body["id"] == "reconnect-roots"
            && body["result"]["roots"] == serde_json::json!([])));
        assert!(
            log.posts
                .iter()
                .filter(|(_, body)| {
                    let message: serde_json::Value = serde_json::from_str(body).unwrap();
                    message["id"] == 3 || message["id"] == 4 || message["id"] == "reconnect-roots"
                })
                .all(|(line, _)| line.contains("?session=second"))
        );
        log.assert_legacy_hygiene_for("ready reconnect with retained callbacks", policy);
    }
}

fn assert_ready_reconnect_refusal_then_recovery(endpoint_mismatch: bool) {
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.push(Step::AssertHeldClosed);
        steps.push(Step::Stream {
            extra_headers: &[],
            events: vec![endpoint_event(if endpoint_mismatch {
                "http://127.0.0.1:1/legacy-message"
            } else {
                message
            })],
            end: false,
        });
        if !endpoint_mismatch {
            steps.extend([
                Step::Post {
                    status: 202,
                    extra_headers: &[],
                },
                Step::Write(reconnect_initialization(2, "2025-11-25", "refused-peer")),
            ]);
        }
        steps.push(Step::AssertHeldClosed);
        steps.extend(reconnect_session_steps(
            &format!("{message}?session=recovered"),
            3,
            "recovered",
        ));
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":4,"result":{}}"#)),
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        let old_receiver = client.connection().legacy_persistent_receiver().unwrap();
        let error = client.reconnect_legacy_with_cx(&cx).await.unwrap_err();
        if endpoint_mismatch {
            assert!(matches!(
                error,
                fastmcp_client::HttpClientError::Connection(ClientHttpConnectionError::Legacy(
                    LegacySseHttpClientError::AdvertisedMessagePostTargetMismatch { .. }
                ))
            ));
        } else {
            assert!(matches!(error,
                fastmcp_client::HttpClientError::LegacyInitializationUnsupportedProtocolVersion { actual }
                if actual == "2025-11-25"
            ));
        }
        assert!(client.server_info().is_none());
        assert!(client.legacy_server_capabilities().is_none());
        assert!(client.instructions().is_none());
        assert_eq!(client.connection().protocol_version(), None);
        assert!(matches!(
            old_receiver
                .start_request(&cx, "ping", serde_json::json!({}), RequestId::Number(93))
                .await,
            Err(ClientHttpConnectionError::LegacyPersistentReceiverStopped)
        ));
        assert!(matches!(
            client
                .connection_mut()
                .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(94))
                .await,
            Err(ClientHttpConnectionError::LegacyPersistentReceiverStopped)
        ));
        client.reconnect_legacy_with_cx(&cx).await.unwrap();
        assert_eq!(client.server_info().unwrap().name, "recovered");
        await_reconnect_ready_marker(&mut client).await;
        client.ping(&cx).await.unwrap();
        drop(client);
        drop(old_receiver);
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 3);
    let initialization_ids: Vec<_> = log
        .posts
        .iter()
        .filter_map(|(_, body)| {
            let message: serde_json::Value = serde_json::from_str(body).unwrap();
            (message["method"] == "initialize").then(|| message["id"].clone())
        })
        .collect();
    assert_eq!(
        initialization_ids,
        if endpoint_mismatch {
            vec![serde_json::json!(1), serde_json::json!(3)]
        } else {
            vec![
                serde_json::json!(1),
                serde_json::json!(2),
                serde_json::json!(3),
            ]
        }
    );
    assert_eq!(log.posts.len(), if endpoint_mismatch { 5 } else { 6 });
    log.assert_legacy_hygiene("refused ready reconnect followed by a fresh attempt");
}

#[test]
fn ready_legacy_http_reconnect_refuses_changed_endpoint_without_restoring_old_posts() {
    assert_ready_reconnect_refusal_then_recovery(true);
}

#[test]
fn ready_legacy_http_reconnect_refuses_wrong_version_and_retries_with_fresh_request_id() {
    assert_ready_reconnect_refusal_then_recovery(false);
}

#[test]
fn ready_legacy_http_reconnect_recovers_after_peer_ends_sse() {
    let (end, end_receiver) = mpsc::channel();
    let (ended, ended_receiver) = mpsc::channel();
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::Await(end_receiver),
            Step::End,
            Step::AssertHeldClosed,
            Step::Signal(ended),
        ]);
        steps.extend(reconnect_session_steps(
            &format!("{message}?session=after-eof"),
            2,
            "after-eof",
        ));
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":3,"result":{}}"#)),
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        end.send(()).unwrap();
        bounded_ready(poll_fn(|_| match ended_receiver.try_recv() {
            Ok(()) => Poll::Ready(()),
            Err(mpsc::TryRecvError::Empty) => Poll::Pending,
            Err(error) => panic!("peer EOF signal failed: {error}"),
        }))
        .await;
        client.reconnect_legacy_with_cx(&cx).await.unwrap();
        assert_eq!(client.server_info().unwrap().name, "after-eof");
        await_reconnect_ready_marker(&mut client).await;
        client.ping(&cx).await.unwrap();
        drop(client);
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 2);
    assert_eq!(log.posts.len(), 5);
    log.assert_legacy_hygiene("ready reconnect after SSE EOF");
}

#[test]
fn ready_legacy_http_reconnect_precancelled_call_preserves_ready_session() {
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#)),
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        let cancelled = Cx::for_request();
        cancelled.cancel_with(CancelKind::User, Some("cancel before reconnect admission"));
        assert!(matches!(
            client.reconnect_legacy_with_cx(&cancelled).await,
            Err(fastmcp_client::HttpClientError::CoreResult(error))
                if error.code == fastmcp_core::McpErrorCode::RequestCancelled
        ));
        assert_eq!(client.connection().protocol_version(), Some("2024-11-05"));
        assert_eq!(client.server_info().unwrap().name, "request-policy-peer");
        client.ping(&cx).await.unwrap();
        drop(client);
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 1);
    assert_eq!(log.posts.len(), 3);
    log.assert_legacy_hygiene("pre-cancelled ready reconnect");
}

#[test]
fn ready_legacy_http_reconnect_cancellation_closes_pending_get_and_retires_old_session() {
    let (seen, received) = mpsc::channel();
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::AssertHeldClosed,
            Step::HoldGet,
            Step::Signal(seen),
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        let controller = cx.clone();
        let cancel = thread::spawn(move || {
            received.recv_timeout(Duration::from_secs(20)).unwrap();
            controller.cancel_with(CancelKind::User, Some("cancel pending ready reconnect"));
        });
        assert!(matches!(
            client.reconnect_legacy_with_cx(&cx).await,
            Err(fastmcp_client::HttpClientError::CoreResult(error))
                if error.code == fastmcp_core::McpErrorCode::RequestCancelled
        ));
        cancel.join().unwrap();
        assert_eq!(client.connection().protocol_version(), None);
        assert!(client.server_info().is_none());
        assert!(client.legacy_server_capabilities().is_none());
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 2);
    assert_eq!(log.posts.len(), 2);
    log.assert_legacy_hygiene("cancelled ready reconnect GET");
}

#[test]
fn ready_legacy_http_reconnect_bounds_get_headers_with_one_absolute_timeout() {
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::AssertHeldClosed,
            Step::HoldGet,
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let timeout =
            RequestTimeoutPolicy::new(Duration::from_secs(1), Duration::from_secs(2)).unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            timeout,
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        let started = Instant::now();
        let error = client.reconnect_legacy_with_cx(&cx).await.unwrap_err();
        assert!(
            matches!(error, fastmcp_client::HttpClientError::CoreResult(error)
            if error.message == "Legacy HTTP reconnect absolute timeout exceeded")
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(client.connection().protocol_version(), None);
        assert!(client.server_info().is_none());
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 2);
    assert_eq!(log.posts.len(), 2);
    log.assert_legacy_hygiene("ready reconnect whole-operation timeout");
}

#[test]
fn ready_legacy_http_reconnect_counts_failed_attempts_and_stops_before_extra_get() {
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([Step::AssertHeldClosed, Step::RejectGetsUntilQuiet(503)]);
        steps
    });
    let admitted = runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            fastmcp_client::ReverseRequestHandlers::new(),
        )
        .await;
        let mut admitted = 0_u32;
        loop {
            match client.reconnect_legacy_with_cx(&cx).await {
                Err(fastmcp_client::HttpClientError::Connection(
                    ClientHttpConnectionError::Legacy(LegacySseHttpClientError::SseGetRejected {
                        status: 503,
                    }),
                )) => admitted += 1,
                Err(fastmcp_client::HttpClientError::Connection(
                    ClientHttpConnectionError::Legacy(
                        LegacySseHttpClientError::ReconnectLimitExceeded { maximum_attempts },
                    ),
                )) => {
                    assert_eq!(admitted, maximum_attempts);
                    break;
                }
                other => panic!("unexpected bounded reconnect outcome: {other:?}"),
            }
            assert!(
                admitted < 64,
                "ready reconnect must have a finite attempt bound"
            );
        }
        assert!(admitted > 0);
        assert!(client.server_info().is_none());
        admitted
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 1 + admitted as usize);
    assert_eq!(log.posts.len(), 2);
    log.assert_legacy_hygiene("failed ready reconnect attempt bound");
}

#[test]
fn ready_legacy_http_reconnect_drop_during_initialize_retains_callback_cleanup_for_retry() {
    struct ActiveCallback(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ActiveCallback {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler_active = Arc::clone(&active);
    let (entered, entered_receiver) = mpsc::channel();
    let handlers =
        fastmcp_client::ReverseRequestHandlers::new().with_roots_list(move |callback_cx, _, _| {
            let active = Arc::clone(&handler_active);
            let entered = entered.clone();
            Box::pin(async move {
                active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _active = ActiveCallback(active);
                entered.send(()).unwrap();
                callback_cx.cancelled().await;
                Err(fastmcp_core::McpError::request_cancelled())
            })
        });
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::AssertHeldClosed,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=abandoned"))],
                end: false,
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(
                r#"{"jsonrpc":"2.0","id":"abandoned-roots","method":"roots/list","params":{}}"#,
            )),
            Step::AssertHeldClosed,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=after-drop"))],
                end: false,
            },
            Step::AssertNoActiveCallbacks(Arc::clone(&active)),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(reconnect_initialization(3, "2024-11-05", "after-drop")),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(ready_marker()),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":4,"result":{}}"#)),
            Step::AssertHeldClosed,
        ]);
        steps
    });
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = reconnect_test_client(
            &cx,
            &peer,
            ProtocolPolicy::Auto,
            reconnect_test_timeout(),
            handlers,
        )
        .await;
        {
            let mut reconnect = Box::pin(client.reconnect_legacy_with_cx(&cx));
            bounded_ready(poll_fn(|task| {
                if let Poll::Ready(result) = reconnect.as_mut().poll(task) {
                    panic!("the incomplete initialize must still be waiting: {result:?}");
                }
                match entered_receiver.try_recv() {
                    Ok(()) => Poll::Ready(()),
                    Err(mpsc::TryRecvError::Empty) => Poll::Pending,
                    Err(error) => panic!("callback admission signal failed: {error}"),
                }
            }))
            .await;
            assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 1);
            drop(reconnect);
        }
        assert!(client.server_info().is_none());
        assert_eq!(client.connection().protocol_version(), None);
        client.reconnect_legacy_with_cx(&cx).await.unwrap();
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(client.server_info().unwrap().name, "after-drop");
        await_reconnect_ready_marker(&mut client).await;
        client.ping(&cx).await.unwrap();
        drop(client);
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
    });
    let log = peer.finish();
    assert_eq!(log.gets(), 3);
    let methods: Vec<serde_json::Value> = log
        .posts
        .iter()
        .map(|(_, body)| serde_json::from_str(body).unwrap())
        .collect();
    assert_eq!(
        methods
            .iter()
            .filter(|body| body["method"] == "initialize")
            .count(),
        3
    );
    assert_eq!(
        methods
            .iter()
            .filter(|body| body["method"] == "notifications/initialized")
            .count(),
        2
    );
    assert!(!methods.iter().any(|body| body["id"] == "abandoned-roots"));
    assert_eq!(methods.last().unwrap()["id"], 4);
    log.assert_legacy_hygiene("abandoned initialize retains callback cleanup");
}

#[test]
fn ready_legacy_http_reconnect_refuses_modern_connection_without_another_request() {
    let peer = Peer::serve(|_| vec![Step::ModernDiscovery]);
    runtime_block_on(async {
        let cx = Cx::current().unwrap();
        let mut client = ClientBuilder::new()
            .protocol_plan(plan(&peer.modern, &peer.sse, &peer.message))
            .connect_http_client_with_cx(&cx)
            .await
            .unwrap();
        assert_eq!(client.connection().protocol_version(), Some("2026-07-28"));
        assert!(matches!(
            client.reconnect_legacy_with_cx(&cx).await,
            Err(fastmcp_client::HttpClientError::Connection(
                ClientHttpConnectionError::LegacyRequestOperationRequiresLegacy
            ))
        ));
        assert_eq!(client.connection().protocol_version(), Some("2026-07-28"));
        assert_eq!(
            client.connection().protocol_plan().policy(),
            ProtocolPolicy::Auto
        );
    });
    let log = peer.finish();
    assert_eq!(log.modern_probes(), 1);
    assert_eq!(log.gets(), 0);
    assert!(log.posts.is_empty());
    assert!(log.unexpected.is_empty());
}

fn lifetime_nanos(name: &str) -> u64 {
    let limit = frozen_limits()
        .into_iter()
        .find(|limit| limit.name() == name)
        .expect("the frozen manifest names this lifetime");
    limit.guarded() * 1_000_000_000
}

fn assert_response_id(message: JsonRpcMessage, expected: i64) {
    let JsonRpcMessage::Response(response) = message else {
        panic!("the waiter must receive a response");
    };
    assert_eq!(response.id, Some(RequestId::Number(expected)));
}

fn assert_ready_idle_boundary(expires: bool) {
    let idle = lifetime_nanos("guarded-idle-lifetime");
    let clock = Arc::new(VirtualClock::new());
    let (answer, awaited) = mpsc::channel::<()>();
    let (written, wait_written) = mpsc::channel::<()>();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
        ]);
        steps.extend([
            Step::Await(awaited),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":41,"result":{}}"#)),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":42,"result":{}}"#)),
            Step::Signal(written),
        ]);
        if !expires {
            steps.push(Step::Post {
                status: 202,
                extra_headers: &[],
            });
        }
        steps.push(Step::ExpectHeldClosed);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut connection = open_ready_legacy(&cx, &peer).await;
        // A quiet ready client has no idle deadline. The first waiter must
        // wake the already-blocked reader and arm its deadline from admission.
        advance_after_yield(&clock, idle * 2).await;
        // An independent request context need not use the receive task's
        // virtual clock. Admission must still use the connection owner's clock.
        let request_cx = Cx::for_request();
        let mut first = connection
            .start_legacy_request(
                &request_cx,
                "ping",
                serde_json::json!({}),
                RequestId::Number(41),
            )
            .await
            .expect("the idle receive pump remains available");
        let mut second = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(42))
            .await
            .expect("a sibling request shares the live generation");
        advance_after_yield(&clock, idle - u64::from(!expires)).await;
        answer
            .send(())
            .expect("release the responses at the chosen boundary");
        // This current-thread runtime must not resume the receiver until the
        // peer has published both replies. At N they are fresh bytes, never
        // previously admitted events that may legitimately drain after expiry.
        wait_written
            .recv_timeout(Duration::from_secs(20))
            .expect("the peer publishes both responses before the receiver resumes");
        let first = bounded_ready(first.wait(&cx)).await;
        let second = bounded_ready(second.wait(&cx)).await;
        if expires {
            for result in [first, second] {
                assert!(
                    matches!(
                        &result,
                        Err(ClientHttpConnectionError::Legacy(
                            LegacySseHttpClientError::SseIdleLifetimeExceeded
                        ))
                    ),
                    "all pending callers retain the typed idle refusal: {result:?}"
                );
            }
            let later = connection
                .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(43))
                .await
                .err()
                .expect("an expired generation cannot post another request");
            assert!(matches!(
                later,
                ClientHttpConnectionError::Legacy(
                    LegacySseHttpClientError::SseIdleLifetimeExceeded
                )
            ));
        } else {
            assert_response_id(first.expect("first response before expiry"), 41);
            assert_response_id(second.expect("sibling response before expiry"), 42);
        }
        let notification =
            bounded_ready(connection.notify(&cx, "notifications/roots/list_changed", None)).await;
        if expires {
            assert!(matches!(
                notification,
                Err(ClientHttpConnectionError::Legacy(
                    LegacySseHttpClientError::SseIdleLifetimeExceeded
                ))
            ));
        } else {
            notification.expect("the live generation still accepts notifications");
        }
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(
        log.posts.len(),
        if expires { 4 } else { 5 },
        "only a live generation may POST the notification"
    );
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene("ready-client idle boundary");
}

#[test]
fn ready_legacy_sse_idle_guard_admits_response_before_deadline() {
    assert_ready_idle_boundary(false);
}

#[test]
fn ready_legacy_sse_idle_guard_expires_waiters_at_deadline() {
    assert_ready_idle_boundary(true);
}

#[test]
fn ready_legacy_sse_last_waiter_retirement_disarms_idle_guard() {
    let idle = lifetime_nanos("guarded-idle-lifetime");
    let clock = Arc::new(VirtualClock::new());
    let peer = Peer::serve(|message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            // A late response belongs to the retired request's tombstone; it
            // must not stop the receiver or satisfy the distinct live waiter.
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":51,"result":{}}"#)),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":52,"result":{}}"#)),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut connection = open_ready_legacy(&cx, &peer).await;
        let abandoned = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(51))
            .await
            .expect("the first request commits");
        drop(abandoned);
        advance_after_yield(&clock, idle * 2).await;
        let mut follow_up = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(52))
            .await
            .expect("retiring the last waiter disarms the idle guard");
        let response = bounded_ready(follow_up.wait(&cx))
            .await
            .expect("the quiet receiver still routes the distinct response");
        assert_response_id(response, 52);
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(log.posts.len(), 4);
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene("last waiter retirement");
}

#[test]
fn legacy_sse_open_cancellation_closes_get_before_response_headers() {
    let (seen, received) = mpsc::channel();
    let peer = Peer::serve(|_| {
        vec![
            Step::ModernProbe,
            Step::HoldGet,
            Step::Signal(seen),
            Step::ExpectHeldClosed,
        ]
    });
    let cx = Cx::for_request();
    let controller = cx.clone();
    let cancel = thread::spawn(move || {
        received.recv_timeout(Duration::from_secs(20)).unwrap();
        controller.cancel_with(CancelKind::User, Some("cancel pending legacy SSE GET"));
    });
    let result = runtime_block_on(
        ClientBuilder::new()
            .protocol_plan(plan(&peer.modern, &peer.sse, &peer.message))
            .connect_http_with_cx(&cx),
    );
    let err = result.err();
    assert!(
        matches!(
            err,
            Some(ClientHttpConnectionError::Modern(
                ModernHttpClientError::LegacySse(LegacySseHttpClientError::Cancelled)
            ))
        ),
        "expected Modern(LegacySse(Cancelled)), got {err:?}"
    );
    cancel.join().unwrap();
    let log = peer.finish();
    assert_eq!(log.held_closed_by_client, Some(true));
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("cancelled legacy opening");
}

#[test]
fn legacy_sse_reconnect_absolute_lifetime_includes_response_headers() {
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            },
            Step::HoldGet,
            Step::ExpectHeldClosed,
        ]
    });
    runtime_block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        let mut client = open_legacy(&cx, &peer).await.unwrap();
        client
            .set_stream_lifetime(Duration::from_millis(250))
            .unwrap();
        assert!(matches!(
            client.reconnect(&cx).await,
            Err(LegacySseHttpClientError::SseStreamLifetimeExpired)
        ));
        assert_eq!(client.stream_generation(), 1);
        assert_eq!(client.reconnect_attempts(), 1);
        assert_eq!(client.advertised_message_post_target(), peer.message);
    }));
    let log = peer.finish();
    assert_eq!(log.held_closed_by_client, Some(true));
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("expired legacy reconnect");
}

#[test]
fn legacy_direct_post_lifetime_covers_stalled_head_and_body() {
    let partial_reply = b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nx";
    for (prefix, idle) in [(b"".as_slice(), false), (partial_reply.as_slice(), true)] {
        let clock = Arc::new(VirtualClock::new());
        let (accepted, waiting) = mpsc::channel();
        let peer = Peer::serve(move |message| {
            let stream = || Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            };
            let accepted_post = || Step::Post {
                status: 202,
                extra_headers: &[],
            };
            let mut steps = vec![Step::ModernProbe, stream()];
            if idle {
                steps.push(accepted_post());
            }
            steps.extend([
                Step::HoldPost(prefix),
                Step::Signal(accepted),
                Step::ExpectHeldClosed,
                stream(),
                accepted_post(),
            ]);
            steps
        });
        virtual_runtime(&clock).block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let mut client = open_legacy(&cx, &peer).await.unwrap();
            if idle {
                client.send(&cx, &ping(1)).await.unwrap();
            }
            let elapsed = lifetime_nanos(if idle {
                "guarded-idle-lifetime"
            } else {
                "absolute-lifetime"
            });
            let request = ping(2);
            let (outcome, ()) = pair(client.send(&cx, &request), async {
                bounded_ready(poll_fn(|_| match waiting.try_recv() {
                    Ok(()) => Poll::Ready(()),
                    Err(mpsc::TryRecvError::Empty) => Poll::Pending,
                    Err(mpsc::TryRecvError::Disconnected) => panic!("peer dropped before POST"),
                }))
                .await;
                clock.advance(elapsed);
            })
            .await;
            assert!(matches!(
                (idle, outcome),
                (
                    false,
                    Err(LegacySseHttpClientError::SseStreamLifetimeExpired)
                ) | (true, Err(LegacySseHttpClientError::SseIdleLifetimeExceeded))
            ));
            assert!(matches!(
                client.send(&cx, &ping(3)).await,
                Err(LegacySseHttpClientError::StreamGenerationEnded)
            ));
            client.reconnect(&cx).await.unwrap();
            client.send(&cx, &ping(4)).await.unwrap();
        }));
        let log = peer.finish();
        assert_eq!(log.posts.len(), if idle { 3 } else { 2 });
        assert_eq!(log.held_closed_by_client, Some(true));
        log.assert_legacy_hygiene("generation expiry during POST");
    }
}

#[test]
fn ready_legacy_sse_absolute_lifetime_preserves_typed_refusal() {
    let absolute = lifetime_nanos("absolute-lifetime");
    let clock = Arc::new(VirtualClock::new());
    let (answer, awaited) = mpsc::channel::<()>();
    let (written, wait_written) = mpsc::channel::<()>();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::Auto);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Await(awaited),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":61,"result":{}}"#)),
            Step::Signal(written),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut connection = open_ready_legacy(&cx, &peer).await;
        advance_after_yield(&clock, absolute - 1).await;
        let mut pending = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(61))
            .await
            .expect("the generation remains live before its absolute deadline");
        advance_after_yield(&clock, 1).await;
        answer
            .send(())
            .expect("release the response at absolute expiry");
        wait_written
            .recv_timeout(Duration::from_secs(20))
            .expect("the peer publishes its response before the receiver resumes");
        let result = bounded_ready(pending.wait(&cx)).await;
        assert!(
            matches!(
                &result,
                Err(ClientHttpConnectionError::Legacy(
                    LegacySseHttpClientError::SseStreamLifetimeExpired
                ))
            ),
            "absolute expiry retains its typed refusal: {result:?}"
        );
        let later = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(62))
            .await
            .err()
            .expect("the expired generation cannot admit another request");
        assert!(matches!(
            later,
            ClientHttpConnectionError::Legacy(LegacySseHttpClientError::SseStreamLifetimeExpired)
        ));
        let notification =
            bounded_ready(connection.notify(&cx, "notifications/roots/list_changed", None)).await;
        assert!(matches!(
            notification,
            Err(ClientHttpConnectionError::Legacy(
                LegacySseHttpClientError::SseStreamLifetimeExpired
            ))
        ));
        drop(connection);
    }));
    let log = peer.finish();
    assert_eq!(log.posts.len(), 3, "absolute expiry emits no later POST");
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene("ready-client absolute lifetime");
}

#[test]
fn legacy_sse_native_reader_accepts_initial_bom_and_default_message_event() {
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    vec![0xef],
                    vec![0xbb],
                    vec![0xbf],
                    endpoint_event(message),
                    b"event: ignored\nevent:\ndata: {\"jsonrpc\":\"2.0\",\"id\":51,\"result\":{}}\n\n".to_vec(),
                    // Stripping another BOM would invent a second endpoint.
                    b"\xef\xbb\xbfevent: endpoint\ndata: {\"jsonrpc\":\"2.0\",\"id\":52,\"result\":{}}\n\n".to_vec(),
                ],
                end: true,
            },
        ]
    });
    runtime_block_on(async {
        let cx = Cx::for_request();
        let mut client = open_legacy(&cx, &peer).await.unwrap();
        for id in [51, 52] {
            assert_response_id(client.next_message(&cx).await.unwrap().unwrap(), id);
        }
        assert!(client.next_message(&cx).await.unwrap().is_none());
    });
    peer.finish()
        .assert_legacy_hygiene("split leading BOM and default event");
}

async fn ready_notification(connection: &mut ClientHttpConnection) -> JsonRpcRequest {
    bounded_ready(poll_fn(|_| {
        connection
            .take_legacy_notification()
            .map_or(Poll::Pending, Poll::Ready)
    }))
    .await
}

fn assert_request_timeout(
    result: Result<JsonRpcMessage, ClientHttpConnectionError>,
    expected: RequestTimeoutSource,
) {
    assert!(
        matches!(
            &result,
            Err(ClientHttpConnectionError::Legacy(LegacySseHttpClientError::Executor(
                ModernHttpExecutorError::Timeout(actual)
            ))) if *actual == expected
        ),
        "the request retains its typed {expected:?} deadline: {result:?}"
    );
}

fn assert_one_cancellation(log: &PeerLog, request_id: i64) {
    let controls: Vec<_> = log
        .posts
        .iter()
        .map(|(_, body)| serde_json::from_str::<serde_json::Value>(body).expect("strict JSON POST"))
        .filter(|request| request["method"] == "notifications/cancelled")
        .collect();
    assert_eq!(
        controls.len(),
        1,
        "one committed request authorizes one control"
    );
    assert_eq!(controls[0]["params"]["requestId"], request_id);
}

fn assert_legacy_request_idle_policy(expires: bool, policy: ProtocolPolicy) {
    const IDLE: u64 = 10_000_000;
    let clock = Arc::new(VirtualClock::new());
    let (progress, progress_ready) = mpsc::channel();
    let (answer, answer_ready) = mpsc::channel();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, policy);
        steps.extend([
            Step::Post { status: 202, extra_headers: &[] },
            Step::Post { status: 202, extra_headers: &[] },
            Step::Await(progress_ready),
            Step::Write(b": unrelated keepalive\n\n".to_vec()),
            Step::Write(message_event(
                r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"sibling","progress":1}}"#,
            )),
        ]);
        if expires {
            steps.push(Step::Post {
                status: 202,
                extra_headers: &[],
            });
        } else {
            steps.push(Step::Await(answer_ready));
        }
        steps.extend([
            // The refused request's late response must be drained before the
            // still-live sibling receives its own terminal response.
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":71,"result":{}}"#)),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":72,"result":{}}"#)),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("runtime context");
        let timeout =
            RequestTimeoutPolicy::new(Duration::from_nanos(IDLE), Duration::from_nanos(IDLE * 3))
                .expect("short response policy");
        let mut connection = open_configured_ready_legacy(&cx, &peer, policy, timeout).await;
        advance_after_yield(&clock, IDLE * 2).await;
        let request_cx = Cx::for_request();
        let mut first = connection
            .start_legacy_request(
                &request_cx,
                "ping",
                serde_json::json!({"_meta":{"progressToken":"owner"}}),
                RequestId::Number(71),
            )
            .await
            .expect("first POST acknowledgement");
        let mut sibling = connection
            .start_legacy_request(
                &cx,
                "ping",
                serde_json::json!({"_meta":{"progressToken":"sibling"}}),
                RequestId::Number(72),
            )
            .await
            .expect("sibling POST acknowledgement");
        advance_after_yield(&clock, IDLE / 2).await;
        progress.send(()).expect("release sibling progress");
        let notification = ready_notification(&mut connection).await;
        assert_eq!(notification.method, "notifications/progress");
        assert_eq!(notification.params.unwrap()["progressToken"], "sibling");
        // Delaying the first wait must not restart its committed budget.
        advance_after_yield(&clock, IDLE / 2 - u64::from(!expires)).await;
        if !expires {
            answer
                .send(())
                .expect("release the response one nanosecond early");
        }
        let first_result = bounded_ready(first.wait(&cx)).await;
        if expires {
            assert_request_timeout(first_result, RequestTimeoutSource::Idle);
        } else {
            assert_response_id(first_result.expect("response before idle expiry"), 71);
        }
        assert_response_id(
            bounded_ready(sibling.wait(&cx))
                .await
                .expect("the sibling has its own idle clock"),
            72,
        );
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(log.posts.len(), 4 + usize::from(expires));
    if expires {
        assert_one_cancellation(&log, 71);
    }
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene_for("ordinary request idle policy", policy);
}

#[test]
fn ready_legacy_http_request_policy_admits_response_before_idle_deadline() {
    for policy in [ProtocolPolicy::LegacyOnly, ProtocolPolicy::Auto] {
        assert_legacy_request_idle_policy(false, policy);
    }
}

#[test]
fn ready_legacy_http_request_policy_expires_independently_of_sibling_progress() {
    for policy in [ProtocolPolicy::LegacyOnly, ProtocolPolicy::Auto] {
        assert_legacy_request_idle_policy(true, policy);
    }
}

fn assert_legacy_request_progress_policy(
    timeout: RequestTimeoutPolicy,
    progress: Vec<(u64, serde_json::Value)>,
    finished_at: u64,
    expected: Option<RequestTimeoutSource>,
    cancellation_status: u16,
) {
    let clock = Arc::new(VirtualClock::new());
    let mut signals = Vec::new();
    let mut events = Vec::new();
    for (_, parameters) in &progress {
        let (signal, ready) = mpsc::channel();
        signals.push(signal);
        events.push((
            ready,
            message_event(
                &serde_json::json!({
                    "jsonrpc":"2.0", "method":"notifications/progress", "params":parameters,
                })
                .to_string(),
            ),
        ));
    }
    let (answer, answer_ready) = mpsc::channel();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::LegacyOnly);
        steps.push(Step::Post {
            status: 202,
            extra_headers: &[],
        });
        for (ready, event) in events {
            steps.extend([Step::Await(ready), Step::Write(event)]);
        }
        if expected.is_some() {
            steps.push(Step::Post {
                status: cancellation_status,
                extra_headers: &[],
            });
        } else {
            steps.push(Step::Await(answer_ready));
        }
        steps.extend([
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":81,"result":{}}"#)),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":82,"result":{}}"#)),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("runtime context");
        let mut connection =
            open_configured_ready_legacy(&cx, &peer, ProtocolPolicy::LegacyOnly, timeout).await;
        let mut request = connection
            .start_legacy_request(
                &cx,
                "ping",
                serde_json::json!({"_meta":{"progressToken":"owner"}}),
                RequestId::Number(81),
            )
            .await
            .expect("the request commits");
        let mut now = 0;
        for ((observed_at, parameters), signal) in progress.into_iter().zip(signals) {
            advance_after_yield(&clock, observed_at - now).await;
            now = observed_at;
            signal.send(()).expect("release the next progress frame");
            let observed = ready_notification(&mut connection).await;
            assert_eq!(observed.method, "notifications/progress");
            assert_eq!(observed.params, Some(parameters));
        }
        if let Some(source) = expected {
            let (result, ()) = pair(
                bounded_ready(request.wait(&cx)),
                advance_after_yield(&clock, finished_at - now),
            )
            .await;
            assert_request_timeout(result, source);
        } else {
            advance_after_yield(&clock, finished_at - now).await;
            answer
                .send(())
                .expect("release the in-budget terminal response");
            assert_response_id(bounded_ready(request.wait(&cx)).await.unwrap(), 81);
        }
        let mut next = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(82))
            .await
            .expect("one request's expiry leaves the receiver available");
        assert_response_id(bounded_ready(next.wait(&cx)).await.unwrap(), 82);
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(log.posts.len(), 4 + usize::from(expected.is_some()));
    if expected.is_some() {
        assert_one_cancellation(&log, 81);
    }
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene_for("per-request progress policy", ProtocolPolicy::LegacyOnly);
}

fn short_legacy_request_policy() -> RequestTimeoutPolicy {
    RequestTimeoutPolicy::new(Duration::from_millis(10), Duration::from_millis(25))
        .expect("bounded request policy")
}

#[test]
fn ready_legacy_http_request_matching_progress_extends_only_idle() {
    assert_legacy_request_progress_policy(
        short_legacy_request_policy(),
        vec![
            (
                9_000_000,
                serde_json::json!({"progressToken":"owner","progress":1}),
            ),
            (
                18_000_000,
                serde_json::json!({"progressToken":"owner","progress":2}),
            ),
        ],
        24_000_000,
        None,
        202,
    );
}

#[test]
fn ready_legacy_http_request_invalid_progress_cannot_extend_idle() {
    for invalid in [
        serde_json::json!({"progressToken":"owner","progress":1}),
        serde_json::json!({"progressToken":"owner","progress":0}),
        serde_json::json!({"progressToken":"other","progress":2}),
        serde_json::json!({"progressToken":"owner","progress":2,"total":null}),
        serde_json::json!({"progressToken":"owner","progress":2,"message":null}),
    ] {
        assert_legacy_request_progress_policy(
            short_legacy_request_policy(),
            vec![
                (
                    8_000_000,
                    serde_json::json!({"progressToken":"owner","progress":1}),
                ),
                (17_000_000, invalid),
            ],
            18_000_000,
            Some(RequestTimeoutSource::Idle),
            202,
        );
    }
    // Turning reset off preserves the initial idle deadline even for valid
    // matching progress. A failed best-effort control must not replace it.
    assert_legacy_request_progress_policy(
        short_legacy_request_policy().reset_idle_on_matching_progress(false),
        vec![(
            9_000_000,
            serde_json::json!({"progressToken":"owner","progress":1}),
        )],
        10_000_000,
        Some(RequestTimeoutSource::Idle),
        500,
    );
}

#[test]
fn ready_legacy_http_request_absolute_deadline_survives_progress() {
    assert_legacy_request_progress_policy(
        short_legacy_request_policy(),
        vec![
            (
                9_000_000,
                serde_json::json!({"progressToken":"owner","progress":1}),
            ),
            (
                18_000_000,
                serde_json::json!({"progressToken":"owner","progress":2}),
            ),
            (
                24_000_000,
                serde_json::json!({"progressToken":"owner","progress":3}),
            ),
        ],
        25_000_000,
        Some(RequestTimeoutSource::Absolute),
        202,
    );
}

#[test]
fn ready_legacy_http_request_original_context_cancellation_retires_waiter() {
    let clock = Arc::new(VirtualClock::new());
    let (late, late_ready) = mpsc::channel();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::LegacyOnly);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Await(late_ready),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":91,"result":{}}"#)),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":92,"result":{}}"#)),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("runtime context");
        let mut connection = open_configured_ready_legacy(
            &cx,
            &peer,
            ProtocolPolicy::LegacyOnly,
            short_legacy_request_policy(),
        )
        .await;
        let request_cx = Cx::for_request();
        let mut request = connection
            .start_legacy_request(
                &request_cx,
                "ping",
                serde_json::json!({}),
                RequestId::Number(91),
            )
            .await
            .expect("the original request commits");
        let cancel = async {
            advance_after_yield(&clock, 0).await;
            request_cx.set_cancel_requested(true);
        };
        let (result, ()) = pair(bounded_ready(request.wait(&cx)), cancel).await;
        assert!(matches!(
            result,
            Err(ClientHttpConnectionError::Legacy(
                LegacySseHttpClientError::Executor(ModernHttpExecutorError::Cancelled)
            ))
        ));
        advance_after_yield(&clock, 20_000_000).await;
        late.send(())
            .expect("release the retired request's late response");
        let mut next = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(92))
            .await
            .expect("cancellation leaves the connection available");
        assert_response_id(bounded_ready(next.wait(&cx)).await.unwrap(), 92);
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(log.posts.len(), 5);
    assert_one_cancellation(&log, 91);
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene_for(
        "original request context cancellation",
        ProtocolPolicy::LegacyOnly,
    );
}

#[test]
fn ready_legacy_http_request_cancellation_preserves_effect_ceiling() {
    use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};

    for (mask, expected) in [
        (CapSet::<true, true, true, false, true>::MASK, "IO"),
        (CapSet::<true, false, true, true, true>::MASK, "TIME"),
    ] {
        for ambient_only in [false, true] {
            let clock = Arc::new(VirtualClock::new());
            let (late, late_ready) = mpsc::channel();
            let peer = Peer::serve(move |message| {
                let mut steps = ready_peer_steps(message, ProtocolPolicy::LegacyOnly);
                steps.extend([
                    Step::Post {
                        status: 202,
                        extra_headers: &[],
                    },
                    Step::Await(late_ready),
                    Step::Write(message_event(r#"{"jsonrpc":"2.0","id":91,"result":{}}"#)),
                    Step::Post {
                        status: 202,
                        extra_headers: &[],
                    },
                    Step::Write(message_event(r#"{"jsonrpc":"2.0","id":92,"result":{}}"#)),
                    Step::ExpectHeldClosed,
                ]);
                steps
            });
            virtual_runtime(&clock).block_on(Box::pin(async {
                let cx = Cx::current().expect("runtime context");
                let mut connection = open_configured_ready_legacy(
                    &cx,
                    &peer,
                    ProtocolPolicy::LegacyOnly,
                    short_legacy_request_policy(),
                )
                .await;
                let mut request = connection
                    .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(91))
                    .await
                    .expect("the original request commits");
                let restricted = {
                    let _restriction = Cx::push_restriction(mask);
                    Cx::current().expect("restricted caller")
                };
                let supplied = if ambient_only { &cx } else { &restricted };
                let mut cancel = Box::pin(request.cancel(supplied, None));
                let result = {
                    let _ambient = ambient_only.then(|| Cx::set_current(Some(restricted.clone())));
                    cancel
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                };
                assert!(
                    matches!(
                        result,
                        Poll::Ready(Err(ClientHttpConnectionError::Legacy(
                            LegacySseHttpClientError::Executor(
                                ModernHttpExecutorError::CapabilityDenied { capability }
                            )
                        ))) if capability == expected
                    ),
                    "{expected} denial must precede control I/O: {result:?}"
                );
                drop(cancel);
                late.send(())
                    .expect("release the retired request's late response");
                let mut next = connection
                    .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(92))
                    .await
                    .expect("denying a control preserves the sibling connection");
                assert_response_id(bounded_ready(next.wait(&cx)).await.unwrap(), 92);
                drop(connection);
                advance_after_yield(&clock, 0).await;
            }));
            let log = peer.finish();
            assert_eq!(
                log.posts.len(),
                4,
                "no denied cancellation reaches the wire"
            );
            assert!(log.posts.iter().all(|(_, body)| {
                serde_json::from_str::<serde_json::Value>(body).unwrap()["method"]
                    != "notifications/cancelled"
            }));
            assert_eq!(log.held_closed_by_client, Some(true));
            log.assert_legacy_hygiene_for(
                "cancellation effect ceiling",
                ProtocolPolicy::LegacyOnly,
            );
        }
    }
}

#[test]
fn ready_legacy_http_request_late_response_cannot_win_delayed_wait() {
    let clock = Arc::new(VirtualClock::new());
    let (late, late_ready) = mpsc::channel();
    let peer = Peer::serve(move |message| {
        let mut steps = ready_peer_steps(message, ProtocolPolicy::LegacyOnly);
        steps.extend([
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Await(late_ready),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":101,"result":{}}"#)),
            Step::Write(ready_marker()),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":102,"result":{}}"#)),
            Step::ExpectHeldClosed,
        ]);
        steps
    });
    virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("runtime context");
        let mut connection = open_configured_ready_legacy(
            &cx,
            &peer,
            ProtocolPolicy::LegacyOnly,
            short_legacy_request_policy(),
        )
        .await;
        let mut request = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(101))
            .await
            .expect("the request commits");
        advance_after_yield(&clock, 10_000_000).await;
        late.send(())
            .expect("release the response at the expired deadline");
        assert_eq!(
            ready_notification(&mut connection).await.method,
            "notifications/resources/list_changed",
            "the reader has consumed the preceding late terminal response",
        );
        assert_request_timeout(
            bounded_ready(request.wait(&cx)).await,
            RequestTimeoutSource::Idle,
        );
        let mut next = connection
            .start_legacy_request(&cx, "ping", serde_json::json!({}), RequestId::Number(102))
            .await
            .expect("the connection remains available after the late terminal");
        assert_response_id(bounded_ready(next.wait(&cx)).await.unwrap(), 102);
        drop(connection);
        advance_after_yield(&clock, 0).await;
    }));
    let log = peer.finish();
    assert_eq!(
        log.posts.len(),
        4,
        "a consumed terminal authorizes no cancellation control"
    );
    assert_eq!(log.held_closed_by_client, Some(true));
    log.assert_legacy_hygiene_for(
        "late response before first wait",
        ProtocolPolicy::LegacyOnly,
    );
}

/// A client request the peer can recognise in the POST body.
fn ping(id: i64) -> JsonRpcMessage {
    JsonRpcMessage::Request(JsonRpcRequest::new("ping", None, id))
}

/// `count` minimal complete events in one body frame, after the endpoint.
fn backlog(message_target: &str, count: usize) -> Vec<u8> {
    let mut body = endpoint_event(message_target);
    for _ in 0..count {
        body.extend_from_slice(b"data: {}\n\n");
    }
    body
}

/// One valid JSON-RPC response spread over exactly `lines` `data:` lines.
fn multiline_message_event(lines: usize) -> Vec<u8> {
    assert!(lines >= 3, "the envelope needs three lines");
    let mut event = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\n".to_vec();
    for _ in 0..lines - 3 {
        event.extend_from_slice(b"data: \n");
    }
    event.extend_from_slice(b"data: \"id\":1,\ndata: \"result\":{}}\n\n");
    event
}

#[test]
fn leg_http_01_b_positive() {
    // ---- the frozen manifest -------------------------------------------
    let manifest = LEG_HTTP_01_B_EVALUATOR_MANIFEST_V1;
    assert!(manifest.ends_with('\n'), "the manifest is LF-terminated");
    assert!(!manifest.contains('\r'), "the manifest is LF-canonical");
    assert_eq!(leg_http_01_b_manifest_digest().as_bytes().len(), 32);

    let rows = ordered_rows();
    assert_eq!(rows.len(), 11, "the frozen contract declares eleven rows");
    for (index, (ordinal, _)) in rows.iter().enumerate() {
        assert_eq!(
            usize::from(*ordinal),
            index + 1,
            "rows are declared in order with no gap"
        );
    }
    let limits = frozen_limits();
    assert!(limits.len() >= 7, "every frozen floor is declared");
    for limit in &limits {
        assert!(
            limit.guarded() <= limit.hard(),
            "{}: the guarded floor cannot exceed the hard ceiling",
            limit.name()
        );
    }

    // ---- row 01: same-origin URI admission -----------------------------
    let admitted = legacy_session(Script::OneMessage, 1);
    assert!(
        admitted.opened(),
        "the eligible refusal must open the legacy lane"
    );
    assert_eq!(
        admitted.configured, admitted.advertised,
        "the advertised endpoint must be the configured one, byte for byte"
    );
    assert!(
        admitted.messages[0].starts_with("Ok("),
        "a well-formed message event must be admitted, observed {}",
        admitted.messages[0]
    );

    // ---- row 07: endpoint-mutation denial ------------------------------
    // The shipped contract refuses a second `endpoint` event outright:
    // `next_legacy_sse_message` maps `Some(LegacySseEvent::Endpoint(_))` to
    // `Err(UnexpectedEndpointEvent)` (http_executor.rs:8452). The refusal
    // therefore lands on whichever read first meets that event, which depends on
    // how the body frames chunk rather than on the contract. So this asserts on
    // the observed SEQUENCE rather than on a fixed index: an earlier revision
    // indexed `messages[1]` and reported a contract violation that was really a
    // fixture-chunking assumption.
    let mutated = legacy_session(Script::SecondEndpoint, 2);
    assert!(mutated.opened(), "the first endpoint event opens the lane");
    let refusal = mutated
        .messages
        .iter()
        .position(|observed| observed.contains("UnexpectedEndpointEvent"));
    assert!(
        refusal.is_some(),
        "a second endpoint event must be refused, observed {:?}",
        mutated.messages
    );
    // Nothing may be admitted from the mutated stream before the refusal.
    for observed in mutated
        .messages
        .iter()
        .take(refusal.expect("checked above"))
    {
        assert!(
            !observed.starts_with("Ok(Some("),
            "no message may be admitted before the endpoint-mutation refusal, observed {observed}"
        );
    }

    // ---- row 03: malformed SSE framing ---------------------------------
    let not_endpoint = legacy_session(Script::FirstEventNotEndpoint, 0);
    assert!(
        !not_endpoint.opened(),
        "a first event that is not `endpoint` must not open a legacy lane"
    );
    assert!(
        not_endpoint
            .open_error
            .as_deref()
            .is_some_and(|error| error.contains("FirstEventWasNotEndpoint")),
        "the refusal must be the typed first-event boundary, observed {:?}",
        not_endpoint.open_error
    );

    let closed_early = legacy_session(Script::CloseBeforeEndpoint, 0);
    assert!(
        !closed_early.opened(),
        "a stream that closes before its endpoint event must not open a lane"
    );
    assert!(
        closed_early
            .open_error
            .as_deref()
            .is_some_and(|error| error.contains("SseEndedBeforeEndpoint")),
        "observed {:?}",
        closed_early.open_error
    );

    // ---- rows 04 and 05: redirect and 5xx denial -----------------------
    for (status, location, marker) in [
        (
            302_u16,
            Some("http://127.0.0.1:1/elsewhere".to_owned()),
            "SseGetRedirect",
        ),
        (
            307,
            Some("http://127.0.0.1:1/elsewhere".to_owned()),
            "SseGetRedirect",
        ),
        (500, None, "SseGetRejected"),
        (503, None, "SseGetRejected"),
    ] {
        let refused = legacy_session(Script::SseStatus(status, location), 0);
        assert!(
            !refused.opened(),
            "status {status} must not open a legacy lane"
        );
        assert!(
            refused
                .open_error
                .as_deref()
                .is_some_and(|error| error.contains(marker)),
            "status {status} must reach {marker}, observed {:?}",
            refused.open_error
        );
    }

    // ---- row 02: credential binding, to the extent it is provable ------
    //
    // The exact-2024 lane never carries a credential, and that is structural
    // rather than incidental: `BoundBearerCredential::bind` refuses a cleartext
    // resource outright, so no credential can even be constructed for a
    // loopback `http:` legacy lane. Over HTTPS the transport-side guard holds
    // instead: an authorised legacy fallback with a credential in hand refuses
    // with `AuthenticatedLegacyFallback` rather than opening the lane (below).
    for cleartext in [
        "http://127.0.0.1:8443/mcp",
        "http://[::1]:8443/mcp",
        "http://localhost:8443/mcp",
    ] {
        let resource = CanonicalHttpUrl::parse(cleartext).expect("the cleartext variant parses");
        assert!(
            BoundBearerCredential::bind(resource, "leg-http-01-b-secret").is_err(),
            "{cleartext}: a cleartext legacy lane must not be able to hold a credential"
        );
    }

    // Over HTTPS: the credential binds the modern endpoint and goes to it,
    // and nowhere else. The peer answers the credentialed probe with the
    // eligible 404, which selects the legacy lane for an anonymous client;
    // with a credential the client refuses before any exact-2024 request.
    let (probe_head, refusal, legacy_contacted) = RuntimeBuilder::current_thread()
        .with_reactor(create_reactor().expect("create the reactor"))
        .build()
        .expect("the test owns its caller runtime")
        .block_on(Box::pin(async {
            let cx = Cx::for_request();
            let listener = AsyncTcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind the HTTPS peer");
            let origin = format!("https://{}", listener.local_addr().expect("peer address"));
            let acceptor = TlsAcceptorBuilder::new(
                CertificateChain::from_pem(TEST_LEAF).expect("the test leaf parses"),
                PrivateKey::from_pem(TEST_KEY).expect("the test key parses"),
            )
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .build()
            .expect("the test acceptor builds");
            let modern = CanonicalHttpUrl::parse(&format!("{origin}/mcp")).expect("canonical");
            let credential = BoundBearerCredential::bind(modern.clone(), "leg-http-01-b-secret")
                .expect("an HTTPS modern endpoint can hold a credential");
            let root = Certificate::from_pem(TEST_ROOT)
                .expect("the test root parses")
                .remove(0);
            let client = ClientBuilder::new()
                .protocol_plan(plan(
                    &format!("{origin}/mcp"),
                    &format!("{origin}/legacy-sse"),
                    &format!("{origin}/legacy-message"),
                ))
                .http_bearer_credential(credential)
                .http_resource_root_certificate(modern, root)
                .expect("the private root is admitted")
                .connect_http_with_cx(&cx);
            let peer = async {
                let (socket, _) = listener.accept().await.expect("accept the probe");
                let mut tls = acceptor
                    .accept(socket)
                    .await
                    .expect("the trusted handshake completes");
                let mut wire = Vec::new();
                let mut buffer = [0_u8; 4096];
                let end = loop {
                    let count = tls.read(&mut buffer).await.expect("read the probe");
                    assert!(count > 0, "the probe arrives");
                    wire.extend_from_slice(&buffer[..count]);
                    if let Some(end) = wire.windows(4).position(|window| window == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                tls.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("answer the eligible refusal");
                tls.flush().await.expect("flush the refusal");
                String::from_utf8_lossy(&wire[..end]).into_owned()
            };
            let (probe_head, connected) = Box::pin(pair(peer, client)).await;
            let mut task = std::task::Context::from_waker(std::task::Waker::noop());
            let legacy_contacted = listener.poll_accept(&mut task).is_ready();
            (
                probe_head,
                format!("{:?}", connected.err()),
                legacy_contacted,
            )
        }));
    assert!(
        probe_head.starts_with("POST /mcp HTTP/1.1\r\n"),
        "the credentialed modern probe, observed {probe_head:?}"
    );
    assert!(
        probe_head
            .to_ascii_lowercase()
            .contains("authorization: bearer "),
        "the credential goes to the modern endpoint it binds"
    );
    assert!(
        refusal.contains("AuthenticatedLegacyFallback"),
        "an authenticated client must refuse the legacy fallback, observed {refusal}"
    );
    assert!(
        !legacy_contacted,
        "no exact-2024 request, so the credential never reaches it"
    );

    // ---- row 10: cancellation ------------------------------------------
    //
    // The client is cancelled, not the ambient runtime context - the session
    // helper mints the client's own context for exactly this reason.
    let cancelled = legacy_session_with(Script::OneMessage, 1, true);
    assert!(
        cancelled.opened(),
        "the lane must open before the caller cancels it"
    );
    assert!(
        cancelled.messages[0].contains("Cancelled"),
        "a cancelled caller must reach the typed cancellation boundary, observed {}",
        cancelled.messages[0]
    );

    // ---- row 06: size backpressure, MEASURED not declared --------------
    let line_floor = limits
        .iter()
        .find(|limit| limit.name() == "sse-line")
        .expect("the manifest declares the sse-line floor");
    // `None` means the doubling probe reached the ceiling without a size
    // refusal: the shipped transport admits every probed line up to the frozen
    // floor. A bracketed refusal below the floor is the recorded conflict and
    // fails loudly, naming both numbers.
    if let Some(observed) = measure_sse_line_bound() {
        let conflict = LimitConflict::detect(line_floor, observed);
        assert!(
            conflict.is_none(),
            "{}",
            conflict.expect("checked above").render()
        );
    }
    // Positive proof at the floor itself, not only the absence of a refusal:
    // an event whose `data:` line is exactly the frozen guarded floor (the
    // payload plus `data: ` and CRLF) must be admitted and delivered.
    let floor_payload = usize::try_from(line_floor.guarded())
        .expect("the sse-line floor fits usize")
        - b"data: \r\n".len();
    assert!(
        matches!(probe_line(floor_payload), LineProbe::Admitted),
        "a {floor_payload}-byte data line (the frozen sse-line floor) must be admitted"
    );

    // ---- row 06: queue and data-line backpressure at the frozen floors --
    let floor = |name: &str| {
        let limit = limits
            .iter()
            .find(|limit| limit.name() == name)
            .unwrap_or_else(|| panic!("the manifest declares the {name} floor"));
        usize::try_from(limit.guarded()).expect("the floor fits usize")
    };
    // One body frame holding exactly the queue floor: the endpoint event and
    // the messages behind it all wait for delivery together.
    let queue_floor = floor("outbound-queue-events");
    let queue = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![backlog(message, queue_floor - 1)],
                end: true,
            },
        ]
    });
    let opened = runtime_block_on(async {
        let cx = Cx::for_request();
        open_legacy(&cx, &queue).await.map(|_| ())
    });
    assert!(
        opened.is_ok(),
        "a backlog of exactly {queue_floor} events must be admitted: {opened:?}"
    );
    queue.finish().assert_legacy_hygiene("row 06 queue floor");

    let lines_floor = floor("sse-data-lines-per-event");
    let lines = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    endpoint_event(message),
                    multiline_message_event(lines_floor),
                ],
                end: true,
            },
        ]
    });
    let delivered = runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &lines).await.expect("the lane opens");
        format!("{:?}", legacy.next_message(&cx).await)
    });
    assert!(
        delivered.starts_with("Ok(Some(Response("),
        "a message spread over exactly {lines_floor} data lines must be delivered, observed {delivered}"
    );
    lines
        .finish()
        .assert_legacy_hygiene("row 06 data-line floor");

    // ---- rows 08 and 09: reconnect, then frames both ways ---------------
    //
    // Generation 1 ends after its endpoint. The caller reconnects; the new
    // GET must again open with exactly one endpoint, here a new session. The
    // request, the server's response and its own request, and the client's
    // reply then all travel on generation 2 and its POST target.
    let reconnect = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=1"))],
                end: true,
            },
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=2"))],
                end: false,
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":7,"result":{}}"#)),
            Step::Write(message_event(
                r#"{"jsonrpc":"2.0","id":"srv-1","method":"ping"}"#,
            )),
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::End,
        ]
    });
    let message_target = reconnect.message.clone();
    let observed = runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &reconnect)
            .await
            .expect("generation 1 opens");
        let mut observed = vec![format!(
            "generation {} at {}",
            legacy.stream_generation(),
            legacy.advertised_message_post_target()
        )];
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        legacy
            .reconnect(&cx)
            .await
            .expect("a fresh generation with one endpoint is admitted");
        observed.push(format!(
            "generation {} at {} after {} attempt(s)",
            legacy.stream_generation(),
            legacy.advertised_message_post_target(),
            legacy.reconnect_attempts()
        ));
        legacy
            .send(&cx, &ping(7))
            .await
            .expect("the new generation's target accepts the request");
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        legacy
            .send(
                &cx,
                &JsonRpcMessage::Response(JsonRpcResponse::success(
                    RequestId::String("srv-1".to_owned()),
                    serde_json::json!({}),
                )),
            )
            .await
            .expect("the reply to the server's request is posted");
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        observed
    });
    assert_eq!(
        observed[0],
        format!("generation 1 at {message_target}?session=1")
    );
    assert_eq!(observed[1], "Ok(None)", "generation 1 ends");
    assert_eq!(
        observed[2],
        format!("generation 2 at {message_target}?session=2 after 1 attempt(s)")
    );
    assert!(
        observed[3].starts_with("Ok(Some(Response(") && observed[3].contains("Number(7)"),
        "the response to the request arrives on generation 2, observed {}",
        observed[3]
    );
    assert!(
        observed[4].starts_with("Ok(Some(Request(") && observed[4].contains("\"ping\""),
        "the server's own request arrives on generation 2, observed {}",
        observed[4]
    );
    assert_eq!(
        observed[5], "Ok(None)",
        "generation 2 ends after the exchange"
    );
    let log = reconnect.finish();
    assert_eq!(log.gets(), 2, "one GET per generation");
    assert_eq!(log.posts.len(), 2, "the request and the reply");
    for (request_line, _) in &log.posts {
        assert_eq!(
            request_line, "POST /legacy-message?session=2 HTTP/1.1",
            "every POST goes to generation 2's target"
        );
    }
    assert!(
        log.posts[0].1.contains("\"method\":\"ping\"") && log.posts[0].1.contains("\"id\":7"),
        "the POSTed request, observed {}",
        log.posts[0].1
    );
    assert!(
        log.posts[1].1.contains("\"id\":\"srv-1\"") && log.posts[1].1.contains("\"result\""),
        "the POSTed reply, observed {}",
        log.posts[1].1
    );
    log.assert_legacy_hygiene("rows 08-09");

    // ---- row 11: deterministic close ------------------------------------
    //
    // The client stays alive for a while after `close`, so the peer seeing
    // the stream close inside its short watch proves that `close` closed it,
    // not the drop at the end of the block.
    let close = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            },
            Step::ExpectHeldClosed,
        ]
    });
    let observed = runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &close).await.expect("the lane opens");
        let observed = vec![
            format!("{}", legacy.close()),
            format!("{}", legacy.close()),
            format!("{}", legacy.is_closed()),
            format!("{:?}", legacy.send(&cx, &ping(9)).await),
            format!("{:?}", legacy.next_message(&cx).await),
            format!("{:?}", legacy.reconnect(&cx).await),
            format!("{}", legacy.stream_generation()),
        ];
        // Longer than the peer's two-second watch.
        thread::sleep(Duration::from_secs(3));
        drop(legacy);
        observed
    });
    assert_eq!(
        observed,
        [
            "true",
            "false",
            "true",
            "Err(Closed)",
            "Err(Closed)",
            "Err(Closed)",
            "1"
        ],
        "close is one-shot and leaves every operation refused"
    );
    let log = close.finish();
    assert_eq!(
        log.held_closed_by_client,
        Some(true),
        "the peer sees the stream closed by `close` itself"
    );
    assert!(log.posts.is_empty(), "nothing is POSTed after close");
    assert_eq!(log.gets(), 1, "a closed client never reconnects");
    log.assert_legacy_hygiene("row 11");

    // ---- absolute lifetime per stream generation -------------------------
    //
    // Virtual time moves only when the test advances it, so the bound is
    // exact. Generation 1 still delivers one nanosecond before its lifetime
    // and ends at it; its POST target is then gone, and a reconnect opens
    // generation 2 with a fresh lifetime. That generation then ends by itself
    // while a read already waits on the quiet stream.
    let absolute = limits
        .iter()
        .find(|limit| limit.name() == "absolute-lifetime")
        .expect("the manifest declares the absolute-lifetime floor");
    let lifetime = Duration::from_secs(absolute.guarded());
    let ceiling = Duration::from_secs(absolute.hard());
    let lifetime_nanos = u64::try_from(lifetime.as_nanos()).expect("the lifetime fits u64 nanos");
    let clock = Arc::new(VirtualClock::new());
    let (signal, signalled) = mpsc::channel::<()>();
    let generations = Peer::serve(move |message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=1"))],
                end: false,
            },
            Step::Await(signalled),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":3,"result":{}}"#)),
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    endpoint_event(&format!("{message}?session=2")),
                    message_event(r#"{"jsonrpc":"2.0","id":4,"result":{}}"#),
                ],
                end: false,
            },
        ]
    });
    let observed = virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut legacy = open_legacy(&cx, &generations)
            .await
            .expect("generation 1 opens");
        let mut observed = vec![format!("{:?}", legacy.stream_lifetime())];
        clock.advance(lifetime_nanos - 1);
        signal.send(()).expect("the peer awaits the signal");
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        clock.advance(1);
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        observed.push(format!("{:?}", legacy.send(&cx, &ping(5)).await));
        legacy
            .reconnect(&cx)
            .await
            .expect("a new generation opens with a fresh lifetime");
        observed.push(format!("{:?}", legacy.next_message(&cx).await));
        let (quiet, ()) = Box::pin(pair(
            legacy.next_message(&cx),
            advance_after_yield(&clock, lifetime_nanos),
        ))
        .await;
        observed.push(format!("{quiet:?}"));
        observed.push(format!(
            "{:?} {:?}",
            legacy.set_stream_lifetime(ceiling),
            legacy.stream_lifetime()
        ));
        observed
    }));
    assert_eq!(
        observed[0],
        format!("{lifetime:?}"),
        "the default lifetime is the guarded floor"
    );
    assert!(
        observed[1].starts_with("Ok(Some(Response(") && observed[1].contains("Number(3)"),
        "one nanosecond before its lifetime the generation still delivers, observed {}",
        observed[1]
    );
    assert_eq!(observed[2], "Err(SseStreamLifetimeExpired)");
    assert_eq!(
        observed[3], "Err(StreamGenerationEnded)",
        "the ended generation's POST target is gone"
    );
    assert!(
        observed[4].starts_with("Ok(Some(Response(") && observed[4].contains("Number(4)"),
        "the new generation delivers, observed {}",
        observed[4]
    );
    assert_eq!(
        observed[5], "Err(SseStreamLifetimeExpired)",
        "a quiet generation ends at its lifetime while a read waits"
    );
    assert_eq!(
        observed[6],
        format!("Ok(()) {ceiling:?}"),
        "the lifetime is configurable up to its hard ceiling"
    );
    let log = generations.finish();
    assert_eq!(log.gets(), 2, "one GET per generation");
    assert!(log.posts.is_empty(), "no POST to an ended generation");
    log.assert_legacy_hygiene("absolute lifetime");

    // ---- guarded idle lifetime -------------------------------------------
    //
    // The idle clock is guarded: it runs only while a request POSTed on this
    // generation still awaits its response, and any bytes from the peer
    // restart it. So a stream one nanosecond short of the idle lifetime still
    // delivers its response, and a stream with nothing outstanding survives
    // the idle lifetime twice over. Both reads are already waiting when the
    // clock moves, which is where a wrongly-armed idle clock would cut them.
    let idle = limits
        .iter()
        .find(|limit| limit.name() == "guarded-idle-lifetime")
        .expect("the manifest declares the guarded-idle-lifetime floor");
    let idle_lifetime = Duration::from_secs(idle.guarded());
    let idle_ceiling = Duration::from_secs(idle.hard());
    let idle_nanos = u64::try_from(idle_lifetime.as_nanos()).expect("the lifetime fits u64 nanos");
    let clock = Arc::new(VirtualClock::new());
    let (answer, awaited) = mpsc::channel::<()>();
    let (quiet_answer, quiet_awaited) = mpsc::channel::<()>();
    let guarded = Peer::serve(move |message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
            Step::Await(awaited),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":11,"result":{}}"#)),
            Step::Await(quiet_awaited),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":12,"result":{}}"#)),
        ]
    });
    let observed = virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut legacy = open_legacy(&cx, &guarded).await.expect("the lane opens");
        let mut observed = vec![format!("{:?}", legacy.idle_lifetime())];
        legacy
            .send(&cx, &ping(11))
            .await
            .expect("the advertised POST target accepts the request");
        // One request outstanding, one nanosecond short of the idle lifetime.
        let (delivered, ()) = Box::pin(pair(legacy.next_message(&cx), async {
            advance_after_yield(&clock, idle_nanos - 1).await;
            answer.send(()).expect("the peer awaits the answer signal");
        }))
        .await;
        observed.push(format!("{delivered:?}"));
        // Nothing outstanding: the guarded clock is not armed at all, so twice
        // the idle lifetime passes and the stream is still there to deliver.
        // The second answer is deliberately unsolicited, because a stream the
        // caller is only listening on is exactly the case that must survive.
        let (survived, ()) = Box::pin(pair(legacy.next_message(&cx), async {
            advance_after_yield(&clock, idle_nanos * 2).await;
            quiet_answer
                .send(())
                .expect("the peer awaits the quiet signal");
        }))
        .await;
        observed.push(format!("{survived:?}"));
        observed.push(format!(
            "{:?} {:?}",
            legacy.set_idle_lifetime(idle_ceiling),
            legacy.idle_lifetime()
        ));
        observed
    }));
    assert_eq!(
        observed[0],
        format!("{idle_lifetime:?}"),
        "the default idle lifetime is the guarded floor"
    );
    assert!(
        observed[1].starts_with("Ok(Some(Response(") && observed[1].contains("Number(11)"),
        "one nanosecond short of the idle lifetime the response still arrives, observed {}",
        observed[1]
    );
    assert!(
        observed[2].starts_with("Ok(Some(Response(") && observed[2].contains("Number(12)"),
        "a stream with nothing outstanding is never cut by the idle clock, observed {}",
        observed[2]
    );
    assert_eq!(
        observed[3],
        format!("Ok(()) {idle_ceiling:?}"),
        "the idle lifetime is configurable up to its hard ceiling"
    );
    let log = guarded.finish();
    assert_eq!(log.gets(), 1, "the guarded lane never reconnects");
    assert_eq!(log.posts.len(), 1, "exactly the one request that was sent");
    log.assert_legacy_hygiene("guarded idle lifetime");
}

#[test]
fn leg_http_01_b_planted_negative() {
    // Baseline: the advertised endpoint is the configured one and the lane opens.
    let baseline = legacy_session(Script::OneMessage, 0);
    assert!(baseline.opened(), "the baseline lane must open");
    let advertised = baseline
        .advertised
        .clone()
        .expect("an opened lane records its advertised endpoint");
    assert!(
        advertised.ends_with("/legacy-message"),
        "the accepted advertisement names the configured route, observed {advertised}"
    );

    // Planted: exactly one variable changes - the advertised endpoint route.
    // The probe refusal, the SSE route, the framing and the call sequence are
    // all identical; only the `data:` payload of the endpoint event differs.
    let planted = legacy_session(
        Script::MismatchedEndpoint("http://127.0.0.1:1/other-route".to_owned()),
        0,
    );
    assert!(
        !planted.opened(),
        "an advertised endpoint that is not the configured route must be refused"
    );
    assert!(
        planted
            .open_error
            .as_deref()
            .is_some_and(|error| error.contains("AdvertisedMessagePostTargetMismatch")),
        "the refusal must be the typed advertisement boundary, observed {:?}",
        planted.open_error
    );

    // Unchanged state: the refusal yields no lane at all, so no configured or
    // advertised endpoint is retained and no message was ever read.
    assert_eq!(planted.configured, None);
    assert_eq!(planted.advertised, None);
    assert!(planted.messages.is_empty());
    assert_ne!(planted.open_error, baseline.open_error);

    // Every case below changes one variable of a baseline the positive test
    // admits, and reaches a typed refusal. None POSTs after the refusal,
    // carries a credential, or touches modern state (`assert_legacy_hygiene`),
    // and each leaves the prior stream generation as it was.
    let limits = frozen_limits();
    let floor = |name: &str| {
        let limit = limits
            .iter()
            .find(|limit| limit.name() == name)
            .unwrap_or_else(|| panic!("the manifest declares the {name} floor"));
        usize::try_from(limit.guarded()).expect("the floor fits usize")
    };
    let open_error = |peer: &Peer| {
        runtime_block_on(async {
            let cx = Cx::for_request();
            open_legacy(&cx, peer).await.map(|_| ())
        })
        .expect_err("the planted lane must not open")
    };

    // ---- auth result: the SSE GET answers 401 instead of a stream -------
    let peer = Peer::serve(|_| vec![Step::ModernProbe, Step::GetStatus(401)]);
    let error = open_error(&peer);
    assert!(
        error.contains("SseGetRejected { status: 401 }"),
        "observed {error}"
    );
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("auth result");

    // ---- injected 2025 session header on the SSE GET response -----------
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[("Mcp-Session-Id", "2025-11-25-session")],
                events: vec![endpoint_event(message)],
                end: true,
            },
        ]
    });
    let error = open_error(&peer);
    assert!(
        error.contains("ForbiddenResponseSessionHeader"),
        "observed {error}"
    );
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("injected session header on GET");

    // ---- one over the queue floor in one body frame ---------------------
    let queue_floor = floor("outbound-queue-events");
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![backlog(message, queue_floor)],
                end: true,
            },
        ]
    });
    let error = open_error(&peer);
    assert!(
        error.contains("PendingSseEventCountExceeded"),
        "observed {error}"
    );
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("queue floor + 1");

    // Cases on an open lane: `run` opens it, applies `act`, and returns what
    // `act` observed, then the send it attempts afterwards, the generation,
    // and the advertised target.
    let run = |peer: &Peer, reconnect: bool| {
        runtime_block_on(async {
            let cx = Cx::for_request();
            let mut legacy = open_legacy(&cx, peer).await.expect("the lane opens");
            let advertised = legacy.advertised_message_post_target().to_owned();
            let refusal = if reconnect {
                let _ended = legacy.next_message(&cx).await;
                format!("{:?}", legacy.reconnect(&cx).await)
            } else {
                format!("{:?}", legacy.next_message(&cx).await)
            };
            let after = format!("{:?}", legacy.send(&cx, &ping(1)).await);
            (
                refusal,
                after,
                legacy.stream_generation(),
                legacy.advertised_message_post_target() == advertised,
            )
        })
    };

    // ---- malformed frame: one non-UTF-8 byte in a field line ------------
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message), b"data: \xff\n\n".to_vec()],
                end: false,
            },
        ]
    });
    assert_refused_at_open_or_first_read(&peer, "SseInvalidUtf8");
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("malformed frame");

    // ---- one over the data-line floor ------------------------------------
    let lines_floor = floor("sse-data-lines-per-event");
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    endpoint_event(message),
                    multiline_message_event(lines_floor + 1),
                ],
                end: false,
            },
        ]
    });
    assert_refused_at_open_or_first_read(&peer, "SseEventTooManyDataLines");
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("data-line floor + 1");

    // ---- batch row: a JSON-RPC batch instead of one envelope -------------
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    endpoint_event(message),
                    message_event(r#"[{"jsonrpc":"2.0","id":1,"result":{}}]"#),
                ],
                end: true,
            },
        ]
    });
    let observed = runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &peer).await.expect("the lane opens");
        format!("{:?}", legacy.next_message(&cx).await)
    });
    assert_eq!(observed, "Err(MessageDecodeFailed)");
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("batch row");

    // ---- generation ended and no reconnect: its POST target is gone ------
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: true,
            },
        ]
    });
    let (ended, after, generation, unchanged) = run(&peer, false);
    assert_eq!(ended, "Ok(None)");
    assert_eq!(after, "Err(StreamGenerationEnded)");
    assert_eq!((generation, unchanged), (1, true));
    let log = peer.finish();
    assert!(log.posts.is_empty(), "no POST to an ended generation");
    log.assert_legacy_hygiene("send after generation end");

    // ---- endpoint mutation across generations ----------------------------
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=1"))],
                end: true,
            },
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event("http://127.0.0.1:1/legacy-message")],
                end: true,
            },
        ]
    });
    let (refusal, after, generation, unchanged) = run(&peer, true);
    assert!(
        refusal.starts_with("Err(AdvertisedMessagePostTargetMismatch"),
        "observed {refusal}"
    );
    assert_eq!(after, "Err(StreamGenerationEnded)");
    assert_eq!(
        (generation, unchanged),
        (1, true),
        "the refused generation changes nothing"
    );
    let log = peer.finish();
    assert_eq!(log.gets(), 2);
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("cross-generation endpoint mutation");

    // ---- POST redirect and 5xx, and an injected session header on the
    // POST reply: each changes only the peer's answer to the one POST ------
    for (status, extra_headers, marker) in [
        (
            307_u16,
            &[("Location", "http://127.0.0.1:1/elsewhere")][..],
            "Err(MessagePostRedirect { status: 307 })",
        ),
        (500, &[][..], "Err(MessagePostRejected { status: 500 })"),
        (
            202,
            &[("Mcp-Session-Id", "2025-11-25-session")][..],
            "Err(ForbiddenResponseSessionHeader)",
        ),
    ] {
        let peer = Peer::serve(|message| {
            vec![
                Step::ModernProbe,
                Step::Stream {
                    extra_headers: &[],
                    events: vec![endpoint_event(message)],
                    end: false,
                },
                Step::Post {
                    status,
                    extra_headers,
                },
            ]
        });
        let observed = runtime_block_on(async {
            let cx = Cx::for_request();
            let mut legacy = open_legacy(&cx, &peer).await.expect("the lane opens");
            (
                format!("{:?}", legacy.send(&cx, &ping(1)).await),
                legacy.stream_generation(),
            )
        });
        assert_eq!(observed, (marker.to_owned(), 1), "status {status}");
        let log = peer.finish();
        assert_eq!(
            log.posts.len(),
            1,
            "status {status}: the POST is not followed or retried"
        );
        log.assert_legacy_hygiene(marker);
    }

    // ---- one reconnect past the bound ------------------------------------
    //
    // The bound is measured: every admitted attempt costs one GET, and the
    // refused one costs none and changes nothing.
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(&format!("{message}?session=1"))],
                end: true,
            },
            Step::EndingStreamsUntilQuiet,
        ]
    });
    let (admitted, refusal, before, after) = runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &peer).await.expect("the lane opens");
        let mut admitted = 0_u32;
        loop {
            let before = (
                legacy.stream_generation(),
                legacy.reconnect_attempts(),
                legacy.advertised_message_post_target().to_owned(),
            );
            match legacy.reconnect(&cx).await {
                Ok(()) => admitted += 1,
                Err(error) => {
                    let after = (
                        legacy.stream_generation(),
                        legacy.reconnect_attempts(),
                        legacy.advertised_message_post_target().to_owned(),
                    );
                    break (admitted, format!("{error:?}"), before, after);
                }
            }
            assert!(admitted < 64, "reconnect must be bounded");
        }
    });
    assert!(
        refusal.starts_with("Err(ReconnectLimitExceeded")
            || refusal.starts_with("ReconnectLimitExceeded"),
        "observed {refusal}"
    );
    assert!(admitted >= 1, "the bound admits at least one reconnect");
    assert_eq!(before, after, "the refused attempt changes nothing");
    assert_eq!(
        after.0,
        admitted + 1,
        "each admitted attempt is one generation"
    );
    let log = peer.finish();
    assert_eq!(
        log.gets(),
        1 + usize::try_from(admitted).expect("small"),
        "the refused attempt sends no GET"
    );
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("reconnect bound + 1");

    // ---- absolute lifetime: the same read at the lifetime itself ---------
    //
    // The positive's generation-1 read with one variable changed: the
    // message arrives at exactly the lifetime instead of one nanosecond
    // before it, so it is never read. Configuring one nanosecond over the
    // hard ceiling, or zero, is refused and leaves the lifetime unchanged.
    let absolute = limits
        .iter()
        .find(|limit| limit.name() == "absolute-lifetime")
        .expect("the manifest declares the absolute-lifetime floor");
    let lifetime = Duration::from_secs(absolute.guarded());
    let ceiling = Duration::from_secs(absolute.hard());
    let lifetime_nanos = u64::try_from(lifetime.as_nanos()).expect("the lifetime fits u64 nanos");
    let clock = Arc::new(VirtualClock::new());
    let (signal, signalled) = mpsc::channel::<()>();
    let peer = Peer::serve(move |message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            },
            Step::Await(signalled),
            Step::Write(message_event(r#"{"jsonrpc":"2.0","id":3,"result":{}}"#)),
        ]
    });
    let observed = virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut legacy = open_legacy(&cx, &peer).await.expect("the lane opens");
        let over_ceiling = format!(
            "{:?}",
            legacy.set_stream_lifetime(ceiling + Duration::from_nanos(1))
        );
        let zero = format!("{:?}", legacy.set_stream_lifetime(Duration::ZERO));
        let unchanged = legacy.stream_lifetime();
        clock.advance(lifetime_nanos);
        signal.send(()).expect("the peer awaits the signal");
        (
            over_ceiling,
            zero,
            unchanged,
            format!("{:?}", legacy.next_message(&cx).await),
            format!("{:?}", legacy.send(&cx, &ping(5)).await),
            legacy.stream_generation(),
        )
    }));
    assert_eq!(observed.0, "Err(InvalidStreamLifetime)");
    assert_eq!(observed.1, "Err(InvalidStreamLifetime)");
    assert_eq!(observed.2, lifetime, "a refused setting changes nothing");
    assert_eq!(observed.3, "Err(SseStreamLifetimeExpired)");
    assert_eq!(observed.4, "Err(StreamGenerationEnded)");
    assert_eq!(observed.5, 1, "no new generation is opened implicitly");
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("absolute lifetime + 1 ns");

    // ---- guarded idle lifetime: the same read at the lifetime itself ------
    //
    // The positive's outstanding-request read with one variable changed: the
    // clock reaches the idle lifetime exactly instead of one nanosecond short
    // of it, and this peer never answers. The refusal names the idle lifetime,
    // the generation's POST target is gone, and no new generation opens. The
    // positive's other read, with nothing outstanding, survives twice this
    // span on an equally silent stream: the difference is the guard, not the
    // clock. One nanosecond over the hard ceiling, or zero, is refused and
    // leaves the lifetime unchanged.
    let idle = limits
        .iter()
        .find(|limit| limit.name() == "guarded-idle-lifetime")
        .expect("the manifest declares the guarded-idle-lifetime floor");
    let idle_lifetime = Duration::from_secs(idle.guarded());
    let idle_ceiling = Duration::from_secs(idle.hard());
    let idle_nanos = u64::try_from(idle_lifetime.as_nanos()).expect("the lifetime fits u64 nanos");
    let clock = Arc::new(VirtualClock::new());
    let peer = Peer::serve(|message| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![endpoint_event(message)],
                end: false,
            },
            Step::Post {
                status: 202,
                extra_headers: &[],
            },
        ]
    });
    let observed = virtual_runtime(&clock).block_on(Box::pin(async {
        let cx = Cx::current().expect("the runtime supplies its context");
        let mut legacy = open_legacy(&cx, &peer).await.expect("the lane opens");
        let over_ceiling = format!(
            "{:?}",
            legacy.set_idle_lifetime(idle_ceiling + Duration::from_nanos(1))
        );
        let zero = format!("{:?}", legacy.set_idle_lifetime(Duration::ZERO));
        let unchanged = legacy.idle_lifetime();
        legacy
            .send(&cx, &ping(11))
            .await
            .expect("the advertised POST target accepts the request");
        clock.advance(idle_nanos);
        (
            over_ceiling,
            zero,
            unchanged,
            format!("{:?}", legacy.next_message(&cx).await),
            format!("{:?}", legacy.send(&cx, &ping(12)).await),
            legacy.stream_generation(),
        )
    }));
    assert_eq!(observed.0, "Err(InvalidIdleLifetime)");
    assert_eq!(observed.1, "Err(InvalidIdleLifetime)");
    assert_eq!(
        observed.2, idle_lifetime,
        "a refused setting changes nothing"
    );
    assert_eq!(observed.3, "Err(SseIdleLifetimeExceeded)");
    assert_eq!(
        observed.4, "Err(StreamGenerationEnded)",
        "the cut generation's POST target is gone"
    );
    assert_eq!(observed.5, 1, "no new generation is opened implicitly");
    let log = peer.finish();
    assert_eq!(
        log.posts.len(),
        1,
        "only the request that armed the guarded clock"
    );
    log.assert_legacy_hygiene("guarded idle lifetime at the bound");
}

#[test]
fn legacy_sse_preserves_completion_source_without_changing_other_frames() {
    const SOURCE: &str = r#"{"completion":{ "values":["z-last","a-first"],"total":2,"hasMore":false },"_meta":{"z-last":1,"a-first":2}}"#;
    const NULL: &str = r#"{"jsonrpc":"2.0","id":10,"result":null}"#;
    const ERROR: &str = r#"{"jsonrpc":"2.0","id":8,"error":{"code":-32602,"message":"invalid argument","data":{"retry":false}}}"#;
    const REQUEST: &str = r#"{"jsonrpc":"2.0","id":9,"method":"roots/list","params":{}}"#;
    const NOTIFICATION: &str =
        r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{}}"#;
    let peer = Peer::serve(|target| {
        vec![
            Step::ModernProbe,
            Step::Stream {
                extra_headers: &[],
                events: vec![
                    endpoint_event(target),
                    message_event(&format!(r#"{{"jsonrpc":"2.0","id":7,"result":{SOURCE}}}"#)),
                    message_event(NULL),
                    message_event(ERROR),
                    message_event(REQUEST),
                    message_event(NOTIFICATION),
                ],
                end: true,
            },
        ]
    });
    runtime_block_on(async {
        let cx = Cx::for_request();
        let mut legacy = open_legacy(&cx, &peer).await.expect("open legacy SSE");
        let Some(JsonRpcMessage::Response(mut response)) =
            legacy.next_message(&cx).await.expect("read completion")
        else {
            panic!("the successful completion must remain a response");
        };
        assert_eq!(response.id, Some(RequestId::Number(7)));
        assert_eq!(response.retained_result_source(), Some(SOURCE));
        assert!(
            serde_json::to_string(&response)
                .expect("encode completion")
                .contains(SOURCE),
            "SSE ingress must preserve result member order and whitespace"
        );
        response.result.as_mut().expect("successful result")["_meta"]["z-last"] =
            serde_json::json!(3);
        assert!(response.retained_result_source().is_none());
        assert_eq!(
            serde_json::to_value(&response).expect("encode changed result")["result"]["_meta"]["z-last"],
            serde_json::json!(3),
            "editing the public result must not serialize the old source"
        );

        let Some(JsonRpcMessage::Response(null)) =
            legacy.next_message(&cx).await.expect("read explicit null")
        else {
            panic!("an explicit null result must remain a successful response");
        };
        assert_eq!(null.id, Some(RequestId::Number(10)));
        assert_eq!(null.result, Some(serde_json::Value::Null));
        assert_eq!(null.retained_result_source(), Some("null"));
        for (expected, is_response) in [(ERROR, true), (REQUEST, false), (NOTIFICATION, false)] {
            let message = legacy
                .next_message(&cx)
                .await
                .expect("read following frame")
                .expect("following frame exists");
            match (&message, is_response) {
                (JsonRpcMessage::Response(response), true) => {
                    assert!(response.retained_result_source().is_none());
                }
                (JsonRpcMessage::Request(_), false) => {}
                _ => panic!("source preservation must not reclassify other frames"),
            }
            assert_eq!(
                serde_json::to_value(&message).expect("encode following frame"),
                serde_json::from_str::<serde_json::Value>(expected).expect("fixture JSON")
            );
        }
        assert!(
            legacy
                .next_message(&cx)
                .await
                .expect("stream EOF")
                .is_none()
        );
    });
    let log = peer.finish();
    assert!(log.posts.is_empty());
    log.assert_legacy_hygiene("source-preserving legacy responses");
}
