//! Awaitable NDJSON framing over caller-owned nonblocking I/O.
//!
//! The read buffer belongs to the endpoint, so dropping a pending receive cannot
//! discard a frame prefix. Egress instead has a terminal commit guard: abandoning
//! a partially written frame drops the writer and wakes the other half. A later
//! send must never append a fresh JSON document to that abandoned prefix.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::cx::cap::{CapMask, CapSet, CapSetRuntimeMask};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::sync::Notify;
use asupersync::time::Sleep;
use fastmcp_protocol::JsonRpcMessage;

use super::{AsyncStdioTransport, stdio_checkpoint};
use crate::async_io::{ndjson_frame_len, ndjson_prefix_len};
use crate::{
    Codec, CodecError, MAX_CLIENT_TRANSPORT_SOURCE_BYTES, ReceivedTransportFrame, TransportError,
};

const READ_CHUNK_SIZE: usize = 4096;
const READ_TURN_CHUNKS: usize = 16;

/// Consecutive `Interrupted` results retried in one direction. A driver may
/// replace a pending future to service a sibling or run maintenance. Keep
/// the count with its endpoint until the underlying I/O makes progress.
///
/// `Interrupted` is this layer's single representation for *every* cooperative
/// stop (see `async_io::io_checkpoint`), so it conflates two conditions that
/// need opposite handling. A real `EINTR` consumes nothing and is resolved by
/// the next syscall, which is why the retry exists. But a source whose *own*
/// `Cx` is cancelled or past its deadline reports the same kind on every poll
/// for as long as this caller's context stays live, and retrying that is a
/// busy spin: each turn self-wakes immediately, and a native pipe additionally
/// tears down and rebuilds its reactor registration every turn.
///
/// A run this long is therefore not transient. Stopping is also the
/// fail-closed direction, because `receive` and the send paths pass anything
/// that is neither `Cancelled` nor `Timeout` to `fail_read` / the commit
/// guard, which latches the endpoint closed instead of letting a caller retry
/// into the same spin. The bound is deliberately far above any plausible
/// signal burst and far below the point where a spin would cost real time.
const INTERRUPTED_RETRY_LIMIT: u32 = 64;

#[derive(Default)]
pub(super) struct ReadState {
    buffer: Vec<u8>,
    // Bytes before start have already been consumed. Keep coalesced frames in
    // place until the current read chunk has been exhausted.
    start: usize,
    scanned: usize,
    eof: bool,
    idle_read: bool,
    interruptions: u32,
}

impl ReadState {
    // A read can supply several documents at once. Only inspect the unread
    // suffix, skipping the already scanned prefix of a partial document.
    fn can_recv_without_io(&self, limit: usize) -> bool {
        if self.eof {
            return true;
        }
        let mut start = self.start;
        for (offset, byte) in self.buffer[self.scanned..].iter().enumerate() {
            if *byte == b'\n' {
                let next = self.scanned + offset + 1;
                let line = &self.buffer[start..next];
                if ndjson_frame_len(line) > limit || !line.iter().all(u8::is_ascii_whitespace) {
                    return true;
                }
                start = next;
            }
        }
        ndjson_prefix_len(&self.buffer[start..]) > limit
    }

    /// Releases buffered bytes without changing the observed EOF state.
    fn clear_buffer(&mut self) {
        self.buffer = Vec::new();
        self.start = 0;
        self.scanned = 0;
    }

    /// Advances past a complete line and returns the nonblank document, if any.
    fn take_line(&mut self, end: usize, next: usize) -> Option<Box<[u8]>> {
        let start = self.start;
        let line = &self.buffer[start..end];
        let blank = line.iter().all(u8::is_ascii_whitespace);
        if start == 0 && line.len() >= READ_CHUNK_SIZE {
            // Transfer a large frame's allocation to ingress, or release it
            // for a blank line. Only the suffix from the final read moves.
            let mut frame = std::mem::take(&mut self.buffer);
            self.buffer = frame.split_off(next);
            self.start = 0;
            self.scanned = 0;
            frame.truncate(end);
            return (!blank).then(|| frame.into_boxed_slice());
        }
        self.start = next;
        self.scanned = next;
        (!blank).then(|| Box::<[u8]>::from(line))
    }
}

#[derive(Default)]
pub(super) struct Terminal {
    closed: AtomicBool,
    changed: Notify,
}

impl Terminal {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}

// Selecting the caller's drivers must not widen the host's effect authority.
// Capture this before set_current replaces the active context. Only effects
// intersect: cancellation, deadlines and driver identity remain caller-owned.
fn ambient_capability_ceiling() -> CapMask {
    let Some(active) = Cx::current() else {
        return CapMask::all();
    };
    let capabilities = active.capabilities();
    let mut ceiling = CapMask::all();
    for (allowed, without_effect) in [
        (
            capabilities.spawn,
            CapSet::<false, true, true, true, true>::MASK,
        ),
        (
            capabilities.time,
            CapSet::<true, false, true, true, true>::MASK,
        ),
        (
            capabilities.entropy,
            CapSet::<true, true, false, true, true>::MASK,
        ),
        (
            capabilities.io,
            CapSet::<true, true, true, false, true>::MASK,
        ),
        (
            capabilities.remote,
            CapSet::<true, true, true, true, false>::MASK,
        ),
    ] {
        if !allowed {
            ceiling = ceiling.intersect(without_effect);
        }
    }
    ceiling
}

#[derive(Clone, Copy)]
enum IoWait<'a> {
    Standalone,
    Shutdown,
    // The enclosing driver checks the caller deadline and arms one timer
    // across both directions. Report only wakes scheduled by this codec.
    Driven(&'a AtomicU64),
}

impl IoWait<'_> {
    fn record_yield(self) {
        if let Self::Driven(yields) = self {
            yields.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Poll under the exact caller context. Even a driven operation retains
/// its own checkpoints, cancellation registration and sibling-close wake.
async fn await_io<T>(
    cx: &Cx,
    terminal: &Terminal,
    wait: IoWait<'_>,
    interruptions: &mut u32,
    mut operation: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Result<T, TransportError> {
    stdio_checkpoint(cx)?;
    let closing = matches!(wait, IoWait::Shutdown);
    let deadline = match wait {
        IoWait::Standalone | IoWait::Shutdown => cx.budget().deadline,
        IoWait::Driven(_) => None,
    };
    let mut timeout = deadline.map(|deadline| Box::pin(Sleep::new(deadline)));
    // Keep the sender alive: this channel observes only the receiver's public
    // Cx cancellation registration and never carries an application value.
    let (_sender, mut receiver) = oneshot::channel::<()>();
    let mut cancelled = pin!(receiver.recv(cx));
    let mut stopped = pin!(terminal.changed.notified());
    poll_fn(|task| {
        if !closing && terminal.is_closed() {
            return Poll::Ready(Err(TransportError::Closed));
        }
        // Re-evaluate on every poll: a pending operation may resume under a
        // narrower host scope. Both guards unwind before returning Pending.
        let ceiling = ambient_capability_ceiling();
        let _caller = Cx::set_current(Some(cx.clone()));
        let _restriction = Cx::push_restriction(ceiling);
        if let Err(error) = stdio_checkpoint(cx) {
            return Poll::Ready(Err(error));
        }
        if !closing {
            let _ = stopped.as_mut().poll(task);
            // Register before the second check to close the sibling-close race.
            if terminal.is_closed() {
                return Poll::Ready(Err(TransportError::Closed));
            }
        }
        if cancelled.as_mut().poll(task).is_ready() {
            return Poll::Ready(Err(stdio_checkpoint(cx)
                .err()
                .unwrap_or(TransportError::Cancelled)));
        }
        // Success is the I/O commitment. Do not turn accepted bytes into a
        // cancellation error by adding a post-poll checkpoint. An immediately
        // ready adapter also needs no timer registration or time capability.
        match operation(task) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                if let Err(error) = stdio_checkpoint(cx) {
                    return Poll::Ready(Err(error));
                }
                if *interruptions == INTERRUPTED_RETRY_LIMIT {
                    // The serving caller is still live, but this source has
                    // exceeded the bounded retry policy without completing I/O.
                    return Poll::Ready(Err(TransportError::Io(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!(
                            "async stdio source exceeded {INTERRUPTED_RETRY_LIMIT} \
                             cooperative-stop retries without completing I/O while \
                             this caller's context stayed live; bind the source to the same \
                             Cx that serves it (last reason: {error})"
                        ),
                    ))));
                }
                // A transient OS interruption consumes no bytes. Retry in a
                // later turn, with another checkpoint, instead of losing a
                // retained prefix or spinning inside this executor poll.
                // This wake is unconditional, so it needs no timer driver.
                *interruptions += 1;
                wait.record_yield();
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(TransportError::Io(error))),
            Poll::Ready(Ok(value)) => {
                *interruptions = 0;
                return Poll::Ready(Ok(value));
            }
            // Pending keeps the same budget, even if the source self-woke.
            Poll::Pending => {}
        }
        if let Some(timer) = timeout.as_mut() {
            // A pending adapter can stop the caller inside its poll. Observe
            // that stop before a timer refusal can retire a reusable endpoint.
            stdio_checkpoint(cx)?;
            // A retained driver is not authority to use time under a narrower
            // host scope. Check after applying that scope on every pending
            // poll, before Sleep can fall back to ambient OS timing when the
            // effective context hides the driver's capability.
            if !ceiling.contains(CapSet::<false, true, false, false, false>::MASK)
                || !cx.capabilities().time
            {
                return Poll::Ready(Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pending async stdio deadline requires the time capability",
                ))));
            }
            if cx.timer_driver().is_none() {
                return Poll::Ready(Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "pending async stdio deadline requires the caller's timer driver",
                ))));
            }
            if timer.as_mut().poll(task).is_ready() {
                if let Err(error) = stdio_checkpoint(cx) {
                    return Poll::Ready(Err(error));
                }
                // An active mask defers deadline cancellation too. The context
                // observer remains registered and observes it after unmasking.
                // Do not poll this completed timer again while masked.
                timeout = None;
            }
        }
        Poll::Pending
    })
    .await
}

fn fail_read<R>(reader: &mut Option<R>, state: &mut ReadState, terminal: &Terminal) {
    terminal.close();
    reader.take();
    state.clear_buffer();
}

async fn receive<R: AsyncRead + Unpin>(
    cx: &Cx,
    reader: &mut Option<R>,
    state: &mut ReadState,
    codec: &Codec,
    terminal: &Terminal,
    server_ingress: bool,
    wait: IoWait<'_>,
) -> Result<ReceivedTransportFrame, TransportError> {
    state.idle_read = false;
    let mut chunks = 0;
    loop {
        if terminal.is_closed() || reader.is_none() {
            reader.take();
            state.clear_buffer();
            return Err(TransportError::Closed);
        }
        // No dequeue or buffer mutation on cancellation: a live next receive
        // resumes the exact prefix, including a fully buffered unread frame.
        stdio_checkpoint(cx)?;
        let newline = state.buffer[state.scanned..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|offset| state.scanned + offset);
        if newline.is_some() || state.eof {
            let consumed = newline.map_or(state.buffer.len(), |position| position + 1);
            let length = ndjson_frame_len(&state.buffer[state.start..consumed]);
            if length > codec.max_message_size() {
                fail_read(reader, state, terminal);
                return Err(TransportError::Codec(CodecError::MessageTooLarge(length)));
            }
            if length == 0 && state.eof && newline.is_none() {
                state.clear_buffer();
                reader.take();
                return Err(TransportError::Closed);
            }
            if let Some(source) = state.take_line(state.start + length, consumed) {
                match ReceivedTransportFrame::admit(source) {
                    Ok(frame) => return Ok(frame),
                    Err(error) => {
                        // A server may answer a bounded, isolated request-like
                        // line without losing framing. Client ingress has no
                        // trusted response owner and remains terminal.
                        let recoverable_request = server_ingress
                            && matches!(
                                &error,
                                TransportError::Codec(
                                    CodecError::Json(_)
                                        | CodecError::InvalidMessage {
                                            kind: crate::InvalidMessageKind::Request,
                                            ..
                                        }
                                )
                            );
                        if !recoverable_request {
                            fail_read(reader, state, terminal);
                        }
                        return Err(error);
                    }
                }
            }
            chunks += 1;
        } else {
            // Move the unfinished suffix only when it needs another read.
            if state.start != 0 {
                state.buffer.drain(..state.start);
                state.start = 0;
            }
            state.scanned = state.buffer.len();
            // Retain at most one maximum-size document and its CRLF delimiter.
            // An oversized peer is rejected without draining its suffix.
            let size = ndjson_prefix_len(&state.buffer);
            if size > codec.max_message_size() {
                fail_read(reader, state, terminal);
                return Err(TransportError::Codec(CodecError::MessageTooLarge(size)));
            }
            let wire_limit = codec.max_message_size().saturating_add(2);
            let remaining = wire_limit.saturating_sub(state.buffer.len());
            let mut bytes = [0_u8; READ_CHUNK_SIZE];
            let limit = remaining.min(bytes.len());
            let result = await_io(cx, terminal, wait, &mut state.interruptions, |task| {
                let Some(reader) = reader.as_mut() else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "async stdio reader closed",
                    )));
                };
                let mut output = ReadBuf::new(&mut bytes[..limit]);
                let read = Pin::new(reader).poll_read(task, &mut output);
                // The consumed prefix has already been compacted. A retry
                // after Interrupted also suspends, without observing idle I/O.
                state.idle_read = read.is_pending() && state.buffer.is_empty();
                read.map(|result| result.map(|()| output.filled().len()))
            })
            .await;
            state.idle_read = false;
            match result {
                Ok(0) => state.eof = true,
                Ok(count) => {
                    let required = state.buffer.len() + count;
                    if required > state.buffer.capacity() {
                        let capacity = state
                            .buffer
                            .capacity()
                            .max(READ_CHUNK_SIZE)
                            .saturating_mul(2)
                            .max(required)
                            .min(wire_limit);
                        state.buffer.reserve_exact(capacity - state.buffer.len());
                    }
                    state.buffer.extend_from_slice(&bytes[..count]);
                }
                Err(error @ (TransportError::Cancelled | TransportError::Timeout)) => {
                    return Err(error);
                }
                Err(error) => {
                    fail_read(reader, state, terminal);
                    return Err(error);
                }
            }
            chunks += 1;
        }
        // A writer waiting on this receive may resume as soon as we yield.
        // Finish a known frame first, including any leading blank lines in
        // the last bounded read. In that case the loop must return before
        // the next read, so check the suffix just once at the turn boundary.
        if chunks == READ_TURN_CHUNKS && !state.can_recv_without_io(codec.max_message_size()) {
            wait.record_yield();
            asupersync::runtime::yield_now().await;
            chunks = 0;
        }
    }
}

struct WriteCommit<'a, W> {
    writer: &'a mut Option<W>,
    terminal: &'a Terminal,
    started: bool,
    complete: bool,
}

impl<W> WriteCommit<'_, W> {
    fn fail(&mut self) {
        self.terminal.close();
        self.writer.take();
    }
}

impl<W> Drop for WriteCommit<'_, W> {
    fn drop(&mut self) {
        if self.started && !self.complete && self.writer.is_some() {
            self.fail();
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(
    cx: &Cx,
    writer: &mut Option<W>,
    interruptions: &mut u32,
    codec: &Codec,
    terminal: &Terminal,
    message: &JsonRpcMessage,
    wait: IoWait<'_>,
    on_possible_write: impl FnOnce(),
    on_frame_written: impl FnOnce(),
) -> Result<(), TransportError> {
    if terminal.is_closed() || writer.is_none() {
        writer.take();
        return Err(TransportError::Closed);
    }
    stdio_checkpoint(cx)?;
    let bytes = match message {
        JsonRpcMessage::Request(request) => codec.encode_ndjson_request(request)?,
        JsonRpcMessage::Response(response) => codec.encode_ndjson_response(response)?,
    };
    let mut commit = WriteCommit {
        writer,
        terminal,
        started: false,
        complete: false,
    };
    let mut on_possible_write = Some(on_possible_write);
    let mut offset = 0;
    while offset < bytes.len() {
        let result = await_io(cx, terminal, wait, interruptions, |task| {
            let Some(writer) = commit.writer.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "async stdio writer closed",
                )));
            };
            let report = Pin::new(writer).poll_write(task, &bytes[offset..]);
            // Observe this writer's report before yielding. An invalid positive
            // count or opaque failure cannot establish that nothing escaped.
            // A reader failure alone supplies no write report.
            let possible = match &report {
                Poll::Pending => false,
                Poll::Ready(Ok(count)) => *count != 0,
                Poll::Ready(Err(error)) => error.kind() != io::ErrorKind::Interrupted,
            };
            if possible && let Some(observe) = on_possible_write.take() {
                commit.started = true;
                observe();
            }
            report
        })
        .await;
        match result {
            Ok(0) => {
                commit.fail();
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "async stdio write returned zero",
                )));
            }
            Ok(count) if count <= bytes.len() - offset => {
                offset += count;
            }
            Ok(_) => {
                commit.fail();
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "async stdio writer overreported accepted bytes",
                )));
            }
            Err(error @ (TransportError::Cancelled | TransportError::Timeout)) => {
                return Err(error);
            }
            Err(error) => {
                commit.fail();
                return Err(error);
            }
        }
        // Bound continuously-ready short writes per executor turn as well.
        if offset < bytes.len() {
            wait.record_yield();
            asupersync::runtime::yield_now().await;
        }
    }
    // The peer can now see a whole line even if the flush below suspends.
    // Keep the partial-write guard armed until that flush succeeds.
    on_frame_written();
    let result = await_io(cx, terminal, wait, interruptions, |task| {
        let Some(writer) = commit.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "async stdio writer closed",
            )));
        };
        Pin::new(writer).poll_flush(task)
    })
    .await;
    if result.is_ok() {
        commit.complete = true;
    }
    result
}

async fn close_writer<W: AsyncWrite + Unpin>(
    cx: &Cx,
    writer: &mut Option<W>,
    terminal: &Terminal,
) -> Result<(), TransportError> {
    if writer.is_none() || terminal.is_closed() {
        writer.take();
        return Ok(());
    }
    stdio_checkpoint(cx)?;
    terminal.close();
    // Once close is elected, a cancelled/dropped shutdown releases the owned
    // handle instead of leaving a pending writer behind a terminal endpoint.
    let mut commit = WriteCommit {
        writer,
        terminal,
        started: true,
        complete: false,
    };
    // Shutdown cannot be resumed after drop and owns its own retry bound.
    let mut interruptions = 0;
    let result = await_io(cx, terminal, IoWait::Shutdown, &mut interruptions, |task| {
        let Some(writer) = commit.writer.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(writer).poll_shutdown(task)
    })
    .await;
    commit.writer.take();
    commit.complete = true;
    result
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncStdioTransport<R, W> {
    /// Owns nonblocking asupersync I/O handles and uses awaitable NDJSON framing.
    ///
    /// Use independently owned native pipe or socket halves. The caller owns
    /// the runtime and passes its `Cx` to every operation; no runtime or thread
    /// is created here. An adapter whose `poll_read`/`poll_write` blocks is not
    /// made nonblocking by this constructor.
    #[must_use]
    pub fn from_io(reader: R, writer: W) -> Self {
        Self {
            reader: Some(reader),
            writer: Some(writer),
            codec: Codec::new(),
            closed: false,
            asynchronous: ReadState::default(),
            write_interruptions: 0,
            terminal: Arc::new(Terminal::default()),
        }
    }

    /// Selects a bounded document size before exposing the transport.
    ///
    /// The bound excludes LF/CRLF framing and cannot exceed the shared client
    /// source-retention ceiling. Buffered input is rechecked on the next receive.
    pub fn with_max_message_size(mut self, size: usize) -> Result<Self, TransportError> {
        if size == 0 || size > MAX_CLIENT_TRANSPORT_SOURCE_BYTES {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "async stdio message size is outside the supported bounds",
            )));
        }
        self.codec.set_max_message_size(size);
        Ok(self)
    }

    /// Receives one admitted message while retaining unread prefixes on cancel.
    pub async fn recv_async(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source_async(cx)
            .await
            .map(ReceivedTransportFrame::into_message)
    }

    /// Receives a typed message with its exact peer-authored JSON source.
    ///
    /// LF and CRLF framing, bounded blank lines, and a final complete document
    /// at EOF are accepted. Malformed/oversized input closes both split paths.
    /// A cancelled or dropped receive retains its prefix for a later live caller.
    pub async fn recv_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        receive(
            cx,
            &mut self.reader,
            &mut self.asynchronous,
            &self.codec,
            &self.terminal,
            false,
            IoWait::Standalone,
        )
        .await
    }

    /// Writes and flushes exactly one complete NDJSON frame.
    ///
    /// Cancellation or dropping this future before any accepted bytes leaves
    /// the transport reusable. After the first accepted byte, cancellation,
    /// error, or drop closes the writer and both transport paths. Successful
    /// flush is never retroactively changed to cancellation. Use `into_split`
    /// when ingress must continue while outbound backpressure is pending.
    pub async fn send_async(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
    ) -> Result<(), TransportError> {
        send(
            cx,
            &mut self.writer,
            &mut self.write_interruptions,
            &self.codec,
            &self.terminal,
            message,
            IoWait::Standalone,
            || {},
            || {},
        )
        .await
    }

    /// Shuts down owned egress under the caller's budget and releases ingress.
    /// A pre-cancelled caller leaves an open transport unchanged and retryable.
    pub async fn close_async(&mut self, cx: &Cx) -> Result<(), TransportError> {
        if !self.terminal.is_closed() {
            stdio_checkpoint(cx)?;
        }
        let result = close_writer(cx, &mut self.writer, &self.terminal).await;
        if self.terminal.is_closed() {
            self.reader.take();
            self.asynchronous.clear_buffer();
        }
        result
    }

    /// Separates one bounded reader from an independently awaitable writer.
    #[must_use]
    pub fn into_split(self) -> (AsyncStdioRecvHalf<R>, AsyncStdioSendHalf<W>) {
        let mut send_codec = Codec::new();
        send_codec.set_max_message_size(self.codec.max_message_size());
        (
            AsyncStdioRecvHalf {
                reader: self.reader,
                state: self.asynchronous,
                codec: self.codec,
                terminal: Arc::clone(&self.terminal),
            },
            AsyncStdioSendHalf {
                writer: self.writer,
                interruptions: self.write_interruptions,
                codec: send_codec,
                terminal: self.terminal,
            },
        )
    }

    /// Reports a framing/write failure, explicit close, or exhausted ingress.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.terminal.is_closed() || self.reader.is_none() || self.writer.is_none()
    }
}

/// One source-preserving asynchronous NDJSON reader, independent of egress.
///
/// Dropping this endpoint closes the connection and wakes pending egress,
/// unless all input has already been drained through a clean EOF. Dropping
/// only a receive future instead retains this endpoint and its frame prefix.
pub struct AsyncStdioRecvHalf<R> {
    reader: Option<R>,
    state: ReadState,
    codec: Codec,
    terminal: Arc<Terminal>,
}

impl<R> Drop for AsyncStdioRecvHalf<R> {
    fn drop(&mut self) {
        // Preserve the clean-EOF half-close: an already-owned response may
        // still need to drain. Abandoning live ingress (including a retained
        // frame prefix) must not leave its sibling asleep on backpressure.
        if !self.state.eof || self.state.start < self.state.buffer.len() {
            self.terminal.close();
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncStdioRecvHalf<R> {
    /// Receives without blocking the executor or acquiring the writer.
    pub async fn recv_async(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source_async(cx)
            .await
            .map(ReceivedTransportFrame::into_message)
    }

    /// Retains exact JSON bytes and incomplete input across dropped operations.
    pub async fn recv_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        receive(
            cx,
            &mut self.reader,
            &mut self.state,
            &self.codec,
            &self.terminal,
            false,
            IoWait::Standalone,
        )
        .await
    }

    /// Receives on a multiplexed client whose driver owns the caller timer.
    /// The driver must check the deadline on every poll and arm its own wake
    /// before waiting for I/O. A change in `yields` across one pending poll
    /// indicates a codec-scheduled wake. Use a separate counter per connection.
    pub async fn recv_with_source_driven(
        &mut self,
        cx: &Cx,
        yields: &AtomicU64,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        receive(
            cx,
            &mut self.reader,
            &mut self.state,
            &self.codec,
            &self.terminal,
            false,
            IoWait::Driven(yields),
        )
        .await
    }

    /// Receives one client line at a server's already-selected protocol binding.
    ///
    /// An isolated syntax error or invalid request retains the following line
    /// so the server can send its bounded parse/invalid-request response.
    /// Oversized, response-like invalid, and I/O failures remain terminal.
    /// Client consumers must use [`Self::recv_with_source_async`], whose shared
    /// response-channel failures always terminate instead of guessing an owner.
    pub async fn recv_server_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        receive(
            cx,
            &mut self.reader,
            &mut self.state,
            &self.codec,
            &self.terminal,
            true,
            IoWait::Standalone,
        )
        .await
    }

    /// Explicitly closes the connection and wakes pending egress.
    /// Clean input EOF alone permits the sender to finish already-owned work.
    pub fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
        if !self.is_closed() {
            stdio_checkpoint(cx)?;
        }
        fail_read(&mut self.reader, &mut self.state, &self.terminal);
        Ok(())
    }

    /// After dropping a pending receive, reports whether the underlying read
    /// was pending with no buffered input. A partial line, cooperative yield
    /// or interrupted read returns false. New bytes may arrive at any time.
    #[must_use]
    pub fn last_read_was_idle(&self) -> bool {
        self.state.idle_read && !self.is_closed()
    }

    /// Reports whether a receive can return a frame or error using only
    /// previously read bytes or a known terminal state. Does no I/O.
    ///
    /// Blank lines and an unfinished document alone are insufficient. A
    /// dispatcher can use this to service read-ahead before publishing a new
    /// request whose identifier or progress token might match an older frame.
    #[must_use]
    pub fn can_recv_without_io(&self) -> bool {
        self.is_closed()
            || self
                .state
                .can_recv_without_io(self.codec.max_message_size())
    }

    /// Reports whether ingress or the shared connection is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.reader.is_none() || self.terminal.is_closed()
    }
}

/// One asynchronous NDJSON writer with a terminal partial-frame commit guard.
///
/// Dropping this endpoint closes the connection and wakes pending ingress,
/// even when no send or asynchronous close operation is in progress.
pub struct AsyncStdioSendHalf<W> {
    writer: Option<W>,
    interruptions: u32,
    codec: Codec,
    terminal: Arc<Terminal>,
}

impl<W> Drop for AsyncStdioSendHalf<W> {
    fn drop(&mut self) {
        // Closing the underlying handle alone cannot wake a reader parked on
        // a different descriptor (or a caller-supplied in-memory reader).
        self.terminal.close();
    }
}

impl<W: AsyncWrite + Unpin> AsyncStdioSendHalf<W> {
    /// Writes independently while the peer's requests and responses are read.
    pub async fn send_async(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
    ) -> Result<(), TransportError> {
        self.send_async_with_write_observers(cx, message, || {}, || {})
            .await
    }

    /// Calls `on_frame_written` once after the writer accepts the terminating
    /// newline and before polling flush. A split reader can start correlating
    /// replies at this point. The callback must be nonblocking.
    ///
    /// A short or abandoned prefix never triggers the callback. A complete
    /// line can still fail to flush, so only a successful return confirms
    /// local publication. Neither observation guarantees peer receipt.
    pub async fn send_async_with_frame_observer(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
        on_frame_written: impl FnOnce(),
    ) -> Result<(), TransportError> {
        self.send_async_with_write_observers(cx, message, || {}, on_frame_written)
            .await
    }

    /// Observes possible publication and the completed line separately.
    ///
    /// The first callback runs once when the writer reports a positive count
    /// (even an invalid one) or a non-interrupted error with no reliable count.
    /// Pending, interrupted and zero-byte writes alone never trigger it.
    /// The second callback requires a valid complete line and runs before
    /// flush. Both must be nonblocking. Neither establishes peer receipt.
    pub async fn send_async_with_write_observers(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
        on_possible_write: impl FnOnce(),
        on_frame_written: impl FnOnce(),
    ) -> Result<(), TransportError> {
        send(
            cx,
            &mut self.writer,
            &mut self.interruptions,
            &self.codec,
            &self.terminal,
            message,
            IoWait::Standalone,
            on_possible_write,
            on_frame_written,
        )
        .await
    }

    /// Sends with the same observations as [`Self::send_async_with_write_observers`]
    /// under the driver-owned deadline contract of
    /// [`AsyncStdioRecvHalf::recv_with_source_driven`]. Short writes and
    /// bounded interruption retries schedule their own wake and advance
    /// `yields`. The driver must provide the timer for an actual I/O wait.
    pub async fn send_driven(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
        yields: &AtomicU64,
        on_possible_write: impl FnOnce(),
        on_frame_written: impl FnOnce(),
    ) -> Result<(), TransportError> {
        send(
            cx,
            &mut self.writer,
            &mut self.interruptions,
            &self.codec,
            &self.terminal,
            message,
            IoWait::Driven(yields),
            on_possible_write,
            on_frame_written,
        )
        .await
    }

    /// Closes the connection and interrupts a silent pending receive.
    pub async fn close_async(&mut self, cx: &Cx) -> Result<(), TransportError> {
        close_writer(cx, &mut self.writer, &self.terminal).await
    }

    /// Reports whether egress or the shared connection is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.writer.is_none() || self.terminal.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    use asupersync::net::{TcpListener, TcpStream};
    use asupersync::runtime::RuntimeBuilder;
    use fastmcp_protocol::{JsonRpcRequest, JsonRpcResponse, RequestId};

    /// Counts frame delimiters in a small captured test buffer.
    #[expect(
        clippy::naive_bytecount,
        reason = "a test counts a few delimiters; no bytecount dependency"
    )]
    fn newline_count(bytes: &[u8]) -> usize {
        bytes.iter().filter(|byte| **byte == b'\n').count()
    }

    struct ReadStarted<R> {
        reader: R,
        started: Arc<AtomicBool>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for ReadStarted<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.started.store(true, Ordering::SeqCst);
            Pin::new(&mut this.reader).poll_read(task, output)
        }
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll<T>(future: Pin<&mut impl Future<Output = T>>, waker: &Waker) -> Poll<T> {
        future.poll(&mut Context::from_waker(waker))
    }

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = pin!(future);
        for _ in 0..128 {
            if let Poll::Ready(value) = poll(future.as_mut(), Waker::noop()) {
                return value;
            }
        }
        panic!("bounded in-memory operation must complete");
    }

    fn request(id: i64) -> JsonRpcMessage {
        JsonRpcMessage::Request(JsonRpcRequest::new("test/async-stdio", None, id))
    }

    #[derive(Default)]
    struct Feed {
        bytes: Mutex<VecDeque<u8>>,
        waker: Mutex<Option<Waker>>,
        polls: AtomicUsize,
        eof: AtomicBool,
        expire_on_idle: Option<Cx>,
    }

    impl Feed {
        fn push(&self, bytes: &[u8]) {
            self.bytes.lock().unwrap().extend(bytes);
            if let Some(waker) = self.waker.lock().unwrap().take() {
                waker.wake();
            }
        }
    }

    struct FeedReader(Arc<Feed>);

    impl AsyncRead for FeedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0.polls.fetch_add(1, Ordering::SeqCst);
            let mut bytes = self.0.bytes.lock().unwrap();
            if bytes.is_empty() && !self.0.eof.load(Ordering::SeqCst) {
                *self.0.waker.lock().unwrap() = Some(task.waker().clone());
                drop(bytes);
                if let Some(cx) = &self.0.expire_on_idle {
                    cx.cancel_with(asupersync::CancelKind::Deadline, None);
                }
                return Poll::Pending;
            }
            while output.remaining() > 0 {
                let Some(byte) = bytes.pop_front() else {
                    break;
                };
                output.put_slice(&[byte]);
            }
            Poll::Ready(Ok(()))
        }
    }

    struct Output {
        bytes: Mutex<Vec<u8>>,
        allowance: AtomicUsize,
        interrupt_write: AtomicBool,
        flush_ready: AtomicBool,
        dropped: AtomicBool,
        cancel_on_flush: Option<Cx>,
        cancel_on_pending: Option<Cx>,
    }

    impl Output {
        fn new(allowance: usize) -> Arc<Self> {
            Arc::new(Self {
                bytes: Mutex::new(Vec::new()),
                allowance: AtomicUsize::new(allowance),
                interrupt_write: AtomicBool::new(false),
                flush_ready: AtomicBool::new(true),
                dropped: AtomicBool::new(false),
                cancel_on_flush: None,
                cancel_on_pending: None,
            })
        }
    }

    struct TestWriter(Arc<Output>);

    impl Drop for TestWriter {
        fn drop(&mut self) {
            self.0.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncWrite for TestWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.0.interrupt_write.swap(false, Ordering::SeqCst) {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            let mut committed = self.0.bytes.lock().unwrap();
            let count = self
                .0
                .allowance
                .load(Ordering::SeqCst)
                .saturating_sub(committed.len())
                .min(bytes.len());
            if count == 0 {
                drop(committed);
                if let Some(cx) = &self.0.cancel_on_pending {
                    cx.set_cancel_requested(true);
                }
                return Poll::Pending;
            }
            committed.extend_from_slice(&bytes[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.0.flush_ready.load(Ordering::SeqCst) {
                if let Some(cx) = &self.0.cancel_on_pending {
                    cx.set_cancel_requested(true);
                }
                return Poll::Pending;
            }
            if let Some(cx) = &self.0.cancel_on_flush {
                cx.set_cancel_requested(true);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(task)
        }
    }

    #[test]
    fn async_stdio_dropped_send_half_wakes_silent_ingress() {
        let feed = Arc::new(Feed::default());
        let output = Output::new(usize::MAX);
        let (mut reader, writer) = AsyncStdioTransport::from_io(
            FeedReader(Arc::clone(&feed)),
            TestWriter(Arc::clone(&output)),
        )
        .into_split();
        let cx = Cx::for_testing();
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        {
            let mut receiving = pin!(reader.recv_async(&cx));
            assert!(poll(receiving.as_mut(), &waker).is_pending());
            let before = count.0.load(Ordering::SeqCst);
            drop(writer);
            assert!(output.dropped.load(Ordering::SeqCst));
            assert!(count.0.load(Ordering::SeqCst) > before);
            assert!(matches!(
                poll(receiving.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(reader.is_closed());
        assert_eq!(Arc::strong_count(&feed), 1, "ingress handle is released");
    }

    #[test]
    fn async_stdio_dropped_recv_half_wakes_uncommitted_and_partial_sends() {
        for allowance in [0, 5] {
            let output = Output::new(allowance);
            let (reader, mut writer) = AsyncStdioTransport::from_io(
                FeedReader(Arc::new(Feed::default())),
                TestWriter(Arc::clone(&output)),
            )
            .into_split();
            let cx = Cx::for_testing();
            let count = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&count));
            let message = request(81);
            {
                let mut sending = pin!(writer.send_async(&cx, &message));
                assert!(poll(sending.as_mut(), &waker).is_pending());
                // Complete a possible short-write yield, then park on I/O.
                assert!(poll(sending.as_mut(), &waker).is_pending());
                let before = count.0.load(Ordering::SeqCst);
                drop(reader);
                assert!(count.0.load(Ordering::SeqCst) > before);
                assert!(matches!(
                    poll(sending.as_mut(), &waker),
                    Poll::Ready(Err(TransportError::Closed))
                ));
            }
            assert!(writer.is_closed());
            assert!(output.dropped.load(Ordering::SeqCst));
            assert_eq!(output.bytes.lock().unwrap().len(), allowance);
            output.allowance.store(usize::MAX, Ordering::SeqCst);
            assert!(matches!(
                ready(writer.send_async(&cx, &request(82))),
                Err(TransportError::Closed)
            ));
            assert_eq!(output.bytes.lock().unwrap().len(), allowance);
        }
    }

    #[test]
    fn async_stdio_dropped_recv_half_discards_retained_prefix_and_closes_egress() {
        let feed = Arc::new(Feed::default());
        feed.push(b"{\"jsonrpc\":\"2.0\"");
        let (mut reader, mut writer) =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new())
                .into_split();
        let cx = Cx::for_testing();
        {
            let mut receiving = pin!(reader.recv_async(&cx));
            assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
        }
        assert!(
            !writer.is_closed(),
            "dropping only the operation is retryable"
        );
        assert!(!reader.state.buffer.is_empty());
        drop(reader);
        assert!(writer.is_closed());
        assert_eq!(Arc::strong_count(&feed), 1);
        assert!(matches!(
            ready(writer.send_async(&cx, &request(83))),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn async_stdio_dropped_recv_half_after_final_eof_keeps_egress_drainable() {
        let source = br#"{"jsonrpc":"2.0","method":"test/eof","id":84}"#;
        // Returning a final unterminated document already observes clean EOF;
        // a caller need not perform one extra receive before dropping ingress.
        for closed_reads in 0..=2 {
            let output = Output::new(usize::MAX);
            let (mut reader, mut writer) =
                AsyncStdioTransport::from_io(source.as_slice(), TestWriter(Arc::clone(&output)))
                    .into_split();
            let cx = Cx::for_testing();
            assert_eq!(
                ready(reader.recv_with_source_async(&cx)).unwrap().source(),
                source
            );
            for _ in 0..closed_reads {
                assert!(matches!(
                    ready(reader.recv_async(&cx)),
                    Err(TransportError::Closed)
                ));
            }
            drop(reader);
            assert!(!writer.is_closed());
            ready(writer.send_async(&cx, &request(85))).unwrap();
            assert_eq!(newline_count(&output.bytes.lock().unwrap()), 1);
            assert!(!output.dropped.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn async_stdio_dropping_drained_blank_eof_preserves_pending_egress() {
        let transport = AsyncStdioTransport::from_io(b"\r".as_slice(), Vec::<u8>::new());
        let (mut reader, mut writer) = transport.into_split();
        let cx = Cx::for_testing();
        assert!(matches!(
            ready(reader.recv_async(&cx)),
            Err(TransportError::Closed)
        ));
        drop(reader);
        ready(writer.send_async(&cx, &request(85))).unwrap();
    }

    #[test]
    fn async_stdio_buffered_frame_probe_distinguishes_delimiters_without_io() {
        let cx = Cx::for_testing();
        let reply = br#"{"jsonrpc":"2.0","id":2,"result":1.20e+03}"#;
        for complete in [false, true] {
            let feed = Arc::new(Feed::default());
            feed.push(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}\n \t\r\n");
            feed.push(reply);
            feed.push(b"\r");
            if complete {
                feed.push(b"\n");
            }
            let (mut reader, _writer) =
                AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new())
                    .into_split();
            assert!(!reader.can_recv_without_io());
            assert_eq!(feed.polls.load(Ordering::SeqCst), 0);
            let first = ready(reader.recv_with_source_async(&cx)).unwrap();
            assert_eq!(first.raw_result(), Some("null"));
            // Repeated probes neither consume the next frame nor poll the feed.
            for _ in 0..2 {
                assert_eq!(reader.can_recv_without_io(), complete);
                assert_eq!(feed.polls.load(Ordering::SeqCst), 1);
            }
            if !complete {
                feed.push(b"\n");
                assert!(
                    !reader.can_recv_without_io(),
                    "the LF is still in the source"
                );
            }
            let second = ready(reader.recv_with_source_async(&cx)).unwrap();
            assert_eq!(second.source(), reply);
            assert_eq!(second.raw_result(), Some("1.20e+03"));
            let expected_reads = if complete { 1 } else { 2 };
            assert_eq!(feed.polls.load(Ordering::SeqCst), expected_reads);
            assert!(!reader.can_recv_without_io());
        }
    }

    #[test]
    fn async_stdio_driven_receive_reports_only_codec_yields() {
        let cx = Cx::for_testing();
        let feed = Arc::new(Feed::default());
        let (mut reader, _writer) =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new())
                .into_split();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let yields = AtomicU64::new(0);
        let mut receiving = pin!(reader.recv_with_source_driven(&cx, &yields));
        feed.push(&[b'\n'; READ_TURN_CHUNKS]);
        assert!(poll(receiving.as_mut(), &waker).is_pending());
        assert_eq!(yields.load(Ordering::Relaxed), 1);
        assert!(wakes.0.load(Ordering::SeqCst) > 0);

        // Same future, this time parked on an empty reader. Neither an
        // earlier yield nor the incoming data wake can count as another.
        assert!(poll(receiving.as_mut(), &waker).is_pending());
        assert_eq!(yields.load(Ordering::Relaxed), 1);
        let frame = br#"{"jsonrpc":"2.0","id":2,"result":true}"#;
        feed.push(frame);
        feed.push(b"\n");
        assert!(matches!(
            poll(receiving.as_mut(), &waker),
            Poll::Ready(Ok(received)) if received.source() == frame
        ));
        assert_eq!(yields.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn async_stdio_ready_frame_survives_the_read_turn_boundary() {
        let cx = Cx::for_testing();
        let frame = br#"{"jsonrpc":"2.0","id":2,"result":true}"#;
        for complete in [true, false] {
            let feed = Arc::new(Feed::default());
            // A single read and all but the last blank consume the turn.
            // A complete suffix must be dispatched before a writer can run.
            feed.push(&[b'\n'; READ_TURN_CHUNKS]);
            feed.push(frame);
            if complete {
                feed.push(b"\n");
            }
            let (mut reader, _writer) =
                AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new())
                    .into_split();
            let first = {
                let mut receiving = pin!(reader.recv_with_source_async(&cx));
                poll(receiving.as_mut(), Waker::noop())
            };
            assert_eq!(feed.polls.load(Ordering::SeqCst), 1);
            if complete {
                assert!(matches!(first, Poll::Ready(Ok(received)) if received.source() == frame));
            } else {
                assert!(first.is_pending());
                assert!(!reader.can_recv_without_io());
                feed.push(b"\n");
                let received = ready(reader.recv_with_source_async(&cx)).unwrap();
                assert_eq!(received.source(), frame);
            }
        }
    }

    #[test]
    fn async_stdio_coalesced_frames_keep_the_unread_suffix_in_place() {
        let source = br#"{"jsonrpc":"2.0","id":1,"result":{"n":1e1}}"#;
        let mut batch = Vec::new();
        for _ in 0..32 {
            batch.extend_from_slice(b"\r\n");
            batch.extend_from_slice(source);
            batch.extend_from_slice(b"\r\n");
        }
        assert!(batch.len() < READ_CHUNK_SIZE);
        let transport = AsyncStdioTransport::from_io(batch.as_slice(), Vec::<u8>::new());
        let (mut reader, _writer) = transport.into_split();
        let cx = Cx::for_testing();

        for consumed in 1..=32 {
            let frame = ready(reader.recv_with_source_async(&cx)).unwrap();
            assert_eq!(frame.source(), source);
            // One shared read, with no move/reallocation of its unread tail.
            assert_eq!(reader.state.buffer.as_slice(), batch.as_slice());
            assert_eq!(reader.state.start, consumed * (source.len() + 4));
        }
        assert!(matches!(
            ready(reader.recv_async(&cx)),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn async_stdio_large_blank_line_releases_its_buffer_before_idle_wait() {
        let feed = Arc::new(Feed::default());
        let mut blank = vec![b' '; READ_CHUNK_SIZE * 4];
        blank.push(b'\n');
        feed.push(&blank);
        let mut transport = AsyncStdioTransport::from_io(FeedReader(feed), Vec::<u8>::new());
        let cx = Cx::for_testing();
        {
            let mut receive = pin!(transport.recv_async(&cx));
            assert!(poll(receive.as_mut(), Waker::noop()).is_pending());
        }
        assert!(transport.asynchronous.buffer.capacity() <= READ_CHUNK_SIZE);
    }

    #[test]
    fn async_stdio_compacts_partial_lines_before_applying_the_wire_limit() {
        let first = br#"{"jsonrpc":"2.0","id":1,"result":true}"#;
        let prefix = br#"{"jsonrpc":"2.0","id":2,"result":""#;
        let mut large = prefix.to_vec();
        large.resize(READ_CHUNK_SIZE + 17, b'x');
        large.extend_from_slice(b"\"}");
        let bytes = [first.as_slice(), b"\n", &large, b"\r\n", first, b"\n"].concat();
        let mut transport = AsyncStdioTransport::from_io(bytes.as_slice(), Vec::<u8>::new())
            .with_max_message_size(large.len())
            .unwrap();
        let cx = Cx::for_testing();
        for expected in [first.as_slice(), &large, first] {
            assert_eq!(
                ready(transport.recv_with_source_async(&cx))
                    .unwrap()
                    .source(),
                expected
            );
        }
    }

    #[test]
    fn async_stdio_preserves_source_crlf_coalesced_frames_and_final_eof() {
        let source = br#"{"jsonrpc":"2.0","id":1,"result":{"n":7e1,"z":-0.000e+2}}"#;
        let second = br#"{"jsonrpc":"2.0","method":"test/second","id":"two"}"#;
        let bytes = [b"\r\n".as_slice(), source, b"\r\n", second].concat();
        let transport = AsyncStdioTransport::from_io(bytes.as_slice(), Vec::<u8>::new());
        let (mut reader, mut writer) = transport.into_split();
        let cx = Cx::for_testing();
        assert_eq!(
            ready(reader.recv_with_source_async(&cx)).unwrap().source(),
            source
        );
        // The second frame is unterminated until a read observes EOF.
        assert!(!reader.can_recv_without_io());
        assert_eq!(
            ready(reader.recv_with_source_async(&cx)).unwrap().source(),
            second
        );
        assert!(reader.can_recv_without_io());
        assert!(matches!(
            ready(reader.recv_async(&cx)),
            Err(TransportError::Closed)
        ));
        assert!(reader.can_recv_without_io());
        // A clean inbound EOF permits the response writer to finish its work.
        ready(writer.send_async(&cx, &request(3))).unwrap();
        assert!(!writer.is_closed());
    }

    #[test]
    fn async_stdio_cancelled_idle_receive_wakes_and_retains_partial_input() {
        let feed = Arc::new(Feed::default());
        let source = br#"{"jsonrpc":"2.0","method":"test/resume","id":4}"#;
        feed.push(&source[..19]);
        let mut transport =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
        let cancelled = Cx::for_testing();
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        {
            let mut receive = pin!(transport.recv_async(&cancelled));
            assert!(poll(receive.as_mut(), &waker).is_pending());
            let before = count.0.load(Ordering::SeqCst);
            cancelled.set_cancel_requested(true);
            assert!(
                count.0.load(Ordering::SeqCst) > before,
                "cancellation wakes without peer I/O"
            );
            assert!(matches!(
                poll(receive.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert!(!transport.is_closed());
        feed.push(&[&source[19..], b"\n"].concat());
        assert_eq!(
            ready(transport.recv_with_source_async(&Cx::for_testing()))
                .unwrap()
                .source(),
            source
        );
    }

    #[test]
    fn async_stdio_dropped_receive_resumes_prefix_without_publishing_partial_frame() {
        let feed = Arc::new(Feed::default());
        let source = br#"{"jsonrpc":"2.0","method":"test/resume","id":4}"#;
        feed.push(&source[..19]);
        let mut transport =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
        let cx = Cx::for_testing();
        {
            let mut receive = pin!(transport.recv_async(&cx));
            assert!(poll(receive.as_mut(), Waker::noop()).is_pending());
        }
        feed.push(&[&source[19..], b"\n"].concat());
        assert_eq!(
            ready(transport.recv_with_source_async(&cx))
                .unwrap()
                .source(),
            source
        );
    }

    #[test]
    fn async_stdio_idle_requires_pending_read_without_buffered_input() {
        let feed = Arc::new(Feed::default());
        let transport =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
        let (mut receiver, _sender) = transport.into_split();
        let cx = Cx::for_testing();
        assert!(!receiver.last_read_was_idle());
        assert!(poll(pin!(receiver.recv_async(&cx)), Waker::noop()).is_pending());
        assert!(receiver.last_read_was_idle());

        let source = br#"{"jsonrpc":"2.0","method":"test/resume","id":4}"#;
        feed.push(&source[..19]);
        assert!(poll(pin!(receiver.recv_async(&cx)), Waker::noop()).is_pending());
        assert!(!receiver.last_read_was_idle());
        feed.push(&[&source[19..], b"\n"].concat());
        let frame = ready(receiver.recv_with_source_async(&cx)).unwrap();
        assert_eq!(frame.source(), source);
        assert!(!receiver.last_read_was_idle());

        // One successful read and these blank lines exactly exhaust a turn.
        // Even with zero unread bytes the next read has yet to be polled.
        feed.push(&[b'\n'; READ_TURN_CHUNKS - 1]);
        assert!(poll(pin!(receiver.recv_async(&cx)), Waker::noop()).is_pending());
        assert!(!receiver.last_read_was_idle());
        assert!(poll(pin!(receiver.recv_async(&cx)), Waker::noop()).is_pending());
        assert!(receiver.last_read_was_idle());
        receiver.close(&cx).unwrap();
        assert!(!receiver.last_read_was_idle());

        let (_, transport) = interrupting(Some(1), &[source.as_slice(), b"\n"].concat());
        let (mut receiver, _writer) = transport.into_split();
        assert!(poll(pin!(receiver.recv_async(&cx)), Waker::noop()).is_pending());
        assert!(!receiver.last_read_was_idle());
        let frame = ready(receiver.recv_with_source_async(&cx)).unwrap();
        assert_eq!(frame.source(), source);
    }

    #[test]
    fn async_stdio_checks_prefix_before_waiting() {
        let source = br#"{"jsonrpc":"2.0","method":"ping","id":1}"#;
        let cx = Cx::for_testing();
        // One blank fits in the first read. With more blanks the wire limit
        // forces a second read exactly at the cooperative turn boundary.
        let boundary = &[b'\n'; READ_TURN_CHUNKS - 2];
        for (blanks, extra, expected_polls) in [
            (b"\n".as_slice(), b'\r', 2),
            (b"\n", b' ', 1),
            (boundary, b'\r', 2),
            (boundary, b' ', 2),
        ] {
            let feed = Arc::new(Feed::default());
            feed.push(blanks);
            feed.push(source);
            feed.push(&[extra]);
            let transport =
                AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new())
                    .with_max_message_size(source.len())
                    .expect("valid document limit");
            let (mut reader, writer) = transport.into_split();
            let result = {
                let mut receive = pin!(reader.recv_with_source_async(&cx));
                poll(receive.as_mut(), Waker::noop())
            };
            assert_eq!(feed.polls.load(Ordering::SeqCst), expected_polls);
            if extra == b'\r' {
                assert!(result.is_pending());
                assert!(!reader.can_recv_without_io());
                feed.push(b"\n");
                let frame = ready(reader.recv_with_source_async(&cx)).expect("split CRLF");
                assert_eq!(frame.source(), source);
                assert!(!writer.is_closed());
            } else {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(TransportError::Codec(CodecError::MessageTooLarge(size))))
                        if size == source.len() + 1
                ));
                assert!(reader.is_closed());
                assert!(writer.is_closed());
            }
        }
    }

    #[test]
    fn async_stdio_counts_unpaired_cr_at_eof() {
        let wire = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1.20E+4}\r";
        let cx = Cx::for_testing();
        for limit in [wire.len(), wire.len() - 1] {
            let transport = AsyncStdioTransport::from_io(wire.as_slice(), Vec::<u8>::new())
                .with_max_message_size(limit)
                .expect("valid document limit");
            let (mut reader, writer) = transport.into_split();
            let result = ready(reader.recv_with_source_async(&cx));
            if limit == wire.len() {
                let frame = result.expect("exact EOF limit");
                assert_eq!(frame.source(), wire);
                assert_eq!(frame.raw_result(), Some("1.20E+4"));
                assert!(matches!(
                    ready(reader.recv_async(&cx)),
                    Err(TransportError::Closed)
                ));
                assert!(!writer.is_closed());
            } else {
                assert!(matches!(
                    result,
                    Err(TransportError::Codec(CodecError::MessageTooLarge(size)))
                        if size == wire.len()
                ));
                assert!(reader.is_closed());
                assert!(writer.is_closed());
            }
        }
    }

    #[test]
    fn async_stdio_frame_bound_accepts_exact_size_and_closes_on_one_extra_byte() {
        let source = br#"{"jsonrpc":"2.0","method":"test/bound","id":5}"#;
        let cx = Cx::for_testing();
        let outgoing = JsonRpcMessage::Request(JsonRpcRequest::new("test/bound", None, 6_i64));
        for extra in [false, true] {
            let wire = if extra {
                [source.as_slice(), b" \r\n"].concat()
            } else {
                [source.as_slice(), b"\r\n"].concat()
            };
            let transport = AsyncStdioTransport::from_io(wire.as_slice(), Vec::<u8>::new())
                .with_max_message_size(source.len())
                .unwrap();
            let (mut reader, mut writer) = transport.into_split();
            let result = ready(reader.recv_with_source_async(&cx));
            if extra {
                assert!(matches!(
                    result,
                    Err(TransportError::Codec(CodecError::MessageTooLarge(_)))
                ));
                assert!(matches!(
                    ready(writer.send_async(&cx, &outgoing)),
                    Err(TransportError::Closed)
                ));
            } else {
                assert_eq!(result.unwrap().source(), source);
                ready(writer.send_async(&cx, &outgoing)).unwrap();
            }
        }
    }

    #[test]
    fn async_stdio_malformed_frame_wakes_backpressured_writer_without_output() {
        let wire = b"{\"jsonrpc\":\"2.0\",\"method\":\"test\",\"id\":1,\"id\":2}\n";
        let output = Output::new(0);
        let (mut reader, mut writer) =
            AsyncStdioTransport::from_io(wire.as_slice(), TestWriter(Arc::clone(&output)))
                .into_split();
        let cx = Cx::for_testing();
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let message = request(7);
        {
            let mut sending = pin!(writer.send_async(&cx, &message));
            assert!(poll(sending.as_mut(), &waker).is_pending());
            assert!(matches!(
                ready(reader.recv_async(&cx)),
                Err(TransportError::Codec(_))
            ));
            assert!(count.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                poll(sending.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(output.bytes.lock().unwrap().is_empty());
        assert!(output.dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn async_stdio_server_request_error_retains_next_line_but_client_error_is_terminal() {
        let wire = b"{bad\n{\"jsonrpc\":\"2.0\",\"method\":\"test/next\",\"id\":91}\n";
        let cx = Cx::for_testing();
        for server_ingress in [true, false] {
            let (mut reader, mut writer) =
                AsyncStdioTransport::from_io(wire.as_slice(), Vec::<u8>::new()).into_split();
            let error = if server_ingress {
                ready(reader.recv_server_with_source_async(&cx)).unwrap_err()
            } else {
                ready(reader.recv_with_source_async(&cx)).unwrap_err()
            };
            assert!(matches!(error, TransportError::Codec(CodecError::Json(_))));
            if server_ingress {
                ready(writer.send_async(
                    &cx,
                    &JsonRpcMessage::Response(JsonRpcResponse::error(
                        None,
                        fastmcp_protocol::JsonRpcError {
                            code: (-32700).into(),
                            message: "Parse error".to_owned(),
                            data: None,
                        },
                    )),
                ))
                .unwrap();
                assert!(
                    matches!(ready(reader.recv_server_with_source_async(&cx)).unwrap().message(), JsonRpcMessage::Request(request) if request.id == Some(91_i64.into()))
                );
            } else {
                assert!(reader.is_closed());
                assert!(matches!(
                    ready(writer.send_async(&cx, &request(92))),
                    Err(TransportError::Closed)
                ));
            }
        }
    }

    #[test]
    fn async_stdio_server_invalid_response_remains_terminal() {
        let wire = b"{\"jsonrpc\":\"2.0\",\"id\":91,\"result\":{},\"error\":{\"code\":-32603,\"message\":\"bad\"}}\n";
        let cx = Cx::for_testing();
        let (mut reader, mut writer) =
            AsyncStdioTransport::from_io(wire.as_slice(), Vec::<u8>::new()).into_split();
        assert!(matches!(
            ready(reader.recv_server_with_source_async(&cx)),
            Err(TransportError::Codec(CodecError::InvalidMessage {
                kind: crate::InvalidMessageKind::Response,
                ..
            }))
        ));
        assert!(reader.is_closed());
        assert!(matches!(
            ready(writer.send_async(&cx, &request(92))),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn raw_source_line_break_refusal_preserves_async_writers() {
        const SOURCE: &str = r#"{"z":1.20e+4,"escaped\/key":"line\nquoted \u0022","a":-0}"#;
        let cx = Cx::for_testing();
        let valid = JsonRpcRequest::notification_with_raw_params(
            "notifications/source",
            SOURCE.to_owned(),
            SOURCE.len(),
        )
        .unwrap();
        let expected = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/source\",\"params\":{SOURCE}}}\n"
        )
        .into_bytes();
        for line_break in ["\n", "\r", "\r\n"] {
            let pretty = format!("{{{line_break}{}", &SOURCE[1..]);
            let rejected = JsonRpcRequest::notification_with_raw_params(
                "notifications/source",
                pretty.clone(),
                pretty.len(),
            )
            .unwrap();
            let output = Output::new(usize::MAX);
            let mut transport =
                AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
            assert!(matches!(
                ready(transport.send_async(&cx, &JsonRpcMessage::Request(rejected.clone()))),
                Err(TransportError::Codec(CodecError::Json(_)))
            ));
            assert!(output.bytes.lock().unwrap().is_empty());
            assert!(!transport.is_closed());
            assert!(!output.dropped.load(Ordering::SeqCst));
            ready(transport.send_async(&cx, &JsonRpcMessage::Request(valid.clone()))).unwrap();
            assert_eq!(*output.bytes.lock().unwrap(), expected);
            assert!(!transport.is_closed());

            let output = Output::new(usize::MAX);
            let (reader, mut writer) =
                AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)))
                    .into_split();
            assert!(matches!(
                ready(writer.send_async(&cx, &JsonRpcMessage::Request(rejected))),
                Err(TransportError::Codec(CodecError::Json(_)))
            ));
            assert!(output.bytes.lock().unwrap().is_empty());
            assert!(!writer.is_closed());
            assert!(!reader.is_closed());
            assert!(!output.dropped.load(Ordering::SeqCst));
            ready(writer.send_async(&cx, &JsonRpcMessage::Request(valid.clone()))).unwrap();
            assert_eq!(*output.bytes.lock().unwrap(), expected);
            assert!(!writer.is_closed());
            assert!(!reader.is_closed());
        }
    }

    #[test]
    fn async_stdio_dropped_send_before_commit_keeps_writer_reusable() {
        let output = Output::new(0);
        let mut transport = AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
        let cx = Cx::for_testing();
        let message = request(8);
        {
            let mut sending = pin!(transport.send_async(&cx, &message));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
        }
        assert!(!transport.is_closed());
        assert!(output.bytes.lock().unwrap().is_empty());
        output.allowance.store(usize::MAX, Ordering::SeqCst);
        ready(transport.send_async(&cx, &request(9))).unwrap();
        let bytes = output.bytes.lock().unwrap();
        assert_eq!(newline_count(&bytes), 1);
        assert!(std::str::from_utf8(&bytes).unwrap().contains("\"id\":9"));
    }

    #[test]
    fn async_stdio_partial_send_drop_closes_writer_and_wakes_silent_ingress() {
        let output = Output::new(5);
        let feed = Arc::new(Feed::default());
        let (mut reader, mut writer) =
            AsyncStdioTransport::from_io(FeedReader(feed), TestWriter(Arc::clone(&output)))
                .into_split();
        let cx = Cx::for_testing();
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut receiving = pin!(reader.recv_async(&cx));
        assert!(poll(receiving.as_mut(), &waker).is_pending());
        let message = request(10);
        {
            let mut sending = pin!(writer.send_async(&cx, &message));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
            assert_eq!(output.bytes.lock().unwrap().len(), 5);
        }
        assert!(writer.is_closed());
        assert!(output.dropped.load(Ordering::SeqCst));
        assert!(count.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            poll(receiving.as_mut(), &waker),
            Poll::Ready(Err(TransportError::Closed))
        ));
        assert!(matches!(
            ready(writer.send_async(&cx, &request(11))),
            Err(TransportError::Closed)
        ));
        assert_eq!(output.bytes.lock().unwrap().len(), 5);
    }

    #[test]
    fn async_stdio_cancel_before_and_after_first_byte_has_distinct_commit_outcomes() {
        for allowance in [0, 5] {
            let output = Output::new(allowance);
            let mut transport =
                AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
            let cancelled = Cx::for_testing();
            let message = request(12);
            {
                let mut sending = pin!(transport.send_async(&cancelled, &message));
                assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
                // Finish the cooperative yield and park on the same blocked
                // writer before changing only the caller cancellation state.
                assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
                cancelled.set_cancel_requested(true);
                assert!(matches!(
                    poll(sending.as_mut(), Waker::noop()),
                    Poll::Ready(Err(TransportError::Cancelled))
                ));
            }
            assert_eq!(transport.is_closed(), allowance != 0);
            assert_eq!(output.dropped.load(Ordering::SeqCst), allowance != 0);
            assert_eq!(output.bytes.lock().unwrap().len(), allowance);
        }
    }

    #[test]
    fn async_stdio_write_observers_distinguish_prefix_delimiter_and_flush() {
        let cx = Cx::for_testing();
        let document = JsonRpcRequest::new("test/async-stdio", None, 14);
        let line = Codec::new().encode_ndjson_request(&document).unwrap();
        let message = JsonRpcMessage::Request(document);
        for split in [false, true] {
            let output = Output::new(0);
            output.flush_ready.store(false, Ordering::SeqCst);
            let transport = AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
            let (_reader, mut writer) = transport.into_split();
            let observed = Mutex::new(Vec::new());
            let mut sending = pin!(writer.send_async_with_write_observers(
                &cx,
                &message,
                || observed.lock().unwrap().push("first"),
                || observed.lock().unwrap().push("line"),
            ));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
            assert!(observed.lock().unwrap().is_empty());
            if split {
                for allowed in [1, 2, line.len() - 1] {
                    output.allowance.store(allowed, Ordering::SeqCst);
                    assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
                    assert_eq!(*output.bytes.lock().unwrap(), line[..allowed]);
                    assert_eq!(*observed.lock().unwrap(), ["first"]);
                }
            }
            output.allowance.store(line.len(), Ordering::SeqCst);
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
            assert_eq!(*output.bytes.lock().unwrap(), line);
            assert_eq!(*observed.lock().unwrap(), ["first", "line"]);
            output.flush_ready.store(true, Ordering::SeqCst);
            ready(sending.as_mut()).unwrap();
            assert_eq!(*observed.lock().unwrap(), ["first", "line"]);
        }
    }

    #[test]
    fn async_stdio_frame_observer_fires_once_between_delimiter_and_flush() {
        let output = Output::new(0);
        output.flush_ready.store(false, Ordering::SeqCst);
        let (_reader, mut writer) =
            AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output))).into_split();
        let cx = Cx::for_testing();
        let document = JsonRpcRequest::new("test/async-stdio", None, 13);
        let line = Codec::new().encode_ndjson_request(&document).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let message = JsonRpcMessage::Request(document);
        let calls = AtomicUsize::new(0);
        let mut sending = pin!(writer.send_async_with_frame_observer(&cx, &message, || {
            calls.fetch_add(1, Ordering::SeqCst);
        }));
        for allowed in [0, line.len() - 1, line.len()] {
            output.allowance.store(allowed, Ordering::SeqCst);
            // Poll again after a short-write yield or a stalled flush.
            for _ in 0..2 {
                assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
                assert_eq!(*output.bytes.lock().unwrap(), line[..allowed]);
                let expected = usize::from(allowed == line.len());
                assert_eq!(calls.load(Ordering::SeqCst), expected);
            }
        }
        output.flush_ready.store(true, Ordering::SeqCst);
        ready(sending.as_mut()).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*output.bytes.lock().unwrap(), line);
    }

    #[test]
    fn async_stdio_unfinished_flush_drop_is_terminal_after_whole_frame_acceptance() {
        let output = Output::new(usize::MAX);
        output.flush_ready.store(false, Ordering::SeqCst);
        let mut transport = AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
        let cx = Cx::for_testing();
        let message = request(13);
        {
            let mut sending = pin!(transport.send_async(&cx, &message));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
        }
        assert!(transport.is_closed());
        assert!(output.dropped.load(Ordering::SeqCst));
        assert_eq!(output.bytes.lock().unwrap().last(), Some(&b'\n'));
    }

    #[test]
    fn async_stdio_successful_flush_wins_over_simultaneous_cancellation() {
        let cx = Cx::for_testing();
        let mut output = Output::new(usize::MAX);
        Arc::get_mut(&mut output).unwrap().cancel_on_flush = Some(cx.clone());
        let mut transport = AsyncStdioTransport::from_io(&b""[..], TestWriter(Arc::clone(&output)));
        ready(transport.send_async(&cx, &request(14))).unwrap();
        assert!(cx.is_cancel_requested());
        assert!(!transport.is_closed());
        assert_eq!(newline_count(&output.bytes.lock().unwrap()), 1);
    }

    #[test]
    fn async_stdio_masked_cancel_preserves_pending_read_then_unmask_refuses() {
        let feed = Arc::new(Feed::default());
        let mut transport =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
        let cx = Cx::for_testing();
        cx.set_cancel_requested(true);
        {
            let mut receiving = pin!(transport.recv_async(&cx));
            cx.masked(|| assert!(poll(receiving.as_mut(), Waker::noop()).is_pending()));
            assert!(matches!(
                poll(receiving.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert!(!transport.is_closed());
        feed.push(b"{\"jsonrpc\":\"2.0\",\"method\":\"test/mask\",\"id\":15}\n");
        ready(transport.recv_async(&Cx::for_testing())).unwrap();
    }

    #[test]
    fn async_stdio_cancelled_close_preserves_handles_then_live_close_wakes_reader() {
        let output = Output::new(usize::MAX);
        let feed = Arc::new(Feed::default());
        let (mut reader, mut writer) =
            AsyncStdioTransport::from_io(FeedReader(feed), TestWriter(Arc::clone(&output)))
                .into_split();
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            ready(writer.close_async(&cancelled)),
            Err(TransportError::Cancelled)
        ));
        assert!(!writer.is_closed());
        assert!(!output.dropped.load(Ordering::SeqCst));
        let cx = Cx::for_testing();
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut receiving = pin!(reader.recv_async(&cx));
        assert!(poll(receiving.as_mut(), &waker).is_pending());
        ready(writer.close_async(&cx)).unwrap();
        assert!(output.dropped.load(Ordering::SeqCst));
        assert!(count.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            poll(receiving.as_mut(), &waker),
            Poll::Ready(Err(TransportError::Closed))
        ));
    }

    #[test]
    fn async_stdio_native_tcp_split_serves_interleaved_messages_on_caller_runtime() {
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        runtime.block_on(async {
            let cx = Cx::current().expect("application runtime supplies Cx");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut peer = cx.spawn(move |peer_cx| async move {
                let (socket, _) = listener.accept().await.unwrap();
                let (input, output) = socket.into_split();
                let (mut reader, mut writer) = AsyncStdioTransport::from_io(input, output).into_split();
                for id in [21, 22] {
                    assert!(matches!(reader.recv_async(&peer_cx).await.unwrap(), JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(id))));
                }
                for id in [22, 21] {
                    writer.send_async(&peer_cx, &JsonRpcMessage::Response(JsonRpcResponse::success(RequestId::Number(id), serde_json::json!({"echo":id})))).await.unwrap();
                }
                writer.close_async(&peer_cx).await.unwrap();
            }).unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let (input, output) = socket.into_split();
            let (mut reader, mut writer) = AsyncStdioTransport::from_io(input, output).into_split();
            // The reader is parked independently before either outbound request.
            let mut receive = cx.spawn(move |read_cx| async move {
                let mut ids = Vec::new();
                for _ in 0..2 {
                    match reader.recv_async(&read_cx).await.unwrap() {
                        JsonRpcMessage::Response(response) => ids.push(response.id),
                        JsonRpcMessage::Request(_) => panic!("expected a peer response"),
                    }
                }
                ids
            }).unwrap();
            asupersync::runtime::yield_now().await;
            writer.send_async(&cx, &request(21)).await.unwrap();
            writer.send_async(&cx, &request(22)).await.unwrap();
            assert_eq!(receive.join(&cx).await.unwrap(), vec![Some(RequestId::Number(22)), Some(RequestId::Number(21))]);
            peer.join(&cx).await.unwrap();
        });
    }

    #[test]
    fn async_stdio_native_tcp_silent_receive_cancellation_preserves_sibling_egress() {
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut accepting = cx.spawn(move |_peer_cx| async move { listener.accept().await.unwrap().0 }).unwrap();
            let local = TcpStream::connect(address).await.unwrap();
            let remote = accepting.join(&cx).await.unwrap();
            let (remote_input, remote_output) = remote.into_split();
            let mut peer = AsyncStdioTransport::from_io(remote_input, remote_output);
            let (input, output) = local.into_split();
            let started = Arc::new(AtomicBool::new(false));
            let (mut reader, mut writer) = AsyncStdioTransport::from_io(
                ReadStarted { reader: input, started: Arc::clone(&started) }, output,
            ).into_split();
            let mut receiving = cx.spawn(move |read_cx| async move {
                let result = reader.recv_async(&read_cx).await;
                (reader, result)
            }).unwrap();
            for _ in 0..128 {
                if started.load(Ordering::SeqCst) { break; }
                asupersync::runtime::yield_now().await;
            }
            assert!(started.load(Ordering::SeqCst), "native read must actually be parked");
            assert!(!receiving.is_finished(), "silent peer supplies no frame");
            receiving.abort();
            let (mut reader, result) = receiving.join(&cx).await.unwrap();
            assert!(matches!(result, Err(TransportError::Cancelled)));
            assert!(!reader.is_closed());
            writer.send_async(&cx, &request(31)).await.unwrap();
            assert!(matches!(peer.recv_async(&cx).await.unwrap(), JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(31))));
            peer.send_async(&cx, &request(32)).await.unwrap();
            assert!(matches!(reader.recv_async(&cx).await.unwrap(), JsonRpcMessage::Request(request) if request.id == Some(RequestId::Number(32))));
            writer.close_async(&cx).await.unwrap();
        });
    }

    #[test]
    fn async_stdio_caller_deadline_wakes_silent_read_without_discarding_prefix() {
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let live = runtime.request_cx_with_budget(asupersync::Budget::new());
        let feed = Arc::new(Feed::default());
        let source = br#"{"jsonrpc":"2.0","method":"test/deadline","id":33}"#;
        feed.push(&source[..20]);
        let mut transport =
            AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
        runtime.block_on(async {
            let deadline = live.now().saturating_add_nanos(100_000_000);
            let limited =
                runtime.request_cx_with_budget(asupersync::Budget::new().with_deadline(deadline));
            assert!(matches!(
                transport.recv_async(&limited).await,
                Err(TransportError::Timeout)
            ));
            assert!(
                feed.polls.load(Ordering::SeqCst) > 0,
                "deadline must expire after ingress actually starts"
            );
            assert!(!transport.is_closed());
            feed.push(&[&source[20..], b"\n"].concat());
            assert_eq!(
                transport
                    .recv_with_source_async(&live)
                    .await
                    .unwrap()
                    .source(),
                source
            );
        });
    }

    mod timer_authority {
        use super::*;
        use asupersync::time::{TimerDriverHandle, VirtualClock};
        use asupersync::{Budget, Time};
        use std::time::Duration;

        #[derive(Clone, Copy, Debug)]
        enum Stage {
            Read,
            Write,
            Flush,
            Shutdown,
        }

        const STAGES: [Stage; 4] = [Stage::Read, Stage::Write, Stage::Flush, Stage::Shutdown];

        fn with_deadline(test: impl FnOnce(&Cx, &Arc<VirtualClock>, &TimerDriverHandle)) {
            let clock = Arc::new(VirtualClock::new());
            let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
            let runtime = RuntimeBuilder::current_thread()
                .blocking_threads(0, 0)
                .with_timer_driver(timer.clone())
                .build()
                .unwrap();
            let cx = runtime.request_cx_with_budget(
                Budget::INFINITE.with_deadline(Time::from_nanos(10_000_000)),
            );
            // An unloaned current-thread runtime drives its worker, timers
            // included, on a background thread. Run the hand-driven clock as
            // the root poll so only the test fires the virtual timers it
            // inspects, without the root ambient context `block_on` installs.
            runtime.block_on(async {
                let _ambient = Cx::set_current(None);
                test(&cx, &clock, &timer);
            });
            assert_eq!(timer.pending_count(), 0);
            drop(cx);
            assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        }

        fn scoped<T>(cx: &Cx, mask: CapMask, operation: impl FnOnce() -> T) -> T {
            let _caller = Cx::set_current(Some(cx.clone()));
            let _restriction = Cx::push_restriction(mask);
            operation()
        }

        fn no_time() -> CapMask {
            CapSet::<true, false, true, true, true>::MASK
        }

        fn denied(result: Result<(), TransportError>) {
            assert!(matches!(
                result,
                Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
            ));
        }

        async fn perform(
            transport: &mut AsyncStdioTransport<FeedReader, TestWriter>,
            cx: &Cx,
            stage: Stage,
            message: &JsonRpcMessage,
        ) -> Result<(), TransportError> {
            match stage {
                Stage::Read => {
                    let received = transport.recv_async(cx).await?;
                    assert_eq!(
                        serde_json::to_value(received).unwrap(),
                        serde_json::to_value(message).unwrap()
                    );
                    Ok(())
                }
                Stage::Write | Stage::Flush => transport.send_async(cx, message).await,
                Stage::Shutdown => transport.close_async(cx).await,
            }
        }

        fn blocked_output(stage: Stage, allowance: usize) -> Arc<Output> {
            let output = Output::new(if matches!(stage, Stage::Write) {
                allowance
            } else {
                usize::MAX
            });
            if matches!(stage, Stage::Flush | Stage::Shutdown) {
                output.flush_ready.store(false, Ordering::SeqCst);
            }
            output
        }

        #[test]
        fn pending_stdio_stages_require_caller_and_host_time_authority() {
            // The same I/O remains pending; only the effective time authority
            // differs between the positive and the two refusal cases.
            for (held_denial, host_denial) in [(false, false), (true, false), (false, true)] {
                for stage in STAGES {
                    with_deadline(|cx, _clock, timer| {
                        let caller = if held_denial {
                            scoped(cx, no_time(), || Cx::current().unwrap())
                        } else {
                            cx.clone()
                        };
                        let mask = if host_denial {
                            no_time()
                        } else {
                            CapMask::all()
                        };
                        let feed = Arc::new(Feed::default());
                        let output = blocked_output(stage, 0);
                        let mut transport = AsyncStdioTransport::from_io(
                            FeedReader(Arc::clone(&feed)),
                            TestWriter(Arc::clone(&output)),
                        );
                        let message = request(97);
                        let wire = Codec::new()
                            .encode_request(match &message {
                                JsonRpcMessage::Request(request) => request,
                                JsonRpcMessage::Response(_) => unreachable!(),
                            })
                            .unwrap();
                        let refused = held_denial || host_denial;
                        {
                            let mut operation =
                                pin!(perform(&mut transport, &caller, stage, &message));
                            let first =
                                scoped(cx, mask, || poll(operation.as_mut(), Waker::noop()));
                            if refused {
                                let Poll::Ready(result) = first else {
                                    panic!(
                                        "{stage:?} must refuse instead of starting an ambient timer"
                                    );
                                };
                                denied(result);
                            } else {
                                assert!(first.is_pending(), "{stage:?} must actually wait");
                                assert!(timer.pending_count() > 0);
                                match stage {
                                    Stage::Read => feed.push(&wire),
                                    Stage::Write => {
                                        output.allowance.store(usize::MAX, Ordering::SeqCst);
                                    }
                                    Stage::Flush | Stage::Shutdown => {
                                        output.flush_ready.store(true, Ordering::SeqCst);
                                    }
                                }
                                assert!(matches!(
                                    scoped(cx, mask, || poll(operation.as_mut(), Waker::noop())),
                                    Poll::Ready(Ok(()))
                                ));
                            }
                            assert_eq!(timer.pending_count(), 0, "completion retires the timer");
                        }
                        let expected = if matches!(stage, Stage::Flush)
                            || (!refused && matches!(stage, Stage::Write))
                        {
                            wire.as_slice()
                        } else {
                            &[]
                        };
                        assert_eq!(output.bytes.lock().unwrap().as_slice(), expected);
                        assert_eq!(
                            transport.is_closed(),
                            refused || matches!(stage, Stage::Shutdown)
                        );
                    });
                }
            }
        }

        fn driverless_caller() -> Cx {
            let cx = Cx::for_testing_with_budget(
                Budget::INFINITE.with_deadline(Time::from_nanos(u64::MAX)),
            );
            assert!(cx.timer_driver().is_none());
            cx
        }

        #[test]
        fn pending_read_expiry_precedes_timer_refusal_and_preserves_prefix() {
            let source = br#"{"jsonrpc":"2.0","method":"test/expiry","id":103}"#;
            for mask in [CapMask::all(), no_time()] {
                for expire in [false, true] {
                    let caller = driverless_caller();
                    let feed = Arc::new(Feed {
                        expire_on_idle: expire.then(|| caller.clone()),
                        ..Feed::default()
                    });
                    feed.push(&source[..17]);
                    let mut transport = AsyncStdioTransport::from_io(
                        FeedReader(Arc::clone(&feed)),
                        Vec::<u8>::new(),
                    );
                    let result = scoped(&caller, mask, || {
                        let mut read = pin!(transport.recv_async(&caller));
                        poll(read.as_mut(), Waker::noop())
                    });
                    assert_eq!(feed.polls.load(Ordering::SeqCst), 2);
                    if !expire {
                        let expected = if mask == no_time() {
                            io::ErrorKind::PermissionDenied
                        } else {
                            io::ErrorKind::Unsupported
                        };
                        assert!(matches!(
                            result,
                            Poll::Ready(Err(TransportError::Io(error))) if error.kind() == expected
                        ));
                        assert!(transport.is_closed());
                        continue;
                    }
                    assert!(matches!(result, Poll::Ready(Err(TransportError::Timeout))));
                    assert!(!transport.is_closed());
                    feed.push(&source[17..]);
                    feed.push(b"\n");
                    let live = Cx::for_testing();
                    let frame = ready(transport.recv_with_source_async(&live)).unwrap();
                    assert_eq!(frame.source(), source);
                }
            }
        }

        #[test]
        fn pending_writer_cancellation_precedes_timer_refusal_at_each_stage() {
            let request = JsonRpcRequest::new("test/stop", None, 104);
            let wire = Codec::new().encode_ndjson_request(&request).unwrap();
            let message = JsonRpcMessage::Request(request);
            for (stage, accepted) in [
                (Stage::Write, 0),
                (Stage::Write, 5),
                (Stage::Flush, wire.len()),
                (Stage::Shutdown, 0),
            ] {
                for mask in [CapMask::all(), no_time()] {
                    let caller = driverless_caller();
                    let mut output = blocked_output(stage, accepted);
                    Arc::get_mut(&mut output).unwrap().cancel_on_pending = Some(caller.clone());
                    let mut transport = AsyncStdioTransport::from_io(
                        FeedReader(Arc::new(Feed::default())),
                        TestWriter(Arc::clone(&output)),
                    );
                    let result = scoped(&caller, mask, || {
                        let mut operation = pin!(perform(&mut transport, &caller, stage, &message));
                        if matches!(stage, Stage::Write) && accepted != 0 {
                            // A short write yields once before trying the suffix.
                            assert!(poll(operation.as_mut(), Waker::noop()).is_pending());
                        }
                        poll(operation.as_mut(), Waker::noop())
                    });
                    assert!(matches!(result, Poll::Ready(Err(TransportError::Cancelled))));
                    let before = output.bytes.lock().unwrap().clone();
                    assert_eq!(before, &wire[..accepted]);
                    let reusable = matches!(stage, Stage::Write) && accepted == 0;
                    assert_eq!(transport.is_closed(), !reusable);
                    assert_eq!(output.dropped.load(Ordering::SeqCst), !reusable);
                    output.allowance.store(usize::MAX, Ordering::SeqCst);
                    let retry = ready(transport.send_async(&Cx::for_testing(), &message));
                    let after = output.bytes.lock().unwrap().clone();
                    if reusable {
                        retry.unwrap();
                        assert_eq!(after, wire);
                    } else {
                        assert!(matches!(retry, Err(TransportError::Closed)));
                        assert_eq!(after, before);
                    }
                }
            }
        }

        #[test]
        fn ready_stdio_needs_neither_unused_time_authority_nor_a_timer_driver() {
            with_deadline(|cx, _clock, timer| {
                let restricted = scoped(cx, no_time(), || Cx::current().unwrap());
                let driverless = driverless_caller();
                for caller in [cx, &restricted, &driverless] {
                    let source = br#"{"jsonrpc":"2.0","method":"test/ready","id":98}"#;
                    let wire = [source.as_slice(), b"\n"].concat();
                    let output = Output::new(usize::MAX);
                    let mut transport = AsyncStdioTransport::from_io(
                        wire.as_slice(),
                        TestWriter(Arc::clone(&output)),
                    );
                    scoped(cx, no_time(), || {
                        assert_eq!(
                            ready(transport.recv_with_source_async(caller))
                                .unwrap()
                                .source(),
                            source
                        );
                        ready(transport.send_async(caller, &request(99))).unwrap();
                        ready(transport.close_async(caller)).unwrap();
                        assert!(!Cx::current().unwrap().capabilities().time);
                    });
                    assert_eq!(newline_count(&output.bytes.lock().unwrap()), 1);
                    assert!(output.dropped.load(Ordering::SeqCst));
                    assert_eq!(timer.pending_count(), 0);
                }
                let mut blocked = AsyncStdioTransport::from_io(
                    FeedReader(Arc::new(Feed::default())),
                    Vec::<u8>::new(),
                );
                scoped(cx, CapMask::all(), || {
                    assert!(matches!(
                        ready(blocked.recv_async(&driverless)),
                        Err(TransportError::Io(error))
                            if error.kind() == io::ErrorKind::Unsupported
                    ));
                });
                assert!(blocked.is_closed());
                assert_eq!(timer.pending_count(), 0);
            });
        }

        #[test]
        fn resumed_stdio_time_denial_retires_observers_and_fences_partial_writes() {
            for stage in STAGES {
                with_deadline(|cx, clock, timer| {
                    let feed = Arc::new(Feed::default());
                    let output = blocked_output(stage, 5);
                    let mut transport = AsyncStdioTransport::from_io(
                        FeedReader(feed),
                        TestWriter(Arc::clone(&output)),
                    );
                    let message = request(100);
                    let wakes = Arc::new(WakeCount::default());
                    let waker = Waker::from(Arc::clone(&wakes));
                    {
                        let mut operation = pin!(perform(&mut transport, cx, stage, &message));
                        // A short write first yields after its accepted prefix;
                        // proceed to its pending wait before narrowing authority.
                        for _ in 0..4 {
                            assert!(
                                scoped(cx, CapMask::all(), || poll(operation.as_mut(), &waker))
                                    .is_pending()
                            );
                            if timer.pending_count() > 0 {
                                break;
                            }
                        }
                        assert!(
                            timer.pending_count() > 0,
                            "{stage:?} registered its real timer"
                        );
                        let Poll::Ready(result) =
                            scoped(cx, no_time(), || poll(operation.as_mut(), &waker))
                        else {
                            panic!("a retained timer cannot bypass the narrower {stage:?} scope");
                        };
                        denied(result);
                        assert_eq!(timer.pending_count(), 0);
                        let before = wakes.0.load(Ordering::SeqCst);
                        clock.advance(10_000_000);
                        assert_eq!(timer.process_timers(), 0);
                        cx.set_cancel_requested(true);
                        assert_eq!(
                            wakes.0.load(Ordering::SeqCst),
                            before,
                            "completed I/O retains no cancellation observer"
                        );
                    }
                    assert!(transport.is_closed());
                    if matches!(stage, Stage::Write) {
                        assert_eq!(output.bytes.lock().unwrap().len(), 5);
                        output.allowance.store(usize::MAX, Ordering::SeqCst);
                        assert!(matches!(
                            ready(transport.send_async(&Cx::for_testing(), &request(101))),
                            Err(TransportError::Closed)
                        ));
                        assert_eq!(
                            output.bytes.lock().unwrap().len(),
                            5,
                            "no frame may follow an abandoned prefix"
                        );
                    }
                });
            }
        }

        #[test]
        fn masked_stdio_deadline_retires_timer_then_unmask_preserves_input_prefix() {
            with_deadline(|cx, clock, timer| {
                let feed = Arc::new(Feed::default());
                let source = br#"{"jsonrpc":"2.0","method":"test/masked-deadline","id":102}"#;
                feed.push(&source[..20]);
                let mut transport =
                    AsyncStdioTransport::from_io(FeedReader(Arc::clone(&feed)), Vec::<u8>::new());
                {
                    let mut receiving = pin!(transport.recv_async(cx));
                    scoped(cx, CapMask::all(), || {
                        cx.masked(|| {
                            assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
                        });
                        assert!(timer.pending_count() > 0);
                        clock.advance(10_000_000);
                        assert_eq!(timer.process_timers(), 1);
                        for _ in 0..2 {
                            cx.masked(|| {
                                assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
                            });
                            assert_eq!(
                                timer.pending_count(),
                                0,
                                "masked expiry never rearms a completed timer"
                            );
                        }
                        assert!(matches!(
                            poll(receiving.as_mut(), Waker::noop()),
                            Poll::Ready(Err(TransportError::Timeout))
                        ));
                    });
                }
                assert!(!transport.is_closed());
                feed.push(&[&source[20..], b"\n"].concat());
                assert_eq!(
                    ready(transport.recv_with_source_async(&Cx::for_testing()))
                        .unwrap()
                        .source(),
                    source
                );
            });
        }
    }

    /// Reports a cooperative stop for a bounded or unbounded number of polls.
    ///
    /// `remaining: None` never stops interrupting, which is the shape of a
    /// source whose own `Cx` is cancelled or past its deadline while the
    /// context serving the transport stays live (#84).
    struct Interrupting {
        remaining: Mutex<Option<u32>>,
        polls: AtomicUsize,
        rest: Mutex<VecDeque<u8>>,
    }

    struct InterruptingReader(Arc<Interrupting>);

    impl AsyncRead for InterruptingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0.polls.fetch_add(1, Ordering::SeqCst);
            {
                let mut remaining = self.0.remaining.lock().unwrap();
                match remaining.as_mut() {
                    Some(0) => {}
                    Some(count) => {
                        *count -= 1;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "test source cooperative stop",
                        )));
                    }
                    None => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "test source cooperative stop",
                        )));
                    }
                }
            }
            let mut bytes = self.0.rest.lock().unwrap();
            while output.remaining() > 0 {
                let Some(byte) = bytes.pop_front() else {
                    break;
                };
                output.put_slice(&[byte]);
            }
            Poll::Ready(Ok(()))
        }
    }

    fn interrupting(
        remaining: Option<u32>,
        rest: &[u8],
    ) -> (
        Arc<Interrupting>,
        AsyncStdioTransport<InterruptingReader, Vec<u8>>,
    ) {
        let inner = Arc::new(Interrupting {
            remaining: Mutex::new(remaining),
            polls: AtomicUsize::new(0),
            rest: Mutex::new(rest.iter().copied().collect()),
        });
        let transport =
            AsyncStdioTransport::from_io(InterruptingReader(Arc::clone(&inner)), Vec::<u8>::new());
        (inner, transport)
    }

    /// Drives one receive to completion, failing instead of spinning forever.
    ///
    /// The ceiling is far above `INTERRUPTED_RETRY_LIMIT`, so a regression that
    /// restored the unbounded retry fails this assertion rather than hanging
    /// the whole test binary.
    fn drive_receive<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        transport: &mut AsyncStdioTransport<R, W>,
        cx: &Cx,
        waker: &Waker,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        let mut receive = pin!(transport.recv_with_source_async(cx));
        for _ in 0..4096 {
            if let Poll::Ready(result) = poll(receive.as_mut(), waker) {
                return result;
            }
        }
        panic!("a bounded cooperative stop must settle, not spin");
    }

    #[test]
    fn async_stdio_retries_a_bounded_cooperative_stop_and_still_delivers_the_frame() {
        let source = br#"{"jsonrpc":"2.0","method":"test/async-stdio","id":7}"#;
        let wire = [&source[..], b"\n"].concat();
        // Exactly at the bound: the last retry is still allowed.
        let (inner, mut transport) = interrupting(Some(INTERRUPTED_RETRY_LIMIT), &wire);
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let frame = drive_receive(&mut transport, &Cx::for_testing(), &waker)
            .expect("a bounded cooperative stop is retried, not fatal");
        assert_eq!(frame.source(), source);
        assert_eq!(
            inner.polls.load(Ordering::SeqCst),
            usize::try_from(INTERRUPTED_RETRY_LIMIT).unwrap() + 1,
            "each interruption is retried once and the next poll delivers"
        );
        assert!(!transport.is_closed());
    }

    #[test]
    fn async_stdio_read_retry_limit_survives_dropped_receives_and_split() {
        let cx = Cx::for_testing();
        let source = br#"{"jsonrpc":"2.0","method":"test/retry","id":5}"#;
        let wire = [source.as_slice(), b"\n"].concat();
        for excess in [false, true] {
            let count = INTERRUPTED_RETRY_LIMIT + u32::from(excess);
            let (inner, mut transport) = interrupting(Some(count), &wire);
            let half = INTERRUPTED_RETRY_LIMIT / 2;
            for _ in 0..half {
                let mut read = pin!(transport.recv_async(&cx));
                assert!(poll(read.as_mut(), Waker::noop()).is_pending());
            }
            let (mut reader, mut writer) = transport.into_split();
            // Successful egress must not refresh the silent reader's budget.
            ready(writer.send_async(&cx, &request(4))).unwrap();
            let yields = AtomicU64::new(0);
            for _ in half..INTERRUPTED_RETRY_LIMIT {
                let mut read = pin!(reader.recv_with_source_driven(&cx, &yields));
                assert!(poll(read.as_mut(), Waker::noop()).is_pending());
            }
            let result = ready(reader.recv_with_source_driven(&cx, &yields));
            assert_eq!(
                yields.load(Ordering::Relaxed),
                u64::from(INTERRUPTED_RETRY_LIMIT - half)
            );
            if excess {
                assert!(matches!(
                    result,
                    Err(TransportError::Io(error))
                        if error.kind() == io::ErrorKind::ConnectionAborted
                ));
                assert!(reader.is_closed() && writer.is_closed());
                assert!(inner.rest.lock().unwrap().iter().eq(&wire));
            } else {
                assert_eq!(result.unwrap().source(), source);
                *inner.remaining.lock().unwrap() = Some(INTERRUPTED_RETRY_LIMIT);
                inner.rest.lock().unwrap().extend(&wire);
                let next = ready(reader.recv_with_source_async(&cx)).unwrap();
                assert_eq!(next.source(), source);
                assert!(!reader.is_closed());
            }
        }
    }

    #[test]
    fn async_stdio_write_retry_limit_survives_unwritten_drop_and_split() {
        let cx = Cx::for_testing();
        let message = request(8);
        let wire = b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":true}\n";
        for excess in [false, true] {
            let output = Output::new(usize::MAX);
            let mut transport =
                AsyncStdioTransport::from_io(wire.as_slice(), TestWriter(Arc::clone(&output)));
            let half = INTERRUPTED_RETRY_LIMIT / 2;
            for _ in 0..half {
                output.interrupt_write.store(true, Ordering::SeqCst);
                let mut write = pin!(transport.send_async(&cx, &message));
                assert!(poll(write.as_mut(), Waker::noop()).is_pending());
            }
            let (mut reader, mut writer) = transport.into_split();
            ready(reader.recv_async(&cx)).unwrap();
            let yields = AtomicU64::new(0);
            let mut published = false;
            let mut complete = false;
            for _ in half..INTERRUPTED_RETRY_LIMIT {
                output.interrupt_write.store(true, Ordering::SeqCst);
                let mut write = pin!(writer.send_driven(
                    &cx,
                    &message,
                    &yields,
                    || published = true,
                    || complete = true,
                ));
                assert!(poll(write.as_mut(), Waker::noop()).is_pending());
            }
            assert_eq!(
                yields.load(Ordering::Relaxed),
                u64::from(INTERRUPTED_RETRY_LIMIT - half)
            );
            assert!(!published && !complete);
            assert!(output.bytes.lock().unwrap().is_empty());
            output.interrupt_write.store(excess, Ordering::SeqCst);
            let result = ready(writer.send_async_with_write_observers(
                &cx,
                &message,
                || published = true,
                || complete = true,
            ));
            assert_eq!((published, complete), (!excess, !excess));
            if excess {
                assert!(matches!(
                    result,
                    Err(TransportError::Io(error))
                        if error.kind() == io::ErrorKind::ConnectionAborted
                ));
                assert!(reader.is_closed() && writer.is_closed());
                assert!(output.dropped.load(Ordering::SeqCst));
                assert!(output.bytes.lock().unwrap().is_empty());
            } else {
                result.unwrap();
                output.interrupt_write.store(true, Ordering::SeqCst);
                let next = request(9);
                ready(writer.send_async(&cx, &next)).unwrap();
                let mut expected = serde_json::to_vec(&message).unwrap();
                expected.push(b'\n');
                serde_json::to_writer(&mut expected, &next).unwrap();
                expected.push(b'\n');
                assert_eq!(*output.bytes.lock().unwrap(), expected);
                assert!(!writer.is_closed());
            }
        }
    }

    #[test]
    fn async_stdio_stops_an_endless_cooperative_stop_instead_of_spinning() {
        // Differs from the positive case in exactly one dimension: the source
        // never stops reporting its cooperative stop.
        let (inner, mut transport) = interrupting(None, b"");
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let error = drive_receive(&mut transport, &Cx::for_testing(), &waker)
            .expect_err("an endless cooperative stop is fatal");
        let TransportError::Io(error) = error else {
            panic!("expected a terminal I/O diagnostic, got {error:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            error.to_string().contains("bind the source to the same"),
            "the diagnostic must name the cause: {error}"
        );
        assert_eq!(
            inner.polls.load(Ordering::SeqCst),
            usize::try_from(INTERRUPTED_RETRY_LIMIT).unwrap() + 1,
            "the guard stops at its bound rather than retrying without end"
        );
        // Not `TransportError::Cancelled`: `await_io` checkpoints the serving
        // context on every poll, so reaching the I/O diagnostic proves that
        // context stayed live and only the source was stopping.
        assert!(
            transport.is_closed(),
            "the endpoint latches closed so a retry cannot re-enter the spin"
        );
    }

    fn effects(cx: &Cx) -> [bool; 5] {
        let capabilities = cx.capabilities();
        [
            capabilities.spawn,
            capabilities.time,
            capabilities.entropy,
            capabilities.io,
            capabilities.remote,
        ]
    }

    type Observations = Arc<Mutex<Vec<(&'static str, [bool; 5])>>>;

    struct ObserveIo<T> {
        inner: T,
        observations: Observations,
    }

    impl<T> ObserveIo<T> {
        fn record(&self, operation: &'static str) {
            let active = Cx::current().expect("I/O must run inside its explicit caller");
            self.observations
                .lock()
                .unwrap()
                .push((operation, effects(&active)));
        }
    }

    impl<R: AsyncRead + Unpin> AsyncRead for ObserveIo<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.record("read");
            Pin::new(&mut this.inner).poll_read(task, output)
        }
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for ObserveIo<W> {
        fn poll_write(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.record("write");
            Pin::new(&mut this.inner).poll_write(task, bytes)
        }

        fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.record("flush");
            Pin::new(&mut this.inner).poll_flush(task)
        }

        fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.record("shutdown");
            Pin::new(&mut this.inner).poll_shutdown(task)
        }
    }

    #[test]
    fn async_stdio_preserves_all_ambient_and_held_effect_restrictions() {
        let masks = [
            CapMask::all(),
            CapSet::<false, true, true, true, true>::MASK,
            CapSet::<true, false, true, true, true>::MASK,
            CapSet::<true, true, false, true, true>::MASK,
            CapSet::<true, true, true, false, true>::MASK,
            CapSet::<true, true, true, true, false>::MASK,
            CapMask::none(),
        ];
        for held_mask in [
            CapMask::all(),
            CapSet::<true, true, false, true, true>::MASK,
        ] {
            for mask in masks {
                let owner = Cx::for_testing();
                let held = {
                    let _owner = Cx::set_current(Some(owner.clone()));
                    let _restriction = Cx::push_restriction(held_mask);
                    Cx::current().unwrap()
                };
                let foreign = Cx::for_testing();
                let _foreign = Cx::set_current(Some(foreign.clone()));
                let _restriction = Cx::push_restriction(mask);
                let ambient_effects = effects(&Cx::current().unwrap());
                let held_effects = effects(&held);
                let expected = std::array::from_fn(|i| ambient_effects[i] && held_effects[i]);
                let observations: Observations = Arc::new(Mutex::new(Vec::new()));
                let source = br#"{"jsonrpc":"2.0","method":"test/authority","id":93}"#;
                let wire = [source.as_slice(), b"\n"].concat();
                let output = Output::new(usize::MAX);
                let mut transport = AsyncStdioTransport::from_io(
                    ObserveIo {
                        inner: wire.as_slice(),
                        observations: Arc::clone(&observations),
                    },
                    ObserveIo {
                        inner: TestWriter(Arc::clone(&output)),
                        observations: Arc::clone(&observations),
                    },
                );
                // These adapters only copy memory. Removing an effect must not
                // blanket-refuse pure I/O adapters instead of narrowing them.
                assert_eq!(
                    ready(transport.recv_with_source_async(&held))
                        .unwrap()
                        .source(),
                    source
                );
                ready(transport.send_async(&held, &request(94))).unwrap();
                ready(transport.close_async(&held)).unwrap();
                assert_eq!(
                    *observations.lock().unwrap(),
                    vec![
                        ("read", expected),
                        ("write", expected),
                        ("flush", expected),
                        ("shutdown", expected),
                    ]
                );
                assert_eq!(newline_count(&output.bytes.lock().unwrap()), 1);
                assert_eq!(effects(&Cx::current().unwrap()), ambient_effects);
                Cx::current().unwrap().set_cancel_requested(true);
                assert!(foreign.is_cancel_requested());
                assert!(!owner.is_cancel_requested());
            }
        }
    }

    #[test]
    fn async_stdio_rechecks_ambient_authority_after_a_pending_read() {
        for initially_allowed in [false, true] {
            let cx = Cx::for_testing();
            let _ambient = Cx::set_current(Some(Cx::for_testing()));
            let feed = Arc::new(Feed::default());
            let observations: Observations = Arc::new(Mutex::new(Vec::new()));
            let mut transport = AsyncStdioTransport::from_io(
                ObserveIo {
                    inner: FeedReader(Arc::clone(&feed)),
                    observations: Arc::clone(&observations),
                },
                Vec::<u8>::new(),
            );
            let source = br#"{"jsonrpc":"2.0","method":"test/authority","id":95}"#;
            let mut receiving = pin!(transport.recv_with_source_async(&cx));
            for (turn, allowed) in [initially_allowed, !initially_allowed]
                .into_iter()
                .enumerate()
            {
                let mask = if allowed {
                    CapMask::all()
                } else {
                    CapSet::<true, true, true, false, true>::MASK
                };
                {
                    let _restriction = Cx::push_restriction(mask);
                    if turn == 0 {
                        assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
                    } else {
                        let Poll::Ready(result) = poll(receiving.as_mut(), Waker::noop()) else {
                            panic!("the complete in-memory frame must be delivered");
                        };
                        assert_eq!(result.unwrap().source(), source);
                    }
                    assert_eq!(Cx::current().unwrap().capabilities().io, allowed);
                }
                assert_eq!(effects(&Cx::current().unwrap()), [true; 5]);
                if turn == 0 {
                    feed.push(&[source.as_slice(), b"\n"].concat());
                }
            }
            assert_eq!(
                *observations.lock().unwrap(),
                vec![
                    ("read", [true, true, true, initially_allowed, true]),
                    ("read", [true, true, true, !initially_allowed, true]),
                ]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn async_stdio_native_send_refuses_ambient_io_denial_before_publishing_bytes() {
        for denied in [false, true] {
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                .blocking_threads(0, 0)
                .build()
                .unwrap();
            let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
            let (mut peer, writer) = crate::async_io::create_native_pipe(&cx).unwrap();
            let mut transport = AsyncStdioTransport::from_io(&b""[..], writer);
            let request = JsonRpcRequest::new("test/authority", None, 96_i64);
            let expected = Codec::new().encode_request(&request).unwrap();
            let message = JsonRpcMessage::Request(request);
            {
                let foreign = Cx::for_testing();
                // An unrelated ambient cancellation is not the operation's
                // cancellation domain, even when its effect ceiling applies.
                foreign.set_cancel_requested(true);
                let _foreign = Cx::set_current(Some(foreign));
                let mask = if denied {
                    CapSet::<true, true, true, false, true>::MASK
                } else {
                    CapMask::all()
                };
                let _restriction = Cx::push_restriction(mask);
                let result = ready(transport.send_async(&cx, &message));
                if denied {
                    assert!(matches!(
                        result,
                        Err(TransportError::Io(error))
                            if error.kind() == io::ErrorKind::PermissionDenied
                    ));
                    assert!(transport.is_closed());
                } else {
                    result.unwrap();
                }
                assert_eq!(Cx::current().unwrap().capabilities().io, !denied);
                assert!(Cx::current().unwrap().is_cancel_requested());
                assert!(!cx.is_cancel_requested());
            }
            ready(transport.close_async(&cx)).unwrap();
            let mut bytes = [0_u8; 256];
            let mut output = ReadBuf::new(&mut bytes);
            assert!(matches!(
                Pin::new(&mut peer).poll_read(&mut Context::from_waker(Waker::noop()), &mut output),
                Poll::Ready(Ok(()))
            ));
            if denied {
                assert!(
                    output.filled().is_empty(),
                    "denied send published pipe bytes"
                );
            } else {
                assert_eq!(output.filled(), expected.as_slice());
            }
            assert_eq!(cx.io_driver_handle().unwrap().waker_count(), 0);
            drop((transport, peer, cx));
            assert!(runtime.shutdown_timeout(std::time::Duration::from_secs(1)));
        }
    }

    struct YieldBetweenReads<R> {
        inner: R,
        pending: bool,
        turns: Arc<AtomicUsize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for YieldBetweenReads<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            task: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.turns.fetch_add(1, Ordering::SeqCst);
            if this.pending {
                this.pending = false;
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.pending = true;
            Pin::new(&mut this.inner).poll_read(task, output)
        }
    }

    #[test]
    fn async_stdio_interrupted_retry_without_timer_still_rejects_an_idle_reader() {
        let deadline = Cx::for_testing().now().saturating_add_nanos(60_000_000_000);
        let cx = Cx::for_testing_with_budget(asupersync::Budget::new().with_deadline(deadline));
        assert!(cx.timer_driver().is_none());
        let source = br#"{"jsonrpc":"2.0","method":"test/retry","id":6}"#;
        let wire = [source.as_slice(), b"\n"].concat();
        for stall in [false, true] {
            let inner = Arc::new(Interrupting {
                remaining: Mutex::new(Some(1)),
                polls: AtomicUsize::new(0),
                rest: Mutex::new(wire.iter().copied().collect()),
            });
            let input = InterruptingReader(Arc::clone(&inner));
            // In the refusal case the second poll comes from an adapter
            // which self-wakes but explicitly reports Pending.
            let reader: Box<dyn AsyncRead + Unpin> = if stall {
                Box::new(YieldBetweenReads {
                    inner: input,
                    pending: false,
                    turns: Arc::new(AtomicUsize::new(0)),
                })
            } else {
                Box::new(input)
            };
            let mut transport = AsyncStdioTransport::from_io(reader, Vec::<u8>::new());
            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let result = {
                let mut read = pin!(transport.recv_with_source_async(&cx));
                assert!(poll(read.as_mut(), &waker).is_pending());
                assert!(wakes.0.load(Ordering::SeqCst) > 0);
                poll(read.as_mut(), &waker)
            };
            if stall {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(TransportError::Io(error)))
                        if error.kind() == io::ErrorKind::Unsupported
                ));
                assert!(transport.is_closed());
                assert!(inner.rest.lock().unwrap().iter().eq(&wire));
            } else {
                assert!(matches!(result, Poll::Ready(Ok(frame)) if frame.source() == source));
                assert!(!transport.is_closed());
                assert!(inner.rest.lock().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn async_stdio_pending_between_interruptions_does_not_reset_the_retry_budget() {
        let source = br#"{"jsonrpc":"2.0","method":"test/async-stdio","id":97}"#;
        let wire = [source.as_slice(), b"\n"].concat();
        for bounded in [true, false] {
            let inner = Arc::new(Interrupting {
                remaining: Mutex::new(bounded.then_some(INTERRUPTED_RETRY_LIMIT)),
                polls: AtomicUsize::new(0),
                rest: Mutex::new(wire.iter().copied().collect()),
            });
            let turns = Arc::new(AtomicUsize::new(0));
            let mut transport = AsyncStdioTransport::from_io(
                YieldBetweenReads {
                    inner: InterruptingReader(Arc::clone(&inner)),
                    pending: true,
                    turns: Arc::clone(&turns),
                },
                Vec::<u8>::new(),
            );
            let result = drive_receive(&mut transport, &Cx::for_testing(), Waker::noop());
            if bounded {
                assert_eq!(result.unwrap().source(), source);
                assert!(!transport.is_closed());
                assert!(inner.rest.lock().unwrap().is_empty());
            } else {
                assert!(matches!(
                    result,
                    Err(TransportError::Io(error))
                        if error.kind() == io::ErrorKind::ConnectionAborted
                ));
                assert!(transport.is_closed());
                assert_eq!(
                    *inner.rest.lock().unwrap(),
                    wire.iter().copied().collect::<VecDeque<_>>()
                );
            }
            let attempts = usize::try_from(INTERRUPTED_RETRY_LIMIT).unwrap() + 1;
            assert_eq!(inner.polls.load(Ordering::SeqCst), attempts);
            assert_eq!(turns.load(Ordering::SeqCst), attempts * 2);
        }
    }
}
