//! Physical I/O for the shared caller-driven modern client.
//!
//! Memory publication is an atomic channel permit. Native stdio first reserves
//! protocol ownership, then writes the complete frame asynchronously. Only the
//! latter's successful flush arms response clocks. Both paths use the same
//! ingress, cancellation, subscription, and typed-result machinery.

use super::{
    DriveBatch, MemoryExecutor, Submission, TurnSource, admit_frame, checkpoint, fail_transport,
    subscriptions, transport_error_to_mcp, wait_turn,
};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use fastmcp_core::runtime::{CallerContextFuture, with_caller_context};
use fastmcp_core::{McpError, McpErrorCode, McpRequestCancellation, McpResult};
use fastmcp_protocol::{JsonRpcMessage, JsonRpcRequest};
use fastmcp_transport::memory::asynchronous::MemorySendPermit;
use fastmcp_transport::memory::{MemoryRecvHalf, MemorySendHalf, MemoryTransport};
use fastmcp_transport::{
    AsyncStdioRecvHalf, AsyncStdioSendHalf, AsyncStdioTransport, Codec,
    MAX_CLIENT_TRANSPORT_SOURCE_BYTES, ReceivedTransportFrame, TransportError, TransportRecvHalf,
    TransportSendHalf,
};

use crate::execution::PreparedExternalControl;

type NativeReader = AsyncStdioRecvHalf<Box<dyn AsyncRead + Unpin + Send>>;
type NativeWriter = AsyncStdioSendHalf<Box<dyn AsyncWrite + Unpin + Send>>;

// A pending receive can read more bytes between two polls of the same write.
// Observe just the unfinished suffix while the codec owns the read buffer.
// Both halves are polled serially by the same connection driver.
struct NativeInput<R> {
    reader: R,
    state: Arc<NativeState>,
}

#[derive(Default)]
pub(super) struct NativeState {
    partial_document: AtomicBool,
    read_pending: AtomicBool,
    // A codec yield can race a ready frame on the other half. Only the
    // driver that actually suspends may propagate it to an enclosing wait.
    codec_yields: AtomicU64,
}

impl<R: AsyncRead + Unpin> AsyncRead for NativeInput<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buffer.filled().len();
        let result = Pin::new(&mut self.reader).poll_read(task, buffer);
        // The codec can also yield voluntarily between chunks. Only a
        // pending read means we have exhausted the immediately ready bytes.
        self.state
            .read_pending
            .store(result.is_pending(), Ordering::Relaxed);
        if let Poll::Ready(Ok(())) = &result {
            // A chunk of spaces alone leaves the previous prefix intact.
            for &byte in buffer.filled().iter().skip(start).rev() {
                if byte == b'\n' || !byte.is_ascii_whitespace() {
                    self.state
                        .partial_document
                        .store(byte != b'\n', Ordering::Relaxed);
                    break;
                }
            }
        }
        result
    }
}

/// One application publication's evidence, independent of response ownership.
/// Only the memory permit or this attempt's native writer records possible
/// publication. A reader can close the same connection without sending a byte.
#[derive(Default)]
pub(super) struct PublicationObservation(AtomicBool);

impl PublicationObservation {
    pub(super) fn mark_published(&self) {
        self.0.store(true, Ordering::Release);
    }

    #[cfg(feature = "tasks")]
    pub(super) fn may_have_published(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(super) enum ClientReceiver {
    Memory(MemoryRecvHalf),
    Stdio(NativeReader, Arc<NativeState>),
    Closed,
}

pub(super) struct StdioClientSender {
    writer: Option<NativeWriter>,
    input: Arc<NativeState>,
    staged: Option<JsonRpcMessage>,
    control: Option<PendingControlWrite>,
}

impl StdioClientSender {
    fn release(&mut self) {
        self.staged.take();
        self.control.take();
        self.writer.take();
    }
}

pub(super) enum ClientSender {
    Memory(Option<MemorySendHalf>),
    Stdio(Box<StdioClientSender>),
}

type ControlWriteFuture = Pin<Box<dyn Future<Output = (NativeWriter, McpResult<()>)> + Send>>;

struct PendingControlWrite {
    receipt: PreparedExternalControl,
    deadline: Instant,
    // A known-unsent attempt can return the writer to a new caller. The
    // selected queue entry and its original admission bound stay together.
    writing: Option<ControlWriteFuture>,
}

pub(super) enum ClientSendPermit<'a> {
    Memory(MemorySendPermit<'a>),
    Stdio(&'a mut Option<JsonRpcMessage>),
}

impl ClientSendPermit<'_> {
    pub(super) fn send_memory_request(
        self,
        receiver: &ClientReceiver,
        message: &JsonRpcMessage,
    ) -> Result<usize, TransportError> {
        let (Self::Memory(permit), ClientReceiver::Memory(ingress)) = (self, receiver) else {
            return Err(TransportError::Closed);
        };
        permit.send_with_ingress_snapshot(message, ingress)
    }

    pub(super) fn send(self, message: &JsonRpcMessage) -> Result<(), TransportError> {
        match self {
            Self::Memory(permit) => permit.send(message),
            Self::Stdio(slot) => {
                if slot.is_some() {
                    return Err(TransportError::Io(std::io::Error::other(
                        "Native client already owns a staged frame",
                    )));
                }
                *slot = Some(message.clone());
                Ok(())
            }
        }
    }
}

pub(super) fn memory_halves(transport: MemoryTransport) -> (ClientReceiver, ClientSender) {
    let (receiver, sender) = transport.into_split();
    (
        ClientReceiver::Memory(receiver),
        ClientSender::Memory(Some(sender)),
    )
}

pub(super) fn stdio_halves<R, W>(reader: R, writer: W) -> (ClientReceiver, ClientSender)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let input = Arc::new(NativeState::default());
    let reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(NativeInput {
        reader,
        state: Arc::clone(&input),
    });
    let writer: Box<dyn AsyncWrite + Unpin + Send> = Box::new(writer);
    let (receiver, sender) = AsyncStdioTransport::from_io(reader, writer).into_split();
    (
        ClientReceiver::Stdio(receiver, Arc::clone(&input)),
        ClientSender::Stdio(Box::new(StdioClientSender {
            writer: Some(sender),
            input,
            staged: None,
            control: None,
        })),
    )
}

// Only the driving caller's stdio checkpoint produces Timeout here. An
// adapter's TimedOut remains Io and the write guard still fences a partial
// frame. Treat expiry inside a poll just like expiry at the waiter's entry.
fn native_waiter_error(error: TransportError) -> TransportError {
    match error {
        TransportError::Timeout => TransportError::Cancelled,
        other => other,
    }
}

impl ClientReceiver {
    pub(super) fn has_buffered_stdio_frame(&self) -> bool {
        matches!(self, Self::Stdio(reader, _) if reader.can_recv_without_io())
    }

    // Memory delivers whole frames. Native stdio can suspend mid-frame or
    // yield to the executor while more input is ready.
    pub(super) fn idle_after_pending(&self) -> bool {
        match self {
            Self::Memory(receiver) => !receiver.is_closed(),
            Self::Stdio(receiver, _) => receiver.last_read_was_idle(),
            Self::Closed => false,
        }
    }

    // Record delivery before the caller resumes a pending application write,
    // control write or receive turn. All three dispatch the same observation.
    pub(super) async fn recv_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<(ReceivedTransportFrame, Instant), TransportError> {
        let frame = match self {
            Self::Memory(receiver) => receiver.recv_with_source_async(cx).await,
            Self::Stdio(receiver, state) => receiver
                .recv_with_source_driven(cx, &state.codec_yields)
                .await
                .map_err(native_waiter_error),
            Self::Closed => Err(TransportError::Closed),
        }?;
        Ok((frame, Instant::now()))
    }

    pub(super) fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
        if let Self::Memory(receiver) = self {
            receiver.close(cx)?;
        }
        // Native teardown only releases the handle, even for a stopped caller.
        *self = Self::Closed;
        Ok(())
    }
}

impl ClientSender {
    pub(super) fn receive_source<'a>(
        &'a self,
        executor: &'a MemoryExecutor,
        batch: &'a DriveBatch,
    ) -> TurnSource<'a> {
        match self {
            Self::Memory(_) => TurnSource::Transport(executor),
            Self::Stdio(stdio) => {
                TurnSource::Stdio(executor, &stdio.input.codec_yields, Some(batch))
            }
        }
    }

    /// Application requests and automatic replies share the same document
    /// ceiling for the lifetime of this sender.
    pub(super) fn outbound_codec(&self) -> Codec {
        let mut codec = Codec::new();
        if let Self::Memory(Some(sender)) = self {
            let limit = sender
                .max_message_size()
                .min(MAX_CLIENT_TRANSPORT_SOURCE_BYTES);
            codec.set_max_message_size(limit);
        }
        codec
    }

    /// Reject an unsendable document before flushing controls or waiting for
    /// capacity. The memory permit enforces both limits again at publication.
    pub(super) fn check_request(&self, request: &JsonRpcRequest) -> McpResult<()> {
        self.outbound_codec()
            .encode_request(request)
            .map(|_| ())
            .map_err(|error| transport_error_to_mcp(TransportError::Codec(error)))
    }

    pub(super) fn is_stdio(&self) -> bool {
        matches!(self, Self::Stdio(_))
    }

    /// The executor has retired the whole connection. Stop accepting input
    /// and wake blocked peers even if the caller keeps its failed client.
    /// Dropping the Memory sender leaves committed requests on the peer.
    pub(super) fn release_after_failure(&mut self, receiver: &mut ClientReceiver) {
        *receiver = ClientReceiver::Closed;
        match self {
            Self::Memory(sender) => {
                sender.take();
            }
            Self::Stdio(sender) => sender.release(),
        }
    }

    pub(super) async fn reserve_send_async<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> Result<ClientSendPermit<'a>, TransportError> {
        match self {
            Self::Memory(Some(sender)) => sender
                .reserve_send_async(cx)
                .await
                .map(ClientSendPermit::Memory),
            Self::Memory(None) => Err(TransportError::Closed),
            Self::Stdio(stdio) => match &mut **stdio {
                StdioClientSender {
                    writer: Some(writer),
                    staged,
                    control: None,
                    ..
                } if !writer.is_closed() && staged.is_none() => Ok(ClientSendPermit::Stdio(staged)),
                _ => Err(TransportError::Closed),
            },
        }
    }

    pub(super) fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
        match self {
            Self::Memory(Some(sender)) => sender.close(cx),
            Self::Memory(None) => Ok(()),
            Self::Stdio(stdio) => {
                stdio.release();
                Ok(())
            }
        }
    }

    /// Completes the one staged application frame, if this is native stdio.
    pub(super) async fn flush_staged<F>(
        &mut self,
        receiver: &mut ClientReceiver,
        executor: &MemoryExecutor,
        subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        before_send: &mut F,
        publication: Submission<&PublicationObservation>,
        batch: &mut DriveBatch,
    ) -> McpResult<()>
    where
        F: FnMut() -> McpResult<()>,
    {
        let Self::Stdio(stdio) = self else {
            return Ok(());
        };
        let message = stdio.staged.take().ok_or_else(|| {
            McpError::internal_error("Native client publication omitted its staged frame")
        })?;
        // Preserve the application owner, admission deadline and read budget
        // across controls discovered after the request was staged.
        while !self
            .write_stdio(
                receiver,
                executor,
                subscriptions,
                cx,
                cancellation,
                deadline,
                &message,
                before_send,
                publication,
                batch,
            )
            .await?
        {
            self.flush_control(
                receiver,
                executor,
                subscriptions,
                cx,
                cancellation,
                deadline,
                batch,
            )
            .await?;
        }
        Ok(())
    }

    /// Services one deferred control without removing it before actual flush.
    pub(super) async fn flush_control(
        &mut self,
        receiver: &mut ClientReceiver,
        executor: &MemoryExecutor,
        subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        batch: &mut DriveBatch,
    ) -> McpResult<()> {
        loop {
            batch.before_turn().await;
            if self
                .drive_control_turn(
                    receiver,
                    executor,
                    subscriptions,
                    cx,
                    cancellation,
                    deadline,
                    batch,
                )
                .await?
            {
                return Ok(());
            }
        }
    }

    /// Drives at most one incoming frame, timer turn, or completed control.
    /// The owned writer future remains pinned in the connection between turns,
    /// so an elected application result can be returned while egress is full.
    pub(super) async fn drive_control_turn(
        &mut self,
        receiver: &mut ClientReceiver,
        executor: &MemoryExecutor,
        subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        batch: &DriveBatch,
    ) -> McpResult<bool> {
        let Self::Stdio(stdio) = self else {
            return Err(McpError::internal_error(
                "Native control requires native byte I/O",
            ));
        };
        // The batch may have yielded since the queue was inspected. Refresh
        // priorities and check the driver before it can reserve a receipt,
        // its deadline or the writer on behalf of a stopped caller.
        let maintenance = executor.poll_timeouts_at(cx, Instant::now());
        subscriptions.discard_failed_events();
        maintenance?;
        if let Some(error) = executor.terminal_error() {
            return Err(error);
        }
        checkpoint(cx, cancellation)?;
        let StdioClientSender {
            writer,
            control,
            input,
            ..
        } = &mut **stdio;
        let pending = if let Some(pending) = control {
            pending
        } else {
            let Some(receipt) = executor.next_external_control()? else {
                return Ok(true);
            };
            control.insert(PendingControlWrite {
                receipt,
                deadline,
                writing: None,
            })
        };
        let writing = if let Some(writing) = &mut pending.writing {
            writing
        } else {
            let Some(mut owned_writer) = writer.take() else {
                return Err(fail_transport(
                    executor,
                    subscriptions,
                    TransportError::Closed,
                ));
            };
            let message = pending.receipt.message().clone();
            let control_deadline = pending.deadline;
            let origin = cx.clone();
            let original_cancellation = cancellation.clone();
            let retained_executor = executor.clone();
            let state = Arc::clone(input);
            // Each attempt retains its caller until it returns the writer.
            // The original control deadline also survives a zero-byte retry.
            let writing = CallerContextFuture::new(cx, async move {
                let mut guard = WriteGuard {
                    writer: &mut owned_writer,
                    executor: retained_executor,
                    complete: false,
                };
                let result = async {
                    let mut sending = pin!(guard.writer.send_driven(
                        &origin,
                        &message,
                        &state.codec_yields,
                        || {},
                        || {},
                    ));
                    loop {
                        if let Some(result) = wait_turn(
                            &origin,
                            &original_cancellation,
                            TurnSource::Stdio(&guard.executor, &state.codec_yields, None),
                            Some(control_deadline),
                            sending.as_mut(),
                        )
                        .await?
                        {
                            return result
                                .map_err(native_waiter_error)
                                .map_err(transport_error_to_mcp);
                        }
                    }
                }
                .await;
                guard.complete = result.is_ok();
                drop(guard);
                (owned_writer, result)
            });
            pending.writing.insert(Box::pin(writing))
        };
        let turn = {
            // Let the write observe its own expiry and retire the connection.
            // A shorter driving call may still stop waiting independently.
            let driver_deadline = (deadline < pending.deadline).then_some(deadline);
            let mut receiving = pin!(receiver.recv_with_source_async(cx));
            let mut progress = pin!(poll_fn(|task| {
                // The newly supplied caller is an additional effect ceiling.
                // Polling retained work cannot restore an older, broader one.
                let sent = with_caller_context(cx, || writing.as_mut().poll(task));
                if let Poll::Ready(result) = sent {
                    return Poll::Ready(ControlTurn::Sent(result));
                }
                // The byte adapter can stop this driver without stopping
                // its Cx. Leave both the retained write and ingress in place.
                if cancellation.is_cancel_requested() {
                    return Poll::Ready(ControlTurn::Stopped);
                }
                receiving.as_mut().poll(task).map(ControlTurn::Received)
            }));
            wait_turn(
                cx,
                cancellation,
                TurnSource::Stdio(executor, &input.codec_yields, Some(batch)),
                driver_deadline,
                progress.as_mut(),
            )
            .await?
        };
        let result = match turn {
            Some(ControlTurn::Sent((returned_writer, result))) => {
                let closed = returned_writer.is_closed();
                *writer = Some(returned_writer);
                pending.writing = None;
                match result {
                    Ok(()) => {
                        // The full document was flushed. A lost queue entry
                        // must be terminal, since retrying could duplicate it.
                        let confirmed = control
                            .take()
                            .ok_or_else(|| {
                                McpError::internal_error("Missing native control receipt")
                            })
                            .and_then(|sent| executor.confirm_external_control(sent.receipt));
                        let Err(error) = confirmed else {
                            return Ok(true);
                        };
                        executor.fail_connection(error.clone());
                        Err(error)
                    }
                    Err(_) if Instant::now() >= pending.deadline => {
                        // Expiry belongs to the connection, even when a
                        // different application caller drives the last turn.
                        let error = McpError::internal_error(
                            "Native client control publication deadline expired",
                        );
                        executor.fail_connection(error.clone());
                        Err(error)
                    }
                    Err(error)
                        if !closed
                            && error.code == McpErrorCode::RequestCancelled
                            && checkpoint(cx, cancellation).is_ok() =>
                    {
                        // No bytes escaped. Resume this control under the
                        // live caller without resetting its deadline.
                        Ok(false)
                    }
                    Err(error) => Err(error),
                }
            }
            Some(ControlTurn::Received(Ok(frame))) => {
                admit_frame(executor, subscriptions, cx, frame).map(|()| false)
            }
            Some(ControlTurn::Stopped | ControlTurn::Received(Err(TransportError::Cancelled))) => {
                Err(McpError::request_cancelled())
            }
            Some(ControlTurn::Received(Err(error))) => {
                Err(fail_transport(executor, subscriptions, error))
            }
            None => return Ok(false),
        };
        if let Some(terminal) = executor.terminal_error() {
            // The enclosing client turn releases both handles, including
            // a suspended writer, once this future relinquishes its borrows.
            subscriptions.discard_failed_events();
            // A later live sender sees connection loss, never the stopped
            // writer's cancellation. Preserve specific I/O and codec errors.
            if let Err(error) = result
                && (error.code != McpErrorCode::RequestCancelled
                    || checkpoint(cx, cancellation).is_err())
            {
                return Err(error);
            }
            return Err(terminal);
        }
        result
    }

    /// Returns false only when a priority control needs the writer and this
    /// attempt has not accepted any bytes. A partial line stays pinned.
    async fn write_stdio<F>(
        &mut self,
        receiver: &mut ClientReceiver,
        executor: &MemoryExecutor,
        subscriptions: &mut subscriptions::MemorySubscriptionRegistry,
        cx: &Cx,
        cancellation: &McpRequestCancellation,
        deadline: Instant,
        message: &JsonRpcMessage,
        before_send: &mut F,
        publication: Submission<&PublicationObservation>,
        batch: &mut DriveBatch,
    ) -> McpResult<bool>
    where
        F: FnMut() -> McpResult<()>,
    {
        let Self::Stdio(stdio) = self else {
            return Err(fail_transport(
                executor,
                subscriptions,
                TransportError::Closed,
            ));
        };
        let input = &stdio.input;
        let Some(writer) = stdio.writer.as_mut() else {
            return Err(fail_transport(
                executor,
                subscriptions,
                TransportError::Closed,
            ));
        };
        let mut guard = WriteGuard {
            writer,
            executor: executor.clone(),
            complete: false,
        };
        let result = {
            // Retain this future across ingress and timer turns. Recreating
            // it would abandon a partially written line and poison framing.
            let started = AtomicBool::new(false);
            let line_written = AtomicBool::new(false);
            let mut sending = pin!(guard.writer.send_driven(
                cx,
                message,
                &input.codec_yields,
                || {
                    started.store(true, Ordering::Relaxed);
                    if let Submission::Tracked(observation) = publication {
                        observation.mark_published();
                    }
                },
                || {
                    let partial = input.partial_document.load(Ordering::Relaxed);
                    executor.external_frame_written(message, partial);
                    line_written.store(true, Ordering::Relaxed);
                },
            ));
            let proxy = matches!(publication, Submission::Proxy);
            loop {
                batch.before_turn().await;
                // A stalled writer can become writable while a sibling is
                // receiving a batch of lines. Preserve their earlier ownership
                // until the delimiter is written, then give flush priority.
                let buffered = !proxy
                    && !line_written.load(Ordering::Relaxed)
                    && receiver.has_buffered_stdio_frame();
                let mut receiving = pin!(receiver.recv_with_source_async(cx));
                let mut progress = pin!(poll_fn(|task| {
                    if buffered {
                        return receiving.as_mut().poll(task).map(WriteTurn::Received);
                    }
                    // Unread lines may still be waiting in the underlying
                    // reader, including when read and write wake together.
                    // Probe before each proxy write until its delimiter.
                    let probe = proxy && !line_written.load(Ordering::Relaxed);
                    if probe && let Poll::Ready(frame) = receiving.as_mut().poll(task) {
                        return Poll::Ready(WriteTurn::Received(frame));
                    }
                    // A sibling can stop while the writer is parked or
                    // inside the reader's poll. Reconcile it on this wake.
                    let controls = executor.has_external_controls(cx);
                    subscriptions.discard_failed_events();
                    if let Some(error) = executor.terminal_error() {
                        return Poll::Ready(WriteTurn::Refused(error));
                    }
                    match controls {
                        Err(error) => return Poll::Ready(WriteTurn::Refused(error)),
                        Ok(true) if !started.load(Ordering::Relaxed) => {
                            return Poll::Ready(WriteTurn::Control);
                        }
                        Ok(_) => {}
                    }
                    if probe {
                        if let Err(error) = checkpoint(cx, cancellation) {
                            return Poll::Ready(WriteTurn::Refused(error));
                        }
                        if Instant::now() >= deadline {
                            return Poll::Ready(WriteTurn::Refused(McpError::request_cancelled()));
                        }
                        if !input.read_pending.load(Ordering::Relaxed) {
                            return Poll::Pending;
                        }
                    }
                    // Capacity and a retained flush may outlive the operation's
                    // authority. Revalidate before polling the actual writer,
                    // including its very first accepted byte. Never add a
                    // cancellation/admission check after a successful flush.
                    if let Err(error) = before_send() {
                        return Poll::Ready(WriteTurn::Refused(error));
                    }
                    if let Poll::Ready(result) = sending.as_mut().poll(task) {
                        return Poll::Ready(WriteTurn::Sent(result));
                    }
                    if cancellation.is_cancel_requested() {
                        return Poll::Ready(WriteTurn::Refused(McpError::request_cancelled()));
                    }
                    // The write itself can synchronously release a reply.
                    // When only flush is pending, route it on this same turn.
                    if probe && !line_written.load(Ordering::Relaxed) {
                        Poll::Pending
                    } else {
                        receiving.as_mut().poll(task).map(WriteTurn::Received)
                    }
                }));
                match wait_turn(
                    cx,
                    cancellation,
                    TurnSource::Stdio(executor, &input.codec_yields, Some(batch)),
                    Some(deadline),
                    progress.as_mut(),
                )
                .await?
                {
                    Some(WriteTurn::Control) => break Ok(false),
                    Some(WriteTurn::Sent(Ok(()))) => break Ok(true),
                    Some(WriteTurn::Refused(error)) => break Err(error),
                    Some(WriteTurn::Sent(Err(error))) => {
                        break Err(transport_error_to_mcp(native_waiter_error(error)));
                    }
                    Some(WriteTurn::Received(Ok(frame))) => {
                        admit_frame(executor, subscriptions, cx, frame)?;
                        // Service a reverse reply before another ready frame
                        // can consume a control slot. Never split a line.
                        if !started.load(Ordering::Relaxed) && executor.has_external_controls(cx)? {
                            break Ok(false);
                        }
                    }
                    Some(WriteTurn::Received(Err(TransportError::Cancelled))) => {
                        break Err(McpError::request_cancelled());
                    }
                    Some(WriteTurn::Received(Err(error))) => {
                        break Err(fail_transport(executor, subscriptions, error));
                    }
                    None => {}
                }
            }
        };
        guard.complete = result.is_ok();
        result
    }
}

enum WriteTurn {
    Control,
    Sent(Result<(), TransportError>),
    Received(Result<(ReceivedTransportFrame, Instant), TransportError>),
    Refused(McpError),
}

enum ControlTurn {
    Stopped,
    Sent((NativeWriter, McpResult<()>)),
    Received(Result<(ReceivedTransportFrame, Instant), TransportError>),
}

/// The transport marks a partial write terminal when its future is dropped.
/// This outer guard then releases every correlated waiter. Before any byte was
/// accepted, cancellation leaves the endpoint and sibling requests reusable.
struct WriteGuard<'a> {
    writer: &'a mut NativeWriter,
    executor: MemoryExecutor,
    complete: bool,
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        // The transport's write future drops first. A partial frame or an
        // ingress failure closes the connection and retires its other owners.
        if !self.complete && self.writer.is_closed() {
            self.executor.fail_connection(McpError::internal_error(
                "Native client connection closed during frame publication",
            ));
        }
    }
}
