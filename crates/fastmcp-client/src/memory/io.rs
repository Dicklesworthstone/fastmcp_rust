//! Physical I/O for the shared caller-driven modern client.
//!
//! Memory publication is an atomic channel permit. Native stdio first reserves
//! protocol ownership, then writes the complete frame asynchronously. Only the
//! latter's successful flush arms response clocks. Both paths use the same
//! ingress, cancellation, subscription, and typed-result machinery.

use super::{
    MemoryExecutor, admit_frame, checkpoint, fail_transport, subscriptions, transport_error_to_mcp,
    wait_turn,
};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    partial_document: Arc<AtomicBool>,
}

impl<R: AsyncRead + Unpin> AsyncRead for NativeInput<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        task: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buffer.filled().len();
        let result = Pin::new(&mut self.reader).poll_read(task, buffer);
        if let Poll::Ready(Ok(())) = &result {
            // A chunk of spaces alone leaves the previous prefix intact.
            for &byte in buffer.filled().iter().skip(start).rev() {
                if byte == b'\n' || !byte.is_ascii_whitespace() {
                    self.partial_document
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
    Stdio(Option<NativeReader>),
}

pub(super) struct StdioClientSender {
    writer: Option<NativeWriter>,
    partial_document: Arc<AtomicBool>,
    staged: Option<JsonRpcMessage>,
    control: Option<PendingControlWrite>,
}

pub(super) enum ClientSender {
    Memory(MemorySendHalf),
    Stdio(Box<StdioClientSender>),
}

pub(super) struct PendingControlWrite {
    receipt: PreparedExternalControl,
    deadline: Instant,
    writing: Pin<Box<dyn Future<Output = (NativeWriter, McpResult<()>)> + Send>>,
}

pub(super) enum ClientSendPermit<'a> {
    Memory(MemorySendPermit<'a>),
    Stdio(&'a mut Option<JsonRpcMessage>),
}

impl ClientSendPermit<'_> {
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
        ClientSender::Memory(sender),
    )
}

pub(super) fn stdio_halves<R, W>(reader: R, writer: W) -> (ClientReceiver, ClientSender)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let partial_document = Arc::new(AtomicBool::new(false));
    let reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(NativeInput {
        reader,
        partial_document: Arc::clone(&partial_document),
    });
    let writer: Box<dyn AsyncWrite + Unpin + Send> = Box::new(writer);
    let (receiver, sender) = AsyncStdioTransport::from_io(reader, writer).into_split();
    (
        ClientReceiver::Stdio(Some(receiver)),
        ClientSender::Stdio(Box::new(StdioClientSender {
            writer: Some(sender),
            partial_document,
            staged: None,
            control: None,
        })),
    )
}

impl ClientReceiver {
    pub(super) fn has_buffered_stdio_frame(&self) -> bool {
        matches!(self, Self::Stdio(Some(reader)) if reader.can_recv_without_io())
    }

    // Memory delivers whole frames. Native stdio can suspend mid-frame or
    // yield to the executor while more input is ready.
    pub(super) fn idle_after_pending(&self) -> bool {
        match self {
            Self::Memory(receiver) => !receiver.is_closed(),
            Self::Stdio(Some(receiver)) => receiver.last_read_was_idle(),
            Self::Stdio(None) => false,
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
            Self::Stdio(Some(receiver)) => receiver.recv_with_source_async(cx).await,
            Self::Stdio(None) => Err(TransportError::Closed),
        }?;
        Ok((frame, Instant::now()))
    }

    pub(super) fn close(&mut self, cx: &Cx) -> Result<(), TransportError> {
        match self {
            Self::Memory(receiver) => receiver.close(cx),
            Self::Stdio(receiver) => {
                // Explicit close, like Drop, releases the owned handle even
                // after its caller has stopped. It never starts a shutdown
                // future or writes through an unauthorized context.
                receiver.take();
                Ok(())
            }
        }
    }
}

impl ClientSender {
    /// Application requests and automatic replies share the same document
    /// ceiling for the lifetime of this sender.
    pub(super) fn outbound_codec(&self) -> Codec {
        let mut codec = Codec::new();
        if let Self::Memory(sender) = self {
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

    pub(super) async fn reserve_send_async<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> Result<ClientSendPermit<'a>, TransportError> {
        match self {
            Self::Memory(sender) => sender
                .reserve_send_async(cx)
                .await
                .map(ClientSendPermit::Memory),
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
            Self::Memory(sender) => sender.close(cx),
            Self::Stdio(stdio) => {
                stdio.staged.take();
                stdio.control.take();
                stdio.writer.take();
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
        publication: Option<&PublicationObservation>,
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
        self.write_stdio(
            receiver,
            executor,
            subscriptions,
            cx,
            cancellation,
            deadline,
            &message,
            before_send,
            publication,
        )
        .await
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
    ) -> McpResult<()> {
        while !self
            .drive_control_turn(
                receiver,
                executor,
                subscriptions,
                cx,
                cancellation,
                deadline,
            )
            .await?
        {}
        Ok(())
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
    ) -> McpResult<bool> {
        let Self::Stdio(stdio) = self else {
            return Err(McpError::internal_error(
                "Native control requires native byte I/O",
            ));
        };
        let StdioClientSender {
            writer, control, ..
        } = &mut **stdio;
        if control.is_none() {
            let Some(receipt) = executor.next_external_control()? else {
                return Ok(true);
            };
            let Some(mut owned_writer) = writer.take() else {
                return Err(fail_transport(
                    executor,
                    subscriptions,
                    TransportError::Closed,
                ));
            };
            let message = receipt.message().clone();
            let origin = cx.clone();
            let original_cancellation = cancellation.clone();
            let retained_executor = executor.clone();
            // Both the original caller and the absolute admission deadline
            // survive every later driver turn. This future owns its writer,
            // rather than borrowing a field that would force a self-reference.
            let writing = CallerContextFuture::new(cx, async move {
                let mut guard = WriteGuard {
                    writer: &mut owned_writer,
                    executor: retained_executor,
                    complete: false,
                };
                let result = async {
                    let mut sending = pin!(guard.writer.send_async(&origin, &message));
                    loop {
                        if let Some(result) = wait_turn(
                            &origin,
                            &original_cancellation,
                            Some(deadline),
                            sending.as_mut(),
                        )
                        .await?
                        {
                            return result.map_err(transport_error_to_mcp);
                        }
                    }
                }
                .await;
                guard.complete = result.is_ok();
                drop(guard);
                (owned_writer, result)
            });
            *control = Some(PendingControlWrite {
                receipt,
                deadline,
                writing: Box::pin(writing),
            });
        }
        let maintenance = executor.poll_timeouts_at(cx, Instant::now());
        subscriptions.discard_failed_events();
        maintenance?;
        if let Some(error) = executor.terminal_error() {
            return Err(error);
        }
        let turn = {
            let pending = control.as_mut().expect("control was prepared above");
            let mut receiving = pin!(receiver.recv_with_source_async(cx));
            let mut progress = pin!(poll_fn(|task| {
                // The newly supplied caller is an additional effect ceiling.
                // Polling retained work cannot restore an older, broader one.
                if let Poll::Ready(result) =
                    with_caller_context(cx, || pending.writing.as_mut().poll(task))
                {
                    return Poll::Ready(ControlTurn::Sent(result));
                }
                receiving.as_mut().poll(task).map(ControlTurn::Received)
            }));
            wait_turn(cx, cancellation, Some(deadline), progress.as_mut()).await?
        };
        match turn {
            Some(ControlTurn::Sent((returned_writer, result))) => {
                let closed = returned_writer.is_closed();
                *writer = Some(returned_writer);
                let pending = control
                    .take()
                    .expect("completed control retains its receipt");
                match result {
                    Ok(()) => {
                        executor.confirm_external_control(pending.receipt)?;
                        Ok(true)
                    }
                    Err(_) if Instant::now() >= pending.deadline => {
                        // This is the original connection-owned control bound,
                        // not cancellation of whichever application waiter is
                        // driving now. Do not restart that bound on a later turn.
                        let error = McpError::internal_error(
                            "Native client control publication deadline expired",
                        );
                        executor.fail_connection(error.clone());
                        subscriptions.discard_failed_events();
                        writer.take();
                        let _ = receiver.close(cx);
                        Err(error)
                    }
                    Err(error)
                        if !closed
                            && error.code == McpErrorCode::RequestCancelled
                            && Instant::now() < pending.deadline
                            && checkpoint(cx, cancellation).is_ok() =>
                    {
                        // An older waiter stopped before any bytes escaped.
                        // Its cancellation must not cancel this live waiter.
                        // Keep the exact queued control for a fresh attempt.
                        Ok(false)
                    }
                    Err(error) => {
                        subscriptions.discard_failed_events();
                        Err(error)
                    }
                }
            }
            Some(ControlTurn::Received(Ok(frame))) => {
                admit_frame(executor, subscriptions, cx, frame)?;
                Ok(false)
            }
            Some(ControlTurn::Received(Err(TransportError::Cancelled))) => {
                Err(McpError::request_cancelled())
            }
            Some(ControlTurn::Received(Err(error))) => {
                Err(fail_transport(executor, subscriptions, error))
            }
            None => Ok(false),
        }
    }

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
        publication: Option<&PublicationObservation>,
    ) -> McpResult<()>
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
        let partial_document = &stdio.partial_document;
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
            let line_written = AtomicBool::new(false);
            let mut sending = pin!(guard.writer.send_async_with_write_observers(
                cx,
                message,
                || {
                    if let Some(publication) = publication {
                        publication.mark_published();
                    }
                },
                || {
                    let partial = partial_document.load(Ordering::Relaxed);
                    executor.external_frame_written(message, partial);
                    line_written.store(true, Ordering::Relaxed);
                },
            ));
            loop {
                let maintenance = executor.poll_timeouts_at(cx, Instant::now());
                subscriptions.discard_failed_events();
                maintenance?;
                if let Some(error) = executor.terminal_error() {
                    break Err(error);
                }
                // A stalled writer can become writable while a sibling is
                // receiving a batch of lines. Preserve their earlier ownership
                // until the delimiter is written, then give flush priority.
                let buffered =
                    !line_written.load(Ordering::Relaxed) && receiver.has_buffered_stdio_frame();
                let mut receiving = pin!(receiver.recv_with_source_async(cx));
                let mut progress = pin!(poll_fn(|task| {
                    if buffered {
                        return receiving.as_mut().poll(task).map(WriteTurn::Received);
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
                    receiving.as_mut().poll(task).map(WriteTurn::Received)
                }));
                match wait_turn(cx, cancellation, Some(deadline), progress.as_mut()).await? {
                    Some(WriteTurn::Sent(Ok(()))) => break Ok(()),
                    Some(WriteTurn::Refused(error)) => break Err(error),
                    Some(WriteTurn::Sent(Err(error))) => break Err(transport_error_to_mcp(error)),
                    Some(WriteTurn::Received(Ok(frame))) => {
                        admit_frame(executor, subscriptions, cx, frame)?;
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
    Sent(Result<(), TransportError>),
    Received(Result<(ReceivedTransportFrame, Instant), TransportError>),
    Refused(McpError),
}

enum ControlTurn {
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
