//! Awaitable operations for the existing bounded memory transport.
//!
//! These methods use the channel's wakers rather than sleeping or retrying a
//! nonblocking send. They share queues and admission limits with the synchronous
//! API, so an endpoint may use either API, including after `into_split`.
//!
//! A pending send owns at most one bounded encoded frame. Capacity and runtime
//! send-obligation admission are reserved before publication. Dropping a pending
//! operation releases its waiter. A relay keeps any inspected input available
//! on the receive half until it can commit the transfer.
//! Successful publication is never subsequently reported as cancellation.
//! Context checkpoints respect cancellation masking and enforce deadline,
//! poll-quota, and cost-quota exhaustion before admission. Cancellation also
//! wakes idle operations without requiring the peer to change channel readiness.

mod wait;

use asupersync::{Cx, channel::mpsc};
use fastmcp_protocol::JsonRpcMessage;

use super::{ChannelFrame, MemoryRecvHalf, MemorySendHalf, MemoryTransport, admit_memory_source};
use crate::{Codec, MAX_CLIENT_TRANSPORT_SOURCE_BYTES, ReceivedTransportFrame, TransportError};
use wait::await_channel;

/// Encode once, retaining exactly the source that will be committed to the queue.
pub(super) fn encode_message(
    codec: &Codec,
    message: &JsonRpcMessage,
) -> Result<ChannelFrame, TransportError> {
    let mut source = match message {
        JsonRpcMessage::Request(request) => codec.encode_request(request)?,
        JsonRpcMessage::Response(response) => codec.encode_response(response)?,
    };
    assert_eq!(
        source.pop(),
        Some(b'\n'),
        "codec encodings always retain their NDJSON delimiter"
    );
    if source.len() > MAX_CLIENT_TRANSPORT_SOURCE_BYTES {
        return Err(TransportError::Codec(crate::CodecError::MessageTooLarge(
            source.len(),
        )));
    }
    Ok(ChannelFrame {
        source: source.into_boxed_slice(),
    })
}

fn send_error<T>(error: mpsc::SendError<T>) -> (TransportError, T) {
    match error {
        mpsc::SendError::Disconnected(value) => (TransportError::Closed, value),
        mpsc::SendError::Cancelled(value) => (TransportError::Cancelled, value),
        mpsc::SendError::Full(value) => (
            TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "memory transport queue is full",
            )),
            value,
        ),
    }
}

fn check_frame_size(codec: &Codec, size: usize) -> Result<(), TransportError> {
    if size > codec.max_message_size() {
        return Err(TransportError::Codec(crate::CodecError::MessageTooLarge(
            size,
        )));
    }
    Ok(())
}

fn reservation_error(error: mpsc::CheckedSendError<()>) -> TransportError {
    match error {
        mpsc::CheckedSendError::Channel(error) => send_error(error).0,
        // Refusing an obligation must not silently fall back to an untracked
        // send. The refusal's own Display is appended rather than the error
        // object: `ObligationAdmissionError`'s messages are fixed category
        // strings -- "obligation region is closed", "obligation holder does
        // not match the context", "obligation limit {limit} reached with
        // {live} live obligations" -- so they name WHICH of the six admission
        // outcomes occurred without exposing runtime internals or the
        // retained value. Collapsing all six into one sentence left a refusal
        // here undiagnosable at the transport boundary, which is what the
        // original wording did.
        mpsc::CheckedSendError::Admission { error, .. } => {
            TransportError::Io(std::io::Error::other(format!(
                "memory transport send obligation admission refused: {error}"
            )))
        }
        // `CheckedSendError` is `#[non_exhaustive]`, so a future variant must
        // still map somewhere. Keeping the original sentence verbatim here
        // means an unrecognised refusal stays greppable under the old text.
        _ => TransportError::Io(std::io::Error::other(
            "memory transport send obligation admission refused",
        )),
    }
}

async fn send_message(
    sender: &mut Option<mpsc::Sender<ChannelFrame>>,
    codec: &Codec,
    closed: &mut bool,
    cx: &Cx,
    message: &JsonRpcMessage,
) -> Result<(), TransportError> {
    if *closed || sender.is_none() {
        return Err(TransportError::Closed);
    }
    // Check before serialization as well as at channel reservation. A raw
    // cancellation flag would bypass budget enforcement and override masks.
    cx.checkpoint().map_err(|_| TransportError::Cancelled)?;
    // Validate before waiting: a full queue must not hide an invalid or
    // oversized message behind an indefinitely pending reservation.
    let queued = encode_message(codec, message)?;
    let result = await_channel(cx, async {
        let permit = sender
            .as_ref()
            .ok_or(TransportError::Closed)?
            .reserve_checked(cx)
            .await
            .map_err(reservation_error)?;
        permit.try_send(queued).map_err(|error| send_error(error).0)
    })
    .await;
    if matches!(result, Err(TransportError::Closed)) {
        *closed = true;
        sender.take();
    }
    result
}

async fn recv_source(
    receiver: &mut mpsc::Receiver<ChannelFrame>,
    closed: &mut bool,
    cx: &Cx,
) -> Result<Box<[u8]>, TransportError> {
    if *closed {
        return Err(TransportError::Closed);
    }
    // The channel checkpoints before each dequeue, including after a wake.
    // The wait observer supplies cancellation wakeups even for a silent peer.
    // No post-dequeue checkpoint may discard an already committed frame.
    let result = await_channel(cx, async {
        match receiver.recv(cx).await {
            Ok(frame) => Ok(frame.source),
            Err(mpsc::RecvError::Disconnected) => Err(TransportError::Closed),
            Err(mpsc::RecvError::Cancelled) => Err(TransportError::Cancelled),
            Err(mpsc::RecvError::Empty) => Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "memory transport queue is empty",
            ))),
        }
    })
    .await;
    if matches!(result, Err(TransportError::Closed)) {
        *closed = true;
    }
    result
}

/// An actual bounded-channel slot reserved for one memory-transport message.
///
/// Obtain this through [`MemoryTransport::reserve_send_async`] or
/// [`MemorySendHalf::reserve_send_async`] before constructing an expensive
/// response. Reservation awaits channel capacity and checks runtime obligation
/// admission before returning, without retaining an encoded message.
///
/// [`Self::send`] and [`Self::send_frame`] commit synchronously, with no subsequent
/// cancellation checkpoint. Success transfers ownership to the queue. Encoding,
/// size checks or peer closure can still fail. Dropping or aborting a permit
/// releases its capacity without publishing anything.
#[must_use = "send or abort the reserved message; dropping releases capacity"]
pub struct MemorySendPermit<'a> {
    permit: mpsc::SendPermit<'a, ChannelFrame>,
    codec: &'a Codec,
    closed: &'a mut bool,
}

impl std::fmt::Debug for MemorySendPermit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySendPermit").finish_non_exhaustive()
    }
}

impl MemorySendPermit<'_> {
    /// Validates, encodes and publishes exactly one message in the reserved slot.
    ///
    /// There is no cancellation check after reservation. Even when the context
    /// is cancelled in the meantime, a successful commit returns success. An
    /// encoding error releases the slot and leaves the endpoint usable; a peer
    /// disconnect releases the slot and closes the send direction.
    pub fn send(self, message: &JsonRpcMessage) -> Result<(), TransportError> {
        let queued = encode_message(self.codec, message)?;
        self.commit(queued).map_err(|(error, _)| error)
    }

    /// Sends a request and reports how many frames were already waiting on
    /// the supplied receive half immediately before the channel commit.
    ///
    /// Use the opposite half of this endpoint to distinguish earlier traffic
    /// from notifications observed during a request. The count includes a
    /// peeked head and excludes empty reservations. No frame is consumed.
    /// The two queues are independent, so a concurrent arrival between the
    /// snapshot and the send may be absent from the count.
    pub fn send_with_ingress_snapshot(
        self,
        message: &JsonRpcMessage,
        ingress: &MemoryRecvHalf,
    ) -> Result<usize, TransportError> {
        let queued = encode_message(self.codec, message)?;
        let queued_frames = ingress.receiver.as_ref().map_or(0, mpsc::Receiver::len);
        let waiting = queued_frames + usize::from(ingress.staged.is_some());
        self.commit(queued).map_err(|(error, _)| error)?;
        Ok(waiting)
    }

    /// Forwards one admitted JSON-RPC document without reserializing it.
    ///
    /// A channel adapter can use [`ReceivedTransportFrame::admit`] on a complete
    /// MCP document, or forward a frame received from another endpoint. The
    /// destination limit applies to all source bytes, including whitespace.
    /// Admission checks the envelope. The receiving client or server still
    /// owns protocol negotiation, request correlation and method validation.
    ///
    /// A size error releases the reservation without publishing anything.
    /// Cancellation and peer closure follow the same rules as [`Self::send`].
    pub fn send_frame(self, frame: ReceivedTransportFrame) -> Result<(), TransportError> {
        check_frame_size(self.codec, frame.source().len())?;
        let (_, source) = frame.into_parts();
        self.commit(ChannelFrame { source })
            .map_err(|(error, _)| error)
    }

    fn commit(self, queued: ChannelFrame) -> Result<(), (TransportError, ChannelFrame)> {
        let result = self.permit.try_send(queued).map_err(send_error);
        if matches!(result, Err((TransportError::Closed, _))) {
            *self.closed = true;
        }
        result
    }

    /// Releases the reserved slot and runtime obligation without sending.
    pub fn abort(self) {
        self.permit.abort();
    }
}

async fn reserve_send<'a>(
    sender: &'a Option<mpsc::Sender<ChannelFrame>>,
    codec: &'a Codec,
    closed: &'a mut bool,
    cx: &'a Cx,
) -> Result<MemorySendPermit<'a>, TransportError> {
    if *closed || sender.is_none() {
        return Err(TransportError::Closed);
    }
    // Checked reservation already checkpoints on every poll. Its successful
    // admission is the cancellation boundary; commit must remain unchecked.
    match await_channel(cx, async {
        sender
            .as_ref()
            .ok_or(TransportError::Closed)?
            .reserve_checked(cx)
            .await
            .map_err(reservation_error)
    })
    .await
    {
        Ok(permit) => Ok(MemorySendPermit {
            permit,
            codec,
            closed,
        }),
        Err(error) => {
            if matches!(error, TransportError::Closed) {
                *closed = true;
            }
            Err(error)
        }
    }
}

impl MemoryTransport {
    /// Reserves outbound capacity before constructing a message.
    ///
    /// This is a real channel reservation, not merely a cancellation preflight.
    /// Waiting yields to the executor. Dropping the waiting future or an unused
    /// permit publishes nothing and releases its waiter or slot. Use split
    /// halves when ingress must continue while an outbound permit is held.
    pub async fn reserve_send_async<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> Result<MemorySendPermit<'a>, TransportError> {
        self.check_open()?;
        reserve_send(&self.sender, &self.codec, &mut self.send_closed, cx).await
    }

    /// Sends one bounded message, asynchronously waiting for channel capacity.
    ///
    /// Unlike the synchronous `Transport::send`, a full queue yields to the
    /// executor instead of returning `WouldBlock`. Cancellation or dropping
    /// this future before reservation publishes nothing. Once publication
    /// succeeds, this returns success without another cancellation check.
    /// A cancelled operation does not close the endpoint.
    pub async fn send_async(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
    ) -> Result<(), TransportError> {
        self.check_open()?;
        send_message(
            &mut self.sender,
            &self.codec,
            &mut self.send_closed,
            cx,
            message,
        )
        .await
    }

    /// Receives one message without blocking the executor thread.
    ///
    /// Dropping a pending receive consumes no message. The channel checks the
    /// caller's context before dequeueing; no post-dequeue cancellation check
    /// discards an already received frame. Closing still uses `Transport::close`,
    /// which performs no blocking I/O for a memory endpoint.
    pub async fn recv_async(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source_async(cx)
            .await
            .map(ReceivedTransportFrame::into_message)
    }

    /// Receives the typed message together with its exact committed source.
    ///
    /// The same fixed source ceiling and strict decoder apply to synchronous
    /// and asynchronous ingress. No reserialization reconstructs the source.
    pub async fn recv_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        self.check_open()?;
        let source = recv_source(&mut self.receiver, &mut self.recv_closed, cx).await?;
        admit_memory_source(source, self.codec.max_message_size())
    }
}

impl MemoryRecvHalf {
    /// Inspects the exact next JSON-RPC document without consuming it.
    ///
    /// The first peek frees one input queue slot. This half holds at most one
    /// additional bounded document until a receive, successful forward or
    /// explicit close. Repeated peeks observe the same bytes in FIFO order.
    pub async fn peek_source_async(&mut self, cx: &Cx) -> Result<&[u8], TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let frame = match &mut self.staged {
            Some(frame) => {
                cx.checkpoint().map_err(|_| TransportError::Cancelled)?;
                frame
            }
            slot @ None => {
                let receiver = self.receiver.as_mut().ok_or(TransportError::Closed)?;
                let source = recv_source(receiver, &mut self.closed, cx).await?;
                let (_, source) = admit_memory_source(source, self.max_message_size)?.into_parts();
                slot.insert(ChannelFrame { source })
            }
        };
        Ok(&frame.source)
    }

    /// Forwards the next admitted document to another bounded endpoint.
    ///
    /// Dropping this future or cancelling while waiting for output capacity
    /// leaves the frame on this half. A destination size limit or disconnect
    /// also leaves it available for a receive or an explicit retry. A failed
    /// source decode consumes only the invalid document. Once the destination
    /// accepts the frame there is no further cancellation check.
    ///
    /// No output slot is held while waiting for input. Closing the destination
    /// receiver wakes even an idle forward and leaves the input half usable.
    /// If closure and new input are both visible on wake, closure wins.
    pub async fn forward_to_async(
        &mut self,
        cx: &Cx,
        destination: &mut MemorySendHalf,
    ) -> Result<(), TransportError> {
        use std::future::poll_fn;
        use std::pin::pin;
        use std::task::Poll;

        if destination.closed {
            return Err(TransportError::Closed);
        }
        let size = {
            let sender = destination.sender.as_ref().ok_or(TransportError::Closed)?;
            let mut closed = pin!(sender.closed());
            let mut input = pin!(self.peek_source_async(cx));
            poll_fn(|task| {
                // Avoid registering a closure waiter for a ready frame. The
                // closed future also observes loss during the input poll.
                if !sender.is_closed() {
                    if let Poll::Ready(frame) = input.as_mut().poll(task) {
                        return Poll::Ready(frame.map(<[u8]>::len));
                    }
                    if closed.as_mut().poll(task).is_pending() {
                        return Poll::Pending;
                    }
                }
                destination.closed = true;
                Poll::Ready(Err(TransportError::Closed))
            })
            .await?
        };
        check_frame_size(&destination.codec, size)?;
        let permit = destination.reserve_send_async(cx).await?;
        self.commit_staged(permit)
    }

    fn commit_staged(&mut self, permit: MemorySendPermit<'_>) -> Result<(), TransportError> {
        // Exclusive access keeps the inspected head stable across the wait.
        let queued = self.staged.take().expect("peek staged one admitted frame");
        if let Err((error, unsent)) = permit.commit(queued) {
            self.staged = Some(unsent);
            return Err(error);
        }
        Ok(())
    }

    /// Receives without sleeping, independently of the matching send half.
    ///
    /// Cancellation leaves queued messages for a subsequent operation with a
    /// live context. Dropping a pending future releases its receive waiter.
    pub async fn recv_async(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source_async(cx)
            .await
            .map(ReceivedTransportFrame::into_message)
    }

    /// Receives a source-preserving frame without blocking the executor.
    pub async fn recv_with_source_async(
        &mut self,
        cx: &Cx,
    ) -> Result<ReceivedTransportFrame, TransportError> {
        if let Some(frame) = self.take_staged(cx)? {
            return admit_memory_source(frame.source, self.max_message_size);
        }
        let receiver = self.receiver.as_mut().ok_or(TransportError::Closed)?;
        let source = recv_source(receiver, &mut self.closed, cx).await?;
        admit_memory_source(source, self.max_message_size)
    }
}

impl MemorySendHalf {
    /// Reserves one outbound slot while the receive half remains independent.
    ///
    /// This uses the same checked admission and cancellation contract as
    /// [`MemoryTransport::reserve_send_async`]. Commit or abort the returned
    /// permit; dropping it is also an abort and never sends a message.
    pub async fn reserve_send_async<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> Result<MemorySendPermit<'a>, TransportError> {
        reserve_send(&self.sender, &self.codec, &mut self.closed, cx).await
    }

    /// Waits for capacity and commits a message independently of ingress.
    ///
    /// This has the same bounds and cancellation contract as
    /// [`MemoryTransport::send_async`]. The receiver may continue handling
    /// peer messages while this send is waiting for backpressure to clear.
    pub async fn send_async(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
    ) -> Result<(), TransportError> {
        send_message(&mut self.sender, &self.codec, &mut self.closed, cx, message).await
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use fastmcp_protocol::{JsonRpcRequest, JsonRpcResponse, RequestId};

    use super::*;
    use crate::memory::tests::CancelOnWake;
    use crate::memory::{MemoryTransportBuilder, create_memory_transport_pair_with_capacity};
    use crate::{ClientTransportRecvHalf, Transport, TransportRecvHalf, TransportSendHalf};

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(waker))
    }

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match poll(future.as_mut(), Waker::noop()) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("operation unexpectedly waited"),
        }
    }

    fn request(id: i64) -> JsonRpcMessage {
        JsonRpcMessage::Request(JsonRpcRequest::new("test/message", None, id))
    }

    fn request_id(message: JsonRpcMessage) -> RequestId {
        match message {
            JsonRpcMessage::Request(request) => request.id.expect("request has an id"),
            JsonRpcMessage::Response(_) => panic!("expected a request"),
        }
    }

    #[test]
    fn async_receive_yields_and_is_woken_by_send() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut receiving = pin!(server.recv_async(&cx));
        assert!(poll(receiving.as_mut(), &waker).is_pending());

        client.send(&cx, &request(1)).unwrap();
        assert!(counter.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(Ok(message)) = poll(receiving.as_mut(), &waker) else {
            panic!("send must wake and complete the receive");
        };
        assert_eq!(request_id(message), RequestId::Number(1));
    }

    #[test]
    fn async_send_waits_for_capacity_and_preserves_fifo() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        client.send(&cx, &request(1)).unwrap();
        let second = request(2);
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut sending = pin!(client.send_async(&cx, &second));
        assert!(poll(sending.as_mut(), &waker).is_pending());

        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(1));
        assert!(counter.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            poll(sending.as_mut(), &waker),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            request_id(ready(server.recv_async(&cx)).unwrap()),
            RequestId::Number(2)
        );
    }

    #[test]
    fn dropped_pending_send_publishes_nothing_and_releases_waiter() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        client.send(&cx, &request(1)).unwrap();
        let second = request(2);
        {
            let mut sending = pin!(client.send_async(&cx, &second));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
        }
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(1));
        ready(client.send_async(&cx, &request(3))).unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(3));
        assert_eq!(server.receiver.len(), 0);
    }

    #[test]
    fn cancelled_pending_send_keeps_endpoint_reusable() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let cancelled = Cx::for_testing();
        client.send(&live, &request(1)).unwrap();
        let second = request(2);
        {
            let mut sending = pin!(client.send_async(&cancelled, &second));
            assert!(poll(sending.as_mut(), Waker::noop()).is_pending());
            cancelled.set_cancel_requested(true);
            assert!(matches!(
                poll(sending.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert!(!client.is_closed());
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(1)
        );
        ready(client.send_async(&live, &request(3))).unwrap();
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(3)
        );
    }

    #[test]
    fn cancelled_receive_does_not_consume_a_late_message() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let cancelled = Cx::for_testing();
        {
            let mut receiving = pin!(server.recv_async(&cancelled));
            assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
            client.send(&live, &request(7)).unwrap();
            cancelled.set_cancel_requested(true);
            assert!(matches!(
                poll(receiving.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert!(!server.is_closed());
        assert_eq!(
            request_id(ready(server.recv_async(&live)).unwrap()),
            RequestId::Number(7)
        );
    }

    #[test]
    fn dropped_pending_receive_leaves_message_for_next_operation() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        {
            let mut receiving = pin!(server.recv_with_source_async(&cx));
            assert!(poll(receiving.as_mut(), Waker::noop()).is_pending());
        }
        ready(client.send_async(&cx, &request(9))).unwrap();
        assert_eq!(
            request_id(ready(server.recv_async(&cx)).unwrap()),
            RequestId::Number(9)
        );
    }

    #[test]
    fn closing_receive_half_wakes_blocked_async_sender() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (_client_recv, mut client_send) = client.into_split();
        let (mut server_recv, _server_send) = server.into_split();
        let cx = Cx::for_testing();
        client_send.send(&cx, &request(1)).unwrap();
        let second = request(2);
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        {
            let mut sending = pin!(client_send.send_async(&cx, &second));
            assert!(poll(sending.as_mut(), &waker).is_pending());
            server_recv.close(&cx).unwrap();
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                poll(sending.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(client_send.is_closed());
        assert!(client_send.sender.is_none());
    }

    #[test]
    fn dropping_sender_wakes_pending_async_receive() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (_client_recv, client_send) = client.into_split();
        let (mut server_recv, _server_send) = server.into_split();
        let cx = Cx::for_testing();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        {
            let mut receiving = pin!(server_recv.recv_async(&cx));
            assert!(poll(receiving.as_mut(), &waker).is_pending());
            drop(client_send);
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                poll(receiving.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(server_recv.is_closed());
    }

    #[test]
    fn async_receive_drains_committed_messages_before_peer_eof() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        ready(client.send_async(&cx, &request(11))).unwrap();
        drop(client);
        assert_eq!(
            request_id(ready(server.recv_async(&cx)).unwrap()),
            RequestId::Number(11)
        );
        assert!(matches!(
            ready(server.recv_async(&cx)),
            Err(TransportError::Closed)
        ));
        assert!(server.is_closed());
    }

    #[test]
    fn async_eof_preserves_live_sends_and_reservations() {
        let (client, mut server) = create_memory_transport_pair_with_capacity(1);
        let (mut replies, mut requests) = client.into_split();
        let cx = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        requests.close(&cx).unwrap();
        assert!(matches!(
            ready(server.recv_with_source_async(&cx)),
            Err(TransportError::Closed)
        ));
        assert!(!server.is_closed());
        assert!(matches!(server.recv(&stopped), Err(TransportError::Closed)));
        assert!(matches!(
            ready(server.reserve_send_async(&stopped)),
            Err(TransportError::Cancelled)
        ));
        ready(server.send_async(&cx, &request(1))).unwrap();
        assert_eq!(
            request_id(ready(replies.recv_async(&cx)).unwrap()),
            RequestId::Number(1)
        );
        let permit = ready(server.reserve_send_async(&cx)).unwrap();
        permit.send(&request(2)).unwrap();
        assert_eq!(
            request_id(ready(replies.recv_async(&cx)).unwrap()),
            RequestId::Number(2)
        );
        replies.close(&cx).unwrap();
        assert!(server.is_closed());
        assert!(matches!(
            ready(server.reserve_send_async(&stopped)),
            Err(TransportError::Closed)
        ));
        assert!(matches!(
            ready(server.send_async(&stopped, &request(3))),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn failed_memory_permit_preserves_committed_and_future_input() {
        let cx = Cx::for_testing();
        for reserve_first in [false, true] {
            let (client, mut server) = create_memory_transport_pair_with_capacity(1);
            let (mut replies, mut requests) = client.into_split();
            requests.send(&cx, &request(11)).unwrap();
            let result = if reserve_first {
                let permit = ready(server.reserve_send_async(&cx)).unwrap();
                replies.close(&cx).unwrap();
                permit.send(&request(99))
            } else {
                replies.close(&cx).unwrap();
                ready(server.send_async(&cx, &request(99)))
            };
            assert!(matches!(result, Err(TransportError::Closed)));
            assert!(!server.is_closed());
            assert_eq!(
                request_id(ready(server.recv_async(&cx)).unwrap()),
                RequestId::Number(11)
            );
            assert!(!server.is_closed());
            requests.send(&cx, &request(12)).unwrap();
            requests.close(&cx).unwrap();
            assert!(!server.is_closed());
            let frame = ready(server.recv_with_source_async(&cx)).unwrap();
            assert_eq!(frame.source(), serde_json::to_vec(&request(12)).unwrap());
            assert!(server.is_closed());
            assert!(matches!(
                ready(server.recv_async(&cx)),
                Err(TransportError::Closed)
            ));
        }
    }

    #[test]
    fn async_operations_on_closed_endpoints_precede_cancellation() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (mut recv, mut send) = client.into_split();
        let cx = Cx::for_testing();
        recv.close(&cx).unwrap();
        send.close(&cx).unwrap();
        cx.set_cancel_requested(true);
        assert!(matches!(
            ready(recv.recv_async(&cx)),
            Err(TransportError::Closed)
        ));
        assert!(matches!(
            ready(send.send_async(&cx, &request(1))),
            Err(TransportError::Closed)
        ));
        drop(server);
    }

    #[test]
    fn async_send_preserves_limits_and_does_not_poison_endpoint() {
        let message = request(13);
        let size = match &message {
            JsonRpcMessage::Request(request) => serde_json::to_vec(request).unwrap().len(),
            JsonRpcMessage::Response(_) => unreachable!(),
        };
        let (mut exact, mut peer) = MemoryTransportBuilder::new().max_message_size(size).build();
        let cx = Cx::for_testing();
        ready(exact.send_async(&cx, &message)).unwrap();
        assert_eq!(request_id(peer.recv(&cx).unwrap()), RequestId::Number(13));

        let (mut small, peer) = MemoryTransportBuilder::new()
            .max_message_size(size - 1)
            .build();
        assert!(matches!(
            ready(small.send_async(&cx, &message)),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(_)))
        ));
        assert!(!small.is_closed());
        assert_eq!(peer.receiver.len(), 0);
    }

    #[test]
    fn invalid_message_is_rejected_even_when_channel_is_full() {
        let (mut client, server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        client.send(&cx, &request(1)).unwrap();
        let mut invalid = JsonRpcResponse::success(RequestId::Number(2), serde_json::Value::Null);
        invalid.result = None;
        let invalid = JsonRpcMessage::Response(invalid);
        assert!(matches!(
            ready(client.send_async(&cx, &invalid)),
            Err(TransportError::Codec(_))
        ));
        assert!(!client.is_closed());
        assert_eq!(server.receiver.len(), 1);
    }

    #[test]
    fn async_split_halves_retain_exact_committed_source() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (mut client_recv, _client_send) = client.into_split();
        let (_server_recv, mut server_send) = server.into_split();
        let cx = Cx::for_testing();
        let response = JsonRpcResponse::success(
            RequestId::Number(21),
            serde_json::from_str(r#"{"zeta":1.20e+4,"alpha":{"second":2,"first":1}}"#).unwrap(),
        );
        let expected = Codec::new().encode_response(&response).unwrap();
        let expected = expected.strip_suffix(b"\n").unwrap();
        ready(server_send.send_async(&cx, &JsonRpcMessage::Response(response))).unwrap();
        let frame = ready(client_recv.recv_with_source_async(&cx)).unwrap();
        assert_eq!(frame.source(), expected);
        assert!(matches!(frame.message(), JsonRpcMessage::Response(_)));
    }

    #[test]
    fn admitted_frames_preserve_both_directions_and_exact_byte_limits() {
        let cx = Cx::for_testing();
        let body = r#"{ "z":1.20e+4, "a":"\u0061" }"#;
        let request = format!(r#"{{"jsonrpc":"2.0","method":"echo","id":7,"params":{body}}}"#);
        let reply = format!(r#"{{"jsonrpc":"2.0","id":7,"result":{body}}}"#);
        let (mut client, mut server) = MemoryTransportBuilder::new()
            .max_message_size(request.len())
            .build();

        // One more byte of legal whitespace changes no typed fields. The
        // original document must still fit the destination's smaller limit.
        let larger = ReceivedTransportFrame::admit(format!(" {request}").into_bytes()).unwrap();
        assert!(matches!(
            ready(client.reserve_send_async(&cx))
                .unwrap()
                .send_frame(larger),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(n)))
                if n == request.len() + 1
        ));
        assert_eq!(server.receiver.len(), 0);
        let frame = ReceivedTransportFrame::admit(request.as_bytes()).unwrap();
        ready(client.reserve_send_async(&cx))
            .unwrap()
            .send_frame(frame)
            .unwrap();
        let received = ready(server.recv_with_source_async(&cx)).unwrap();
        assert_eq!(received.source(), request.as_bytes());
        assert_eq!(received.raw_params(), Some(body));

        let (_rx, mut tx) = server.into_split();
        let frame = ReceivedTransportFrame::admit(reply.as_bytes()).unwrap();
        ready(tx.reserve_send_async(&cx))
            .unwrap()
            .send_frame(frame)
            .unwrap();
        let received = client.recv_with_source(&cx).unwrap();
        assert_eq!(received.source(), reply.as_bytes());
        assert_eq!(received.raw_result(), Some(body));
    }

    #[test]
    fn admitted_frame_reservation_respects_cancellation_and_peer_loss() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let source = br#"{"jsonrpc":"2.0","id":7,"result":null}"#;
        let frame = || ReceivedTransportFrame::admit(source.as_slice()).unwrap();
        let cx = Cx::for_testing();
        let cancelled = Cx::for_testing();
        let permit = ready(client.reserve_send_async(&cancelled)).unwrap();
        cancelled.set_cancel_requested(true);
        permit.send_frame(frame()).unwrap();
        assert_eq!(
            ready(server.recv_with_source_async(&cx))
                .unwrap()
                .raw_result(),
            Some("null")
        );
        assert!(matches!(
            ready(client.reserve_send_async(&cancelled)),
            Err(TransportError::Cancelled)
        ));
        assert_eq!(server.receiver.len(), 0);
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        server.close(&cx).unwrap();
        assert!(matches!(
            permit.send_frame(frame()),
            Err(TransportError::Closed)
        ));
        assert!(client.is_closed());
    }

    #[test]
    fn idle_forward_leaves_capacity_free_until_input_arrives() {
        let cx = Cx::for_testing();
        let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
        let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _out) = source.into_split();
        let (_in, mut output) = destination.into_split();
        let probe = output.sender.as_ref().unwrap().clone();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        {
            let mut relay = pin!(input.forward_to_async(&cx, &mut output));
            assert!(poll(relay.as_mut(), &waker).is_pending());
            probe.try_reserve_checked(&cx).unwrap().abort();
            assert_eq!(counter.0.load(Ordering::SeqCst), 0);
            producer.send(&cx, &request(7)).unwrap();
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(poll(relay.as_mut(), &waker), Poll::Ready(Ok(()))));
        }
        let delivered = ready(consumer.recv_async(&cx)).unwrap();
        assert_eq!(request_id(delivered), RequestId::Number(7));
        counter.0.store(0, Ordering::SeqCst);
        drop(consumer);
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn idle_forward_wakes_on_destination_loss_without_touching_queued_input() {
        let cx = Cx::for_testing();
        for explicit_close in [false, true] {
            let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
            let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
            let (mut input, _out) = source.into_split();
            let (_in, mut output) = destination.into_split();
            let counter = Arc::new(WakeCounter::default());
            let waker = Waker::from(Arc::clone(&counter));
            {
                let mut relay = pin!(input.forward_to_async(&cx, &mut output));
                assert!(poll(relay.as_mut(), &waker).is_pending());
                assert_eq!(counter.0.load(Ordering::SeqCst), 0);
                if explicit_close {
                    consumer.close(&cx).unwrap();
                } else {
                    drop(consumer);
                }
                // No source activity or timer can account for this wake.
                assert!(counter.0.load(Ordering::SeqCst) > 0);
                producer.send(&cx, &request(7)).unwrap();
                assert!(matches!(
                    poll(relay.as_mut(), &waker),
                    Poll::Ready(Err(TransportError::Closed))
                ));
            }
            assert!(output.is_closed());
            assert!(!input.is_closed());
            assert!(input.staged.is_none());
            assert_eq!(input.receiver.as_ref().unwrap().len(), 1);
            let head = ready(input.recv_async(&cx)).unwrap();
            assert_eq!(request_id(head), RequestId::Number(7));
        }
    }

    #[test]
    fn abandoned_idle_forward_releases_both_waiters() {
        let live = Cx::for_testing();
        for cancel in [false, true] {
            let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
            let (destination, consumer) = create_memory_transport_pair_with_capacity(1);
            let (mut input, _out) = source.into_split();
            let (_in, mut output) = destination.into_split();
            let cx = Cx::for_testing();
            let counter = Arc::new(WakeCounter::default());
            let waker = Waker::from(Arc::clone(&counter));
            {
                let mut relay = pin!(input.forward_to_async(&cx, &mut output));
                assert!(poll(relay.as_mut(), &waker).is_pending());
                if cancel {
                    cx.set_cancel_requested(true);
                    assert!(counter.0.load(Ordering::SeqCst) > 0);
                    assert!(matches!(
                        poll(relay.as_mut(), &waker),
                        Poll::Ready(Err(TransportError::Cancelled))
                    ));
                }
            }
            counter.0.store(0, Ordering::SeqCst);
            output.send(&live, &request(1)).unwrap();
            drop(consumer);
            producer.send(&live, &request(2)).unwrap();
            assert_eq!(counter.0.load(Ordering::SeqCst), 0);
            let next = ready(input.recv_async(&live)).unwrap();
            assert_eq!(request_id(next), RequestId::Number(2));
        }
    }

    #[test]
    fn forwarding_wakes_on_source_loss_without_closing_the_destination() {
        let cx = Cx::for_testing();
        let (producer, source) = create_memory_transport_pair_with_capacity(1);
        let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _out) = source.into_split();
        let (_in, mut output) = destination.into_split();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        {
            let mut relay = pin!(input.forward_to_async(&cx, &mut output));
            assert!(poll(relay.as_mut(), &waker).is_pending());
            drop(producer);
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                poll(relay.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(input.is_closed());
        assert!(!output.is_closed());
        output.send(&cx, &request(9)).unwrap();
        let delivered = ready(consumer.recv_async(&cx)).unwrap();
        assert_eq!(request_id(delivered), RequestId::Number(9));
    }

    #[test]
    fn forwarding_preserves_the_head_on_cancel_drop_and_retry() {
        let live = Cx::for_testing();
        let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
        let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _reverse_out) = source.into_split();
        let (mut reverse_in, mut output) = destination.into_split();
        let wire = br#"{"jsonrpc":"2.0","id":1,"result":{ "a":"\u0061", "n":1.20e+4 }}"#;
        ready(producer.reserve_send_async(&live))
            .unwrap()
            .send_frame(ReceivedTransportFrame::admit(wire.as_slice()).unwrap())
            .unwrap();
        output.send(&live, &request(0)).unwrap();
        let stopped = Cx::for_testing();
        {
            let mut relay = pin!(input.forward_to_async(&stopped, &mut output));
            assert!(poll(relay.as_mut(), Waker::noop()).is_pending());
            // The head has left the input queue. A second message can arrive
            // and the opposite direction can progress during backpressure.
            producer.send(&live, &request(2)).unwrap();
            consumer.send(&live, &request(3)).unwrap();
            assert_eq!(
                request_id(ready(reverse_in.recv_async(&live)).unwrap()),
                RequestId::Number(3)
            );
            stopped.set_cancel_requested(true);
            assert!(matches!(
                poll(relay.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert!(matches!(
            input.recv(&stopped),
            Err(TransportError::Cancelled)
        ));
        assert!(matches!(
            ready(input.recv_async(&stopped)),
            Err(TransportError::Cancelled)
        ));
        assert_eq!(ready(input.peek_source_async(&live)).unwrap(), wire);
        {
            let mut relay = pin!(input.forward_to_async(&live, &mut output));
            assert!(poll(relay.as_mut(), Waker::noop()).is_pending());
        }
        assert_eq!(ready(input.peek_source_async(&live)).unwrap(), wire);
        let first = ready(consumer.recv_async(&live)).unwrap();
        assert_eq!(request_id(first), RequestId::Number(0));
        ready(input.forward_to_async(&live, &mut output)).unwrap();
        let received = ready(consumer.recv_with_source_async(&live)).unwrap();
        assert_eq!(received.source(), wire);
        ready(input.forward_to_async(&live, &mut output)).unwrap();
        let second = ready(consumer.recv_async(&live)).unwrap();
        assert_eq!(request_id(second), RequestId::Number(2));
        assert_eq!(consumer.receiver.len(), 0);
    }

    #[test]
    fn forwarding_distinguishes_cancellation_at_dequeue_from_publication() {
        let live = Cx::for_testing();
        let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
        let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _out) = source.into_split();
        let (_in, mut output) = destination.into_split();
        producer.send(&live, &request(1)).unwrap();
        let second = request(2);
        {
            // Freeing the input slot wakes a producer that cancels the relay.
            let relay = Cx::for_testing();
            let waker = Waker::from(Arc::new(CancelOnWake(relay.clone())));
            let mut sending = pin!(producer.send_async(&live, &second));
            assert!(poll(sending.as_mut(), &waker).is_pending());
            assert!(matches!(
                ready(input.forward_to_async(&relay, &mut output)),
                Err(TransportError::Cancelled)
            ));
            assert!(relay.is_cancel_requested());
            assert_eq!(consumer.receiver.len(), 0);
            assert!(matches!(
                poll(sending.as_mut(), &waker),
                Poll::Ready(Ok(()))
            ));
        }
        {
            // Retrying that head wakes a consumer that cancels the relay.
            let relay = Cx::for_testing();
            let waker = Waker::from(Arc::new(CancelOnWake(relay.clone())));
            let mut receiving = pin!(consumer.recv_async(&live));
            assert!(poll(receiving.as_mut(), &waker).is_pending());
            ready(input.forward_to_async(&relay, &mut output)).unwrap();
            assert!(relay.is_cancel_requested());
            let Poll::Ready(Ok(first)) = poll(receiving.as_mut(), &waker) else {
                panic!("the first frame was already published");
            };
            assert_eq!(request_id(first), RequestId::Number(1));
        }
        ready(input.forward_to_async(&live, &mut output)).unwrap();
        let next = ready(consumer.recv_async(&live)).unwrap();
        assert_eq!(request_id(next), RequestId::Number(2));
        assert_eq!(consumer.receiver.len(), 0);
    }

    #[test]
    fn forwarding_respects_limits_and_all_receive_paths() {
        let cx = Cx::for_testing();
        let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _out) = source.into_split();
        let wire = br#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{ }}"#;
        let (destination, mut consumer) = MemoryTransportBuilder::new()
            .max_message_size(wire.len())
            .build();
        let (_in, mut output) = destination.into_split();
        let mut larger = wire.to_vec();
        larger.push(b' ');
        for path in 0..4 {
            ready(producer.reserve_send_async(&cx))
                .unwrap()
                .send_frame(ReceivedTransportFrame::admit(larger.clone()).unwrap())
                .unwrap();
            assert!(matches!(
                ready(input.forward_to_async(&cx, &mut output)),
                Err(TransportError::Codec(crate::CodecError::MessageTooLarge(n)))
                    if n == larger.len()
            ));
            assert_eq!(consumer.receiver.len(), 0);
            assert_eq!(
                ready(input.peek_source_async(&cx)).unwrap(),
                larger.as_slice()
            );
            producer.send(&cx, &request(8)).unwrap();
            let message = match path {
                0 => input.recv(&cx).unwrap(),
                1 => ready(input.recv_async(&cx)).unwrap(),
                2 => input.recv_with_source(&cx).unwrap().into_message(),
                _ => ready(input.recv_with_source_async(&cx))
                    .unwrap()
                    .into_message(),
            };
            assert_eq!(request_id(message), RequestId::Number(7));
            let later = ready(input.recv_async(&cx)).unwrap();
            assert_eq!(request_id(later), RequestId::Number(8));
        }
        ready(producer.reserve_send_async(&cx))
            .unwrap()
            .send_frame(ReceivedTransportFrame::admit(wire.as_slice()).unwrap())
            .unwrap();
        ready(input.forward_to_async(&cx, &mut output)).unwrap();
        let received = ready(consumer.recv_with_source_async(&cx)).unwrap();
        assert_eq!(received.source(), wire);
    }

    #[test]
    fn forwarding_recovers_the_frame_on_peer_loss_and_close_releases_it() {
        let cx = Cx::for_testing();
        let (mut producer, source) = create_memory_transport_pair_with_capacity(1);
        let (mut input, _out) = source.into_split();
        let (gone, peer) = create_memory_transport_pair_with_capacity(1);
        let (_rx, mut disconnected) = gone.into_split();
        drop(peer);
        // A destination already gone cannot strand the relay on idle input.
        assert!(matches!(
            ready(input.forward_to_async(&cx, &mut disconnected)),
            Err(TransportError::Closed)
        ));
        assert!(disconnected.is_closed());
        let (destination, mut consumer) = create_memory_transport_pair_with_capacity(1);
        let (_in, mut output) = destination.into_split();
        producer.send(&cx, &request(1)).unwrap();
        output.send(&cx, &request(0)).unwrap();
        {
            let mut relay = pin!(input.forward_to_async(&cx, &mut output));
            assert!(poll(relay.as_mut(), Waker::noop()).is_pending());
            consumer.close(&cx).unwrap();
            assert!(matches!(
                poll(relay.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(output.is_closed());
        assert!(!input.is_closed());
        // Loss after reservation returns the uncommitted value to this same
        // input half. A third destination can still accept that original head.
        let (late, peer) = create_memory_transport_pair_with_capacity(1);
        let (_rx, mut late_output) = late.into_split();
        let permit = ready(late_output.reserve_send_async(&cx)).unwrap();
        drop(peer);
        assert!(matches!(
            input.commit_staged(permit),
            Err(TransportError::Closed)
        ));
        assert!(late_output.is_closed());
        let (replacement, mut sink) = create_memory_transport_pair_with_capacity(1);
        let (_reply, mut retry) = replacement.into_split();
        ready(input.forward_to_async(&cx, &mut retry)).unwrap();
        let delivered = ready(sink.recv_async(&cx)).unwrap();
        assert_eq!(request_id(delivered), RequestId::Number(1));
        producer.send(&cx, &request(2)).unwrap();
        ready(input.peek_source_async(&cx)).unwrap();
        producer.send(&cx, &request(3)).unwrap();
        input.close(&cx).unwrap();
        assert!(input.staged.is_none());
        assert!(matches!(
            ready(input.forward_to_async(&cx, &mut retry)),
            Err(TransportError::Closed)
        ));
        assert_eq!(sink.receiver.len(), 0);
    }

    #[test]
    fn async_futures_are_send() {
        fn assert_send<T: Send>(_: T) {}
        let (mut client, server) = create_memory_transport_pair_with_capacity(1);
        let (mut recv, mut send) = server.into_split();
        let cx = Cx::for_testing();
        let message = request(1);
        assert_send(client.send_async(&cx, &message));
        assert_send(client.recv_async(&cx));
        assert_send(client.recv_with_source_async(&cx));
        assert_send(send.send_async(&cx, &message));
        assert_send(recv.recv_async(&cx));
        assert_send(recv.recv_with_source_async(&cx));
        assert_send(recv.peek_source_async(&cx));
        assert_send(recv.forward_to_async(&cx, &mut send));
    }

    #[test]
    fn reservation_owns_capacity_without_publishing_a_message() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let competing = client.sender.as_ref().unwrap().clone();
        let cx = Cx::for_testing();
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        assert_eq!(server.receiver.len(), 0);
        let other = encode_message(&Codec::new(), &request(2)).unwrap();
        assert!(matches!(
            competing.try_send(other),
            Err(mpsc::SendError::Full(_))
        ));
        permit.send(&request(1)).unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(1));
    }

    #[test]
    fn dropping_or_aborting_permits_releases_capacity_without_sending() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        drop(permit);
        assert_eq!(server.receiver.len(), 0);
        ready(client.reserve_send_async(&cx)).unwrap().abort();
        assert_eq!(server.receiver.len(), 0);
        ready(client.reserve_send_async(&cx))
            .unwrap()
            .send(&request(3))
            .unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(3));
    }

    #[test]
    fn reserved_send_commits_even_if_context_is_cancelled_after_reservation() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        cx.set_cancel_requested(true);
        permit.send(&request(4)).unwrap();
        let live = Cx::for_testing();
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(4)
        );
        assert!(!client.is_closed());
    }

    #[test]
    fn cancelled_reservation_never_claims_capacity() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        cx.set_cancel_requested(true);
        assert!(matches!(
            ready(client.reserve_send_async(&cx)),
            Err(TransportError::Cancelled)
        ));
        assert!(!client.is_closed());
        let live = Cx::for_testing();
        ready(client.reserve_send_async(&live))
            .unwrap()
            .send(&request(5))
            .unwrap();
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(5)
        );
    }

    #[test]
    fn pending_reservation_cancellation_and_drop_remove_their_waiters() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let cancelled = Cx::for_testing();
        client.send(&live, &request(1)).unwrap();
        {
            let mut reservation = pin!(client.reserve_send_async(&cancelled));
            assert!(poll(reservation.as_mut(), Waker::noop()).is_pending());
            cancelled.set_cancel_requested(true);
            assert!(matches!(
                poll(reservation.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        {
            let mut reservation = pin!(client.reserve_send_async(&live));
            assert!(poll(reservation.as_mut(), Waker::noop()).is_pending());
        }
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(1)
        );
        ready(client.reserve_send_async(&live))
            .unwrap()
            .send(&request(6))
            .unwrap();
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(6)
        );
    }

    #[test]
    fn reserved_send_snapshots_staged_and_queued_ingress_without_consuming_it() {
        let (client, mut server) = create_memory_transport_pair_with_capacity(1);
        let (mut recv, mut send) = client.into_split();
        let cx = Cx::for_testing();
        ready(server.send_async(&cx, &request(1))).unwrap();
        ready(recv.peek_source_async(&cx)).unwrap();
        ready(server.send_async(&cx, &request(2))).unwrap();
        let mut invalid = JsonRpcResponse::success(RequestId::Number(3), serde_json::Value::Null);
        invalid.result = None;
        let permit = ready(send.reserve_send_async(&cx)).unwrap();
        assert!(matches!(
            permit.send_with_ingress_snapshot(&JsonRpcMessage::Response(invalid), &recv),
            Err(TransportError::Codec(_))
        ));
        assert!(server.receiver.is_empty());
        assert!(!send.is_closed());
        let permit = ready(send.reserve_send_async(&cx)).unwrap();
        let waiting = permit.send_with_ingress_snapshot(&request(3), &recv);
        assert_eq!(waiting.unwrap(), 2);
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(3));
        for id in [1, 2] {
            let message = ready(recv.recv_async(&cx)).unwrap();
            assert_eq!(request_id(message), RequestId::Number(id));
        }

        // An inbound reservation holds capacity but has no frame yet.
        let (mut peer_recv, mut peer_send) = server.into_split();
        let incoming = ready(peer_send.reserve_send_async(&cx)).unwrap();
        let permit = ready(send.reserve_send_async(&cx)).unwrap();
        let waiting = permit.send_with_ingress_snapshot(&request(4), &recv);
        assert_eq!(waiting.unwrap(), 0);
        incoming.send(&request(5)).unwrap();
        let sent = ready(peer_recv.recv_async(&cx)).unwrap();
        assert_eq!(request_id(sent), RequestId::Number(4));
        let reply = ready(recv.recv_async(&cx)).unwrap();
        assert_eq!(request_id(reply), RequestId::Number(5));

        // A refused publication cannot claim a snapshot or discard input.
        ready(peer_send.send_async(&cx, &request(6))).unwrap();
        let permit = ready(send.reserve_send_async(&cx)).unwrap();
        peer_recv.close(&cx).unwrap();
        assert!(matches!(
            permit.send_with_ingress_snapshot(&request(7), &recv),
            Err(TransportError::Closed)
        ));
        assert!(send.is_closed());
        let retained = ready(recv.recv_async(&cx)).unwrap();
        assert_eq!(request_id(retained), RequestId::Number(6));
    }

    #[test]
    fn split_reservation_waits_for_capacity_without_blocking_ingress() {
        let (client, mut server) = create_memory_transport_pair_with_capacity(1);
        let (mut recv, mut send) = client.into_split();
        let cx = Cx::for_testing();
        send.send(&cx, &request(1)).unwrap();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut reservation = pin!(send.reserve_send_async(&cx));
        assert!(poll(reservation.as_mut(), &waker).is_pending());

        ready(server.send_async(&cx, &request(7))).unwrap();
        assert_eq!(
            request_id(ready(recv.recv_async(&cx)).unwrap()),
            RequestId::Number(7)
        );
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(1));
        assert!(counter.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(Ok(permit)) = poll(reservation.as_mut(), &waker) else {
            panic!("draining the peer must wake and admit the reservation");
        };
        permit.send(&request(8)).unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(8));
    }

    #[test]
    fn invalid_reserved_message_releases_slot_and_preserves_endpoint() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let mut invalid = JsonRpcResponse::success(RequestId::Number(1), serde_json::Value::Null);
        invalid.result = None;
        let invalid = JsonRpcMessage::Response(invalid);
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        assert!(matches!(
            permit.send(&invalid),
            Err(TransportError::Codec(_))
        ));
        assert!(!client.is_closed());
        assert_eq!(server.receiver.len(), 0);
        ready(client.send_async(&cx, &request(9))).unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(9));
    }

    #[test]
    fn oversized_reserved_message_releases_slot_and_keeps_the_source_limit() {
        let message = request(1);
        let size = match &message {
            JsonRpcMessage::Request(request) => serde_json::to_vec(request).unwrap().len(),
            JsonRpcMessage::Response(_) => unreachable!(),
        };
        let (mut client, mut server) = MemoryTransportBuilder::new().max_message_size(size).build();
        let cx = Cx::for_testing();
        let large = JsonRpcMessage::Request(JsonRpcRequest::new("x".repeat(size), None, 1_i64));
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        assert!(matches!(
            permit.send(&large),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(_)))
        ));
        assert!(!client.is_closed());
        assert_eq!(server.receiver.len(), 0);
        ready(client.reserve_send_async(&cx))
            .unwrap()
            .send(&message)
            .unwrap();
        assert_eq!(request_id(server.recv(&cx).unwrap()), RequestId::Number(1));
    }

    #[test]
    fn peer_closure_after_reservation_refuses_commit_and_latches_closed() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let permit = ready(client.reserve_send_async(&cx)).unwrap();
        server.close(&cx).unwrap();
        assert!(matches!(
            permit.send(&request(10)),
            Err(TransportError::Closed)
        ));
        assert!(client.is_closed());
        cx.set_cancel_requested(true);
        assert!(matches!(
            ready(client.reserve_send_async(&cx)),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn peer_closure_wakes_pending_reservation_and_latches_closed() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (_recv, mut send) = client.into_split();
        let (mut peer_recv, _peer_send) = server.into_split();
        let cx = Cx::for_testing();
        send.send(&cx, &request(1)).unwrap();
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        {
            let mut reservation = pin!(send.reserve_send_async(&cx));
            assert!(poll(reservation.as_mut(), &waker).is_pending());
            peer_recv.close(&cx).unwrap();
            assert!(counter.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                poll(reservation.as_mut(), &waker),
                Poll::Ready(Err(TransportError::Closed))
            ));
        }
        assert!(send.is_closed());
    }

    #[test]
    fn reservation_on_explicitly_closed_endpoint_precedes_cancellation() {
        let (mut client, server) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        client.close(&cx).unwrap();
        cx.set_cancel_requested(true);
        assert!(matches!(
            ready(client.reserve_send_async(&cx)),
            Err(TransportError::Closed)
        ));
        let (_recv, mut send) = server.into_split();
        send.close(&cx).unwrap();
        assert!(matches!(
            ready(send.reserve_send_async(&cx)),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn send_permits_and_reservation_futures_are_send() {
        fn assert_type_send<T: Send>() {}
        fn assert_future_send<T: Future + Send>(_: T) {}
        assert_type_send::<MemorySendPermit<'static>>();
        let (mut client, server) = create_memory_transport_pair_with_capacity(1);
        let (_recv, mut send) = server.into_split();
        let cx = Cx::for_testing();
        assert_future_send(client.reserve_send_async(&cx));
        assert_future_send(send.reserve_send_async(&cx));
    }

    fn stopped_contexts() -> [Cx; 4] {
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        [
            cancelled,
            Cx::for_testing_with_budget(
                asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
            ),
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(0)),
            Cx::for_testing_with_budget(asupersync::Budget::new().with_cost_quota(0)),
        ]
    }

    #[test]
    fn async_send_budget_checkpoint_precedes_encoding_without_mutating_queue() {
        for stopped in stopped_contexts() {
            let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
            let live = Cx::for_testing();
            client.send(&live, &request(81)).unwrap();
            let mut invalid =
                JsonRpcResponse::success(RequestId::Number(82), serde_json::Value::Null);
            invalid.result = None;
            let invalid = JsonRpcMessage::Response(invalid);
            assert!(matches!(
                ready(client.send_async(&stopped, &invalid)),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(server.receiver.len(), 1);
            assert!(!client.is_closed());
            assert!(matches!(
                ready(client.send_async(&live, &invalid)),
                Err(TransportError::Codec(_))
            ));
            assert_eq!(server.receiver.len(), 1);
            assert_eq!(
                request_id(ready(server.recv_async(&live)).unwrap()),
                RequestId::Number(81)
            );
            ready(client.send_async(&live, &request(83))).unwrap();
            assert_eq!(
                request_id(ready(server.recv_async(&live)).unwrap()),
                RequestId::Number(83)
            );
        }
    }

    #[test]
    fn async_masked_split_round_trip_preserves_source_and_defers_stops() {
        for stopped in stopped_contexts() {
            let (client, server) = create_memory_transport_pair_with_capacity(1);
            let (_client_recv, mut send) = client.into_split();
            let (mut recv, _server_send) = server.into_split();
            let request = JsonRpcRequest::new("masked/async", None, 84_i64);
            let expected = Codec::new().encode_request(&request).unwrap();
            let message = JsonRpcMessage::Request(request);
            assert!(matches!(
                ready(send.send_async(&stopped, &message)),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(recv.receiver.as_ref().unwrap().len(), 0);
            stopped.masked(|| ready(send.send_async(&stopped, &message)).unwrap());
            assert!(matches!(
                ready(recv.recv_with_source_async(&stopped)),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(recv.receiver.as_ref().unwrap().len(), 1);
            stopped.masked(|| {
                let frame = ready(recv.recv_with_source_async(&stopped)).unwrap();
                assert_eq!(frame.source(), expected.strip_suffix(b"\n").unwrap());
                assert_eq!(request_id(frame.into_message()), RequestId::Number(84));
            });
            assert_eq!(recv.receiver.as_ref().unwrap().len(), 0);
            assert!(!send.is_closed());
            assert!(!recv.is_closed());
            assert!(matches!(
                ready(recv.recv_async(&stopped)),
                Err(TransportError::Cancelled)
            ));
        }
    }

    #[test]
    fn async_masked_reservation_commits_after_mask_exits() {
        for stopped in stopped_contexts() {
            let (client, mut server) = create_memory_transport_pair_with_capacity(1);
            let (_recv, mut send) = client.into_split();
            assert!(matches!(
                ready(send.reserve_send_async(&stopped)),
                Err(TransportError::Cancelled)
            ));
            let permit = stopped.masked(|| ready(send.reserve_send_async(&stopped)).unwrap());
            assert_eq!(server.receiver.len(), 0);
            assert!(stopped.checkpoint().is_err());
            // The reservation succeeded under the mask. Ending that mask is
            // not permission to report an already admitted commit as cancelled.
            permit.send(&request(85)).unwrap();
            let live = Cx::for_testing();
            assert_eq!(
                request_id(ready(server.recv_async(&live)).unwrap()),
                RequestId::Number(85)
            );
            assert!(matches!(
                ready(send.reserve_send_async(&stopped)),
                Err(TransportError::Cancelled)
            ));
            assert!(!send.is_closed());
            ready(send.reserve_send_async(&live))
                .unwrap()
                .send(&request(86))
                .unwrap();
            assert_eq!(
                request_id(ready(server.recv_async(&live)).unwrap()),
                RequestId::Number(86)
            );
        }
    }

    #[test]
    fn async_masked_pending_send_cancels_after_unmask_without_leaking_capacity() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        client.send(&live, &request(87)).unwrap();
        let second = request(88);
        {
            let mut sending = pin!(client.send_async(&stopped, &second));
            stopped.masked(|| assert!(poll(sending.as_mut(), Waker::noop()).is_pending()));
            assert!(matches!(
                poll(sending.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert_eq!(server.receiver.len(), 1);
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(87)
        );
        ready(client.send_async(&live, &request(89))).unwrap();
        assert_eq!(
            request_id(server.recv(&live).unwrap()),
            RequestId::Number(89)
        );
        assert_eq!(server.receiver.len(), 0);
        assert!(!client.is_closed());
    }

    #[test]
    fn async_masked_pending_receive_cancels_after_unmask_without_consuming() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        {
            let mut receiving = pin!(server.recv_with_source_async(&stopped));
            stopped.masked(|| assert!(poll(receiving.as_mut(), Waker::noop()).is_pending()));
            ready(client.send_async(&live, &request(90))).unwrap();
            assert!(matches!(
                poll(receiving.as_mut(), Waker::noop()),
                Poll::Ready(Err(TransportError::Cancelled))
            ));
        }
        assert_eq!(server.receiver.len(), 1);
        assert_eq!(
            request_id(ready(server.recv_async(&live)).unwrap()),
            RequestId::Number(90)
        );
        assert_eq!(server.receiver.len(), 0);
        assert!(!server.is_closed());
    }
}
