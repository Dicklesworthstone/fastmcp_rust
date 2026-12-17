//! In-memory transport for testing MCP servers without subprocess spawning.
//!
//! This module provides a channel-based transport for direct client-server
//! communication within the same process. Essential for unit testing MCP
//! servers without network/IO overhead.
//!
//! # Overview
//!
//! The [`MemoryTransport`] uses asupersync channels to enable bidirectional
//! message passing between client and server. Create a pair using
//! [`create_memory_transport_pair`] which returns connected client and server
//! transports.
//!
//! # Example
//!
//! ```ignore
//! use fastmcp_transport::memory::create_memory_transport_pair;
//! use fastmcp_transport::Transport;
//! use asupersync::Cx;
//!
//! // Create connected pair
//! let (client_transport, server_transport) = create_memory_transport_pair();
//!
//! // Use in separate threads/tasks
//! // Client sends, server receives (and vice versa)
//! let cx = Cx::for_testing();
//! let request = JsonRpcRequest::new("test", None, 1i64);
//! client_transport.send_request(&cx, &request)?;
//!
//! // Server receives the message
//! let msg = server_transport.recv(&cx)?;
//! ```
//!
//! # Testing Servers
//!
//! The primary use case is testing servers without subprocess spawning:
//!
//! ```ignore
//! use fastmcp_transport::memory::{create_memory_transport_pair, MemoryTransport};
//! use std::thread;
//!
//! let (mut client, mut server) = create_memory_transport_pair();
//!
//! // Spawn server handler in a thread
//! let server_handle = thread::spawn(move || {
//!     // Pass server transport to your server's run loop
//!     run_server_with_transport(server);
//! });
//!
//! // Use client to test
//! let cx = Cx::for_testing();
//! client.send_request(&cx, &init_request)?;
//! let response = client.recv(&cx)?;
//! assert!(matches!(response, JsonRpcMessage::Response(_)));
//! ```

/// Awaitable, source-preserving operations on bounded memory endpoints.
pub mod asynchronous;

use std::time::Duration;

use asupersync::{Cx, channel::mpsc};
use fastmcp_protocol::JsonRpcMessage;

use crate::{
    ClientTransportRecvHalf, Codec, ReceivedTransportFrame, Transport, TransportError,
    TransportRecvHalf, TransportSendError, TransportSendHalf,
};

/// Default timeout for recv operations when polling for cancellation.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Smallest polling interval admitted by the synchronous transport adapter.
///
/// A zero interval turns an empty receive loop into a hot spin. The transport
/// keeps this polling interval for synchronous callers. Async operations use
/// channel wakers instead and do not sleep or consult this interval.
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(1);

fn normalize_poll_interval(interval: Duration) -> Duration {
    interval.max(MIN_POLL_INTERVAL)
}

fn send_memory_message(
    sender: &mut Option<mpsc::Sender<ChannelFrame>>,
    codec: &Codec,
    closed: &mut bool,
    cx: &Cx,
    message: &JsonRpcMessage,
) -> Result<(), TransportError> {
    if *closed || sender.is_none() {
        return Err(TransportError::Closed);
    }
    // A raw cancellation flag ignores masking and does not enforce budgets.
    // Stop before encoding, retaining the precise cancellation reason on Cx.
    cx.checkpoint().map_err(|_| TransportError::Cancelled)?;

    // Share bounded encoding with async sends, without copying the serialized
    // source into a second allocation before queueing it.
    let queued = asynchronous::encode_message(codec, message)?;

    // Encoding may have consumed the remaining budget. This is the final
    // checkpoint before publication: a successful try_send must stay success.
    cx.checkpoint().map_err(|_| TransportError::Cancelled)?;
    match sender
        .as_ref()
        .ok_or(TransportError::Closed)?
        .try_send(queued)
    {
        Ok(()) => Ok(()),
        Err(mpsc::SendError::Disconnected(_)) => {
            // A disconnected peer is terminal. Drop our sender now so
            // subsequent calls deterministically report Closed without
            // revalidating or cloning another message.
            *closed = true;
            sender.take();
            Err(TransportError::Closed)
        }
        Err(mpsc::SendError::Cancelled(_)) => Err(TransportError::Cancelled),
        Err(mpsc::SendError::Full(_)) => Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "memory transport queue is full",
        ))),
    }
}

pub(super) fn admit_memory_source(
    source: Box<[u8]>,
    max_message_size: usize,
) -> Result<ReceivedTransportFrame, TransportError> {
    if source.len() > max_message_size {
        return Err(TransportError::Codec(crate::CodecError::MessageTooLarge(
            source.len(),
        )));
    }
    ReceivedTransportFrame::admit(source)
}

fn recv_memory_source(
    receiver: &mut mpsc::Receiver<ChannelFrame>,
    closed: &mut bool,
    poll_interval: Duration,
    cx: &Cx,
) -> Result<Box<[u8]>, TransportError> {
    if *closed {
        return Err(TransportError::Closed);
    }

    // Ready frames need no waiter. Never checkpoint after dequeuing, since the
    // peer may have observed the freed slot and the input is already committed.
    cx.checkpoint().map_err(|_| TransportError::Cancelled)?;
    let result = match receiver.try_recv() {
        Err(mpsc::RecvError::Empty) => wait_for_memory_frame(receiver, cx, poll_interval),
        ready => ready,
    };
    match result {
        Ok(frame) => Ok(frame.source),
        Err(mpsc::RecvError::Disconnected) => {
            *closed = true;
            Err(TransportError::Closed)
        }
        Err(mpsc::RecvError::Cancelled) => Err(TransportError::Cancelled),
        Err(mpsc::RecvError::Empty) => Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "memory transport queue is empty",
        ))),
    }
}

// A private, one-slot wake signal coalesces notifications, including a wake
// delivered between poll and wait. It cannot consume the thread's park token
// or a signal belonging to an enclosing executor.
struct MemoryReceiveWake(std::sync::mpsc::SyncSender<()>);

impl std::task::Wake for MemoryReceiveWake {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        let _ = self.0.try_send(());
    }
}

fn wait_for_memory_frame(
    receiver: &mut mpsc::Receiver<ChannelFrame>,
    cx: &Cx,
    poll_interval: Duration,
) -> Result<ChannelFrame, mpsc::RecvError> {
    use std::task::{Context, Poll, Waker};

    let (signal, wakeups) = std::sync::mpsc::sync_channel(1);
    let waker = Waker::from(std::sync::Arc::new(MemoryReceiveWake(signal)));
    let mut task = Context::from_waker(&waker);
    let (_keep_open, mut cancellation) = asupersync::channel::oneshot::channel::<()>();
    let mut cancelled = std::pin::pin!(cancellation.recv(cx));
    let mut receiving = std::pin::pin!(receiver.recv(cx));
    loop {
        cx.checkpoint().map_err(|_| mpsc::RecvError::Cancelled)?;
        if cancelled.as_mut().poll(&mut task).is_ready() {
            return Err(mpsc::RecvError::Cancelled);
        }
        if let Poll::Ready(frame) = receiving.as_mut().poll(&mut task) {
            return frame;
        }
        // Synchronous callers can have a deadline without a timer driver.
        // Wake for that deadline as well as channel activity and cancellation.
        let mut delay = poll_interval;
        if let Some(deadline) = cx.budget().deadline {
            let now = cx.now();
            if deadline > now {
                delay = delay.min(Duration::from_nanos(deadline.duration_since(now)));
            } else {
                // An expired, masked context can still perform cleanup. Check
                // once, then wait normally instead of spinning on a zero delay.
                cx.checkpoint().map_err(|_| mpsc::RecvError::Cancelled)?;
            }
        }
        let _ = wakeups.recv_timeout(delay);
    }
}

fn close_memory_receiver(receiver: &mut Option<mpsc::Receiver<ChannelFrame>>, closed: &mut bool) {
    *closed = true;
    let Some(mut receiver) = receiver.take() else {
        return;
    };

    receiver.close();
    // asupersync channel closure intentionally retains queued values for
    // receivers that want to finish draining. A transport close is a hard
    // terminal boundary, so release those potentially large messages now.
    while receiver.try_recv().is_ok() {}
}

/// One validated JSON-RPC frame carried across a caller-supplied or in-memory
/// bounded channel.
///
/// A typed send commits the bounded encoding of its message. Forwarding an
/// admitted frame commits its original document instead. The receiver derives
/// the message and exact body token from the same immutable bytes in both cases.
///
/// Callers integrating an external bounded channel pair (such as an in-process
/// IPC or Nerve bus built on `asupersync::channel::mpsc`) can construct
/// [`ChannelFrame`] values directly and wire endpoints via
/// [`MemoryTransport::from_channels`].
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelFrame {
    pub(super) source: Box<[u8]>,
}

// Channel send errors retain the unsent frame and include it in Debug output.
impl std::fmt::Debug for ChannelFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelFrame")
            .field("source_bytes", &self.len())
            .finish_non_exhaustive()
    }
}

impl ChannelFrame {
    /// Encodes a typed JSON-RPC message into a validated channel frame using
    /// the default maximum message size.
    pub fn encode(message: &JsonRpcMessage) -> Result<Self, TransportError> {
        let codec = Codec::new();
        asynchronous::encode_message(&codec, message)
    }

    /// Encodes a typed JSON-RPC message into a validated channel frame with an
    /// explicit maximum document size in bytes.
    pub fn encode_with_max_size(
        message: &JsonRpcMessage,
        max_message_size: usize,
    ) -> Result<Self, TransportError> {
        let mut codec = Codec::new();
        codec.set_max_message_size(max_message_size);
        asynchronous::encode_message(&codec, message)
    }

    /// Converts an already-admitted [`ReceivedTransportFrame`] into a
    /// [`ChannelFrame`] without reserializing its JSON bytes.
    #[must_use]
    pub fn from_frame(frame: ReceivedTransportFrame) -> Self {
        let (_, source) = frame.into_parts();
        Self { source }
    }

    /// Validates and frames raw JSON-RPC document bytes under the default
    /// maximum message size.
    ///
    /// Rejects empty inputs, embedded CR/LF line breaks, oversized payloads,
    /// and malformed JSON-RPC envelopes before queueing.
    pub fn from_json_bytes(bytes: impl Into<Box<[u8]>>) -> Result<Self, TransportError> {
        Self::from_json_bytes_with_max_size(bytes, Codec::new().max_message_size())
    }

    /// Validates and frames raw JSON-RPC document bytes under an explicit
    /// maximum document size in bytes.
    ///
    /// Rejects empty inputs, embedded CR/LF line breaks, payloads exceeding
    /// either `max_message_size` or [`crate::MAX_CLIENT_TRANSPORT_SOURCE_BYTES`],
    /// and malformed JSON-RPC envelopes before queueing.
    pub fn from_json_bytes_with_max_size(
        bytes: impl Into<Box<[u8]>>,
        max_message_size: usize,
    ) -> Result<Self, TransportError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "channel frame must not be empty",
            )));
        }
        if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "channel frame must not contain embedded CR/LF line breaks",
            )));
        }
        if bytes.len() > max_message_size {
            return Err(TransportError::Codec(crate::CodecError::MessageTooLarge(
                bytes.len(),
            )));
        }
        let admitted = ReceivedTransportFrame::admit(bytes)?;
        Ok(Self::from_frame(admitted))
    }

    /// Returns the exact committed JSON document bytes without a trailing
    /// newline.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.source
    }

    /// Consumes this frame and returns its committed JSON document bytes.
    #[must_use]
    pub fn into_bytes(self) -> Box<[u8]> {
        self.source
    }

    /// Returns the byte length of the framed JSON document.
    #[must_use]
    pub fn len(&self) -> usize {
        self.source.len()
    }

    /// Returns whether the framed document is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.source.is_empty()
    }

    /// Decodes this frame into a typed [`JsonRpcMessage`].
    pub fn decode(&self) -> Result<JsonRpcMessage, TransportError> {
        ReceivedTransportFrame::admit(self.source.clone()).map(ReceivedTransportFrame::into_message)
    }

    /// Converts this frame into a [`ReceivedTransportFrame`] preserving exact
    /// source spans.
    pub fn into_received_frame(self) -> Result<ReceivedTransportFrame, TransportError> {
        ReceivedTransportFrame::admit(self.source)
    }
}

/// Bounded sender half carrying [`ChannelFrame`] values.
pub type ChannelSender = mpsc::Sender<ChannelFrame>;

/// Bounded receiver half carrying [`ChannelFrame`] values.
pub type ChannelReceiver = mpsc::Receiver<ChannelFrame>;

/// Creates one bounded directional channel for [`ChannelFrame`] values.
///
/// Use two directional channels with [`MemoryTransport::from_channels`] when
/// wiring MCP client and server endpoints onto caller-owned channels.
///
/// # Panics
///
/// Panics if `capacity` is zero.
#[must_use]
pub fn channel(capacity: usize) -> (ChannelSender, ChannelReceiver) {
    mpsc::channel(capacity)
}

/// In-memory transport using channels for message passing.
///
/// This transport enables direct communication between a client and server
/// without any network or I/O overhead. Messages are passed through
/// bounded MPSC channels.
///
/// # Thread Safety
///
/// The transport is `Send` and can be passed to other threads, but it is
/// not `Sync`. Each endpoint (client/server) should be used from a single
/// thread at a time.
///
/// # Cancellation
///
/// Synchronous operations checkpoint the caller's context before publication
/// or dequeue, observing cancellation masks and deadline, poll, and cost
/// budgets. Waiting receives wake on messages, peer closure, or cancellation.
/// They also recheck the caller's budget at the configured poll interval.
/// The [`Self::recv_async`] and [`Self::send_async`]
/// methods instead await channel readiness without blocking the executor.
///
/// # Half-close
///
/// A split peer can finish sending requests and still receive replies.
/// Receiving EOF closes only ingress. Likewise, a disconnected writer
/// leaves committed input readable. [`Transport::close`] ends both directions
/// immediately and discards unread input.
pub struct MemoryTransport {
    /// Channel for sending messages to the peer.
    sender: Option<mpsc::Sender<ChannelFrame>>,
    /// Channel for receiving messages from the peer.
    receiver: mpsc::Receiver<ChannelFrame>,
    /// Codec for typed validation and serialized-size admission.
    codec: Codec,
    recv_closed: bool,
    send_closed: bool,
    /// Poll interval for cancellation checks during recv.
    poll_interval: Duration,
}

impl std::fmt::Debug for MemoryTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTransport")
            .field("closed", &self.is_closed())
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl MemoryTransport {
    /// Creates a new memory transport from caller-supplied bounded channel
    /// endpoints.
    ///
    /// Both halves carry validated [`ChannelFrame`] documents. The transport
    /// preserves the caller channels' backpressure capacity, enforces the
    /// configured [`Self::with_max_message_size`] ceiling symmetrically on
    /// send and receive, and propagates peer disconnection and `Cx`
    /// cancellation without spawning background tasks.
    #[must_use]
    pub fn from_channels(sender: ChannelSender, receiver: ChannelReceiver) -> Self {
        Self {
            sender: Some(sender),
            receiver,
            codec: Codec::new(),
            recv_closed: false,
            send_closed: false,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    /// Sets the poll interval for cancellation checks during recv.
    ///
    /// Channel readiness and cancellation wake an idle receiver immediately.
    /// This interval bounds checks for other budget changes. It defaults to
    /// 50ms and is clamped to a minimum of 1ms.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = normalize_poll_interval(interval);
        self
    }

    /// Sets the maximum document bytes admitted on outbound and inbound frames.
    ///
    /// Outbound sends and inbound receives exceeding either this bound or
    /// [`crate::MAX_CLIENT_TRANSPORT_SOURCE_BYTES`] fail with
    /// [`crate::CodecError::MessageTooLarge`].
    #[must_use]
    pub fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.codec.set_max_message_size(max_message_size);
        self
    }

    /// Returns the configured maximum document size in bytes.
    #[must_use]
    pub fn max_message_size(&self) -> usize {
        self.codec.max_message_size()
    }

    /// Returns whether both directions have ended after observing a disconnect
    /// or explicitly closing this endpoint.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        if self.recv_closed {
            return self.send_closed || self.sender.as_ref().is_none_or(mpsc::Sender::is_closed);
        }
        // Losing the last sender still leaves its committed queue readable.
        self.send_closed && self.receiver.is_closed() && self.receiver.is_empty()
    }

    // Once either direction has observed peer loss, a fully disconnected
    // endpoint must still report Closed ahead of cancellation in both APIs.
    fn check_open(&self) -> Result<(), TransportError> {
        if self.is_closed() {
            Err(TransportError::Closed)
        } else {
            Ok(())
        }
    }

    /// Receives one typed message together with its exact committed JSON source.
    ///
    /// This is the synchronous counterpart to [`Self::recv_with_source_async`].
    /// It uses the same bounded ingress admission as the split receive half,
    /// preserving result member order and number lexemes without reserializing
    /// the decoded message. Cancellation before dequeue leaves the frame queued.
    pub fn recv_with_source(&mut self, cx: &Cx) -> Result<ReceivedTransportFrame, TransportError> {
        self.check_open()?;
        let source = recv_memory_source(
            &mut self.receiver,
            &mut self.recv_closed,
            self.poll_interval,
            cx,
        )?;
        admit_memory_source(source, self.codec.max_message_size())
    }

    /// Separates bounded memory ingress from independently owned egress.
    ///
    /// Both halves preserve this endpoint's channel capacity, typed-message
    /// admission, and cancellation behavior. The same pair of half types is
    /// used for either the client or server endpoint because memory transport
    /// directions are symmetric.
    #[must_use]
    pub fn into_split(self) -> (MemoryRecvHalf, MemorySendHalf) {
        let closed = self.is_closed();
        let Self {
            sender,
            receiver,
            codec,
            recv_closed,
            send_closed,
            poll_interval,
        } = self;
        let max_message_size = codec.max_message_size();

        (
            MemoryRecvHalf {
                receiver: Some(receiver),
                staged: None,
                max_message_size,
                closed: closed || recv_closed,
                poll_interval,
            },
            MemorySendHalf {
                sender,
                codec,
                closed: closed || send_closed,
            },
        )
    }
}

impl Transport for MemoryTransport {
    fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
        self.check_open()?;
        send_memory_message(
            &mut self.sender,
            &self.codec,
            &mut self.send_closed,
            cx,
            message,
        )
    }

    fn send_with_commit_status(
        &mut self,
        cx: &Cx,
        message: &JsonRpcMessage,
    ) -> Result<(), TransportSendError> {
        // Both checkpoints precede the atomic try_send. Successful queue
        // publication has no later checkpoint and cannot become cancellation.
        match self.send(cx, message) {
            Err(TransportError::Cancelled) => Err(TransportSendError::CancelledBeforeCommit),
            // The only I/O error on this send path is try_send(Full).
            // No part of the queued frame can have reached the receiver.
            Err(TransportError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                Err(TransportSendError::BackpressureBeforeCommit(error))
            }
            result => result.map_err(TransportSendError::Uncertain),
        }
    }

    fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source(cx)
            .map(ReceivedTransportFrame::into_message)
    }

    fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
        self.recv_closed = true;
        self.send_closed = true;
        self.sender.take();
        self.receiver.close();
        // asupersync channel closure intentionally retains queued values for
        // receivers that want to finish draining. A transport close is a hard
        // terminal boundary, so release those potentially large messages now.
        while self.receiver.try_recv().is_ok() {}
        Ok(())
    }
}

/// Independently owned bounded memory ingress.
///
/// This receive half is symmetric for client and server endpoints. Dropping or
/// closing it releases the underlying receiver, so the peer's matching send
/// half observes a terminal channel on its next send attempt.
pub struct MemoryRecvHalf {
    receiver: Option<mpsc::Receiver<ChannelFrame>>,
    // An inspected frame stays here while a relay waits for outbound capacity.
    // Keep just its admitted bytes, and deliver it before the next queue entry.
    staged: Option<ChannelFrame>,
    max_message_size: usize,
    closed: bool,
    poll_interval: Duration,
}

impl std::fmt::Debug for MemoryRecvHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRecvHalf")
            .field("closed", &self.closed)
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl MemoryRecvHalf {
    /// Returns whether this receive half has entered a terminal state.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed || self.receiver.is_none()
    }

    fn take_staged(&mut self, cx: &Cx) -> Result<Option<ChannelFrame>, TransportError> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        if self.staged.is_some() {
            cx.checkpoint().map_err(|_| TransportError::Cancelled)?;
        }
        Ok(self.staged.take())
    }
}

impl TransportRecvHalf for MemoryRecvHalf {
    fn recv(&mut self, cx: &Cx) -> Result<JsonRpcMessage, TransportError> {
        self.recv_with_source(cx)
            .map(ReceivedTransportFrame::into_message)
    }

    fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
        self.staged = None;
        close_memory_receiver(&mut self.receiver, &mut self.closed);
        Ok(())
    }
}

impl ClientTransportRecvHalf for MemoryRecvHalf {
    fn recv_with_source(&mut self, cx: &Cx) -> Result<ReceivedTransportFrame, TransportError> {
        if let Some(frame) = self.take_staged(cx)? {
            return admit_memory_source(frame.source, self.max_message_size);
        }

        let receiver = self.receiver.as_mut().ok_or(TransportError::Closed)?;
        let source = recv_memory_source(receiver, &mut self.closed, self.poll_interval, cx)?;
        admit_memory_source(source, self.max_message_size)
    }
}

/// Independently owned bounded memory egress.
///
/// This send half is symmetric for client and server endpoints. It checks the
/// caller context before the nonblocking channel commit, retaining the exact
/// cancellation contract of [`MemoryTransport::send`].
pub struct MemorySendHalf {
    sender: Option<mpsc::Sender<ChannelFrame>>,
    codec: Codec,
    closed: bool,
}

impl std::fmt::Debug for MemorySendHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySendHalf")
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl MemorySendHalf {
    /// Returns the configured document size limit in bytes, excluding the
    /// delimiter. The fixed [source ceiling](crate::MAX_CLIENT_TRANSPORT_SOURCE_BYTES)
    /// also applies to every send.
    #[must_use]
    pub fn max_message_size(&self) -> usize {
        self.codec.max_message_size()
    }

    /// Returns whether this send half has entered a terminal state.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed || self.sender.is_none()
    }
}

impl TransportSendHalf for MemorySendHalf {
    fn send(&mut self, cx: &Cx, message: &JsonRpcMessage) -> Result<(), TransportError> {
        send_memory_message(&mut self.sender, &self.codec, &mut self.closed, cx, message)
    }

    fn close(&mut self, _cx: &Cx) -> Result<(), TransportError> {
        self.closed = true;
        self.sender.take();
        Ok(())
    }
}

/// Creates a connected pair of memory transports.
///
/// Returns `(client, server)` transports where:
/// - Messages sent on `client` are received on `server`
/// - Messages sent on `server` are received on `client`
///
/// # Channel Capacity
///
/// Uses bounded channels with a default capacity of 64 messages.
/// This prevents unbounded memory growth if one side is slower.
///
/// # Example
///
/// ```
/// use fastmcp_transport::memory::create_memory_transport_pair;
/// use fastmcp_transport::Transport;
/// use fastmcp_protocol::{JsonRpcMessage, JsonRpcRequest};
/// use asupersync::Cx;
///
/// let (mut client, mut server) = create_memory_transport_pair();
/// let cx = Cx::for_testing();
///
/// // Client sends a request
/// let request = JsonRpcRequest::new("test/method", None, 1i64);
/// client.send_request(&cx, &request).unwrap();
///
/// // Server receives it
/// let msg = server.recv(&cx).unwrap();
/// match &msg {
///     JsonRpcMessage::Request(req) => assert_eq!(req.method, "test/method"),
///     _ => assert!(matches!(msg, JsonRpcMessage::Request(_)), "Expected request"),
/// }
/// ```
#[must_use]
pub fn create_memory_transport_pair() -> (MemoryTransport, MemoryTransport) {
    create_memory_transport_pair_with_capacity(64)
}

/// Creates a connected pair of memory transports with specified channel capacity.
///
/// # Arguments
///
/// * `capacity` - Maximum number of messages that can be buffered in each direction.
///
/// # Panics
///
/// Panics if `capacity` is zero. Memory transports are always bounded.
///
/// # Example
///
/// ```
/// use fastmcp_transport::memory::create_memory_transport_pair_with_capacity;
///
/// // Small buffer for testing backpressure
/// let (client, server) = create_memory_transport_pair_with_capacity(4);
/// ```
#[must_use]
pub fn create_memory_transport_pair_with_capacity(
    capacity: usize,
) -> (MemoryTransport, MemoryTransport) {
    let (client_to_server_tx, client_to_server_rx) = mpsc::channel(capacity);
    let (server_to_client_tx, server_to_client_rx) = mpsc::channel(capacity);

    let client = MemoryTransport::from_channels(client_to_server_tx, server_to_client_rx);
    let server = MemoryTransport::from_channels(server_to_client_tx, client_to_server_rx);

    (client, server)
}

/// Builder for creating memory transport pairs with custom configuration.
///
/// # Example
///
/// ```
/// use fastmcp_transport::memory::MemoryTransportBuilder;
/// use std::time::Duration;
///
/// let (client, server) = MemoryTransportBuilder::new()
///     .poll_interval(Duration::from_millis(10))
///     .build();
/// ```
#[derive(Debug, Clone)]
pub struct MemoryTransportBuilder {
    poll_interval: Duration,
    max_message_size: usize,
}

impl Default for MemoryTransportBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryTransportBuilder {
    /// Creates a new builder with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_message_size: Codec::new().max_message_size(),
        }
    }

    /// Sets the poll interval for cancellation checks during recv.
    /// Values below 1ms are clamped to 1ms.
    #[must_use]
    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = normalize_poll_interval(interval);
        self
    }

    /// Sets the maximum document bytes for a typed message or forwarded frame.
    #[must_use]
    pub fn max_message_size(mut self, max_message_size: usize) -> Self {
        self.max_message_size = max_message_size;
        self
    }

    /// Builds the transport pair with the configured settings.
    #[must_use]
    pub fn build(self) -> (MemoryTransport, MemoryTransport) {
        let (mut client, mut server) = create_memory_transport_pair();
        client.poll_interval = self.poll_interval;
        server.poll_interval = self.poll_interval;
        client.codec.set_max_message_size(self.max_message_size);
        server.codec.set_max_message_size(self.max_message_size);
        (client, server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_CLIENT_TRANSPORT_SOURCE_BYTES;
    use fastmcp_protocol::{JsonRpcRequest, JsonRpcResponse, RequestId};
    use std::thread;

    #[test]
    fn zero_poll_interval_is_clamped_away_from_busy_spin() {
        let (client, server) = MemoryTransportBuilder::new()
            .poll_interval(Duration::ZERO)
            .build();
        assert_eq!(client.poll_interval, MIN_POLL_INTERVAL);
        assert_eq!(server.poll_interval, MIN_POLL_INTERVAL);

        let (client, _) = create_memory_transport_pair();
        let client = client.with_poll_interval(Duration::ZERO);
        assert_eq!(client.poll_interval, MIN_POLL_INTERVAL);
    }

    #[test]
    fn memory_send_and_builder_enforce_exact_serialized_byte_boundary() {
        let cx = Cx::for_testing();
        let request = JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({"payload": "bounded"})),
            1_i64,
        );
        let frame_size = serde_json::to_vec(&request).unwrap().len();

        let (mut exact, mut exact_peer) = MemoryTransportBuilder::new()
            .max_message_size(frame_size)
            .build();
        assert_eq!(exact.codec.max_message_size(), frame_size);
        assert_eq!(exact_peer.codec.max_message_size(), frame_size);
        exact.send_request(&cx, &request).unwrap();
        assert!(matches!(
            exact_peer.recv(&cx).unwrap(),
            JsonRpcMessage::Request(_)
        ));

        let (mut one_past, one_past_peer) = MemoryTransportBuilder::new()
            .max_message_size(frame_size - 1)
            .build();
        let error = one_past
            .send_request(&cx, &request)
            .expect_err("a frame one byte past the configured limit must be rejected");
        assert!(matches!(
            error,
            TransportError::Codec(crate::CodecError::MessageTooLarge(size))
                if size >= frame_size
        ));
        assert_eq!(one_past_peer.receiver.len(), 0);
    }

    #[test]
    fn memory_send_enforces_fixed_client_ingress_source_boundary_before_queueing() {
        let cx = Cx::for_testing();
        let template = JsonRpcRequest::new(
            "ingress/ceiling",
            Some(serde_json::json!({"payload": ""})),
            41_i64,
        );
        let template_size = serde_json::to_vec(&template)
            .expect("template request serializes")
            .len();
        let exact_payload_size = MAX_CLIENT_TRANSPORT_SOURCE_BYTES - template_size;
        let exact = JsonRpcRequest::new(
            "ingress/ceiling",
            Some(serde_json::json!({"payload": "x".repeat(exact_payload_size)})),
            41_i64,
        );
        assert_eq!(
            serde_json::to_vec(&exact)
                .expect("exact-limit request serializes")
                .len(),
            MAX_CLIENT_TRANSPORT_SOURCE_BYTES
        );

        let (mut client, mut server) = MemoryTransportBuilder::new()
            .max_message_size(MAX_CLIENT_TRANSPORT_SOURCE_BYTES + 1)
            .build();
        client
            .send_request(&cx, &exact)
            .expect("the fixed ingress limit admits exactly N source bytes");
        let JsonRpcMessage::Request(received) = server
            .recv(&cx)
            .expect("the peer receives the exact-limit queued request")
        else {
            panic!("the exact-limit source must derive a request");
        };
        assert_eq!(received.id, Some(RequestId::Number(41)));
        drop(received);
        drop(exact);

        let one_past = JsonRpcRequest::new(
            "ingress/ceiling",
            Some(serde_json::json!({"payload": "x".repeat(exact_payload_size + 1)})),
            41_i64,
        );
        assert_eq!(
            serde_json::to_vec(&one_past)
                .expect("N-plus-one request serializes")
                .len(),
            MAX_CLIENT_TRANSPORT_SOURCE_BYTES + 1
        );
        let error = client
            .send_request(&cx, &one_past)
            .expect_err("N-plus-one source bytes must reject before queueing");
        assert!(matches!(
            error,
            TransportError::Codec(crate::CodecError::MessageTooLarge(size))
                if size == MAX_CLIENT_TRANSPORT_SOURCE_BYTES + 1
        ));
        assert_eq!(server.receiver.len(), 0);
        assert!(!client.is_closed());

        client
            .send_request(&cx, &JsonRpcRequest::new("after-limit", None, 42_i64))
            .expect("the rejected oversized source leaves the sender usable");
        let JsonRpcMessage::Request(received) = server
            .recv(&cx)
            .expect("the peer remains usable after the rejected source")
        else {
            panic!("post-rejection peer traffic must retain request direction");
        };
        assert_eq!(received.method, "after-limit");
        assert_eq!(received.id, Some(RequestId::Number(42)));
    }

    #[test]
    fn memory_send_rejects_invalid_typed_message_before_queueing() {
        let (mut client, server) = MemoryTransportBuilder::new().max_message_size(1024).build();
        let cx = Cx::for_testing();
        let mut invalid = JsonRpcResponse::success(RequestId::Number(1), serde_json::Value::Null);
        invalid.result = None;

        assert!(matches!(
            client.send(&cx, &JsonRpcMessage::Response(invalid)),
            Err(TransportError::Codec(crate::CodecError::Json(_)))
        ));
        assert_eq!(server.receiver.len(), 0);
    }

    #[test]
    fn test_basic_send_receive() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Client sends request
        let request = JsonRpcRequest::new("test/method", None, 1i64);
        client.send_request(&cx, &request).unwrap();

        // Server receives it
        let msg = server.recv(&cx).unwrap();
        assert!(
            matches!(msg, JsonRpcMessage::Request(_)),
            "Expected request"
        );
        let JsonRpcMessage::Request(req) = msg else {
            return;
        };
        assert_eq!(req.method, "test/method");
        assert_eq!(req.id, Some(RequestId::Number(1)));
    }

    #[test]
    fn test_bidirectional_communication() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Client sends request
        let request = JsonRpcRequest::new("ping", None, 1i64);
        client.send_request(&cx, &request).unwrap();

        // Server receives and responds
        let _msg = server.recv(&cx).unwrap();
        let response =
            JsonRpcResponse::success(RequestId::Number(1), serde_json::json!({"pong": true}));
        server.send_response(&cx, &response).unwrap();

        // Client receives response
        let msg = client.recv(&cx).unwrap();
        assert!(
            matches!(msg, JsonRpcMessage::Response(_)),
            "Expected response"
        );
        let JsonRpcMessage::Response(resp) = msg else {
            return;
        };
        assert!(resp.result.is_some());
    }

    #[test]
    fn split_halves_round_trip_with_bounded_cancel_correct_channels() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (mut client_recv, mut client_send) = client.into_split();
        let (mut server_recv, mut server_send) = server.into_split();

        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        let cancelled_request =
            JsonRpcMessage::Request(JsonRpcRequest::new("cancelled/request", None, 1_i64));
        assert!(matches!(
            client_send.send(&cancelled, &cancelled_request),
            Err(TransportError::Cancelled)
        ));

        let cx = Cx::for_testing();
        let request = JsonRpcMessage::Request(JsonRpcRequest::new("ping", None, 2_i64));
        client_send.send(&cx, &request).unwrap();
        let overflow = JsonRpcMessage::Request(JsonRpcRequest::new("overflow", None, 3_i64));
        assert!(matches!(
            client_send.send(&cx, &overflow),
            Err(TransportError::Io(ref error))
                if error.kind() == std::io::ErrorKind::WouldBlock
        ));

        let JsonRpcMessage::Request(received) = server_recv.recv(&cx).unwrap() else {
            panic!("expected request");
        };
        assert_eq!(received.method, "ping");

        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            server_recv.recv(&cancelled),
            Err(TransportError::Cancelled)
        ));

        let response = JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(2),
            serde_json::json!({"pong": true}),
        ));
        server_send.send(&cx, &response).unwrap();
        let JsonRpcMessage::Response(received) = client_recv.recv(&cx).unwrap() else {
            panic!("expected response");
        };
        assert_eq!(received.id, Some(RequestId::Number(2)));
    }

    #[test]
    fn split_halves_preserve_committed_frame_source() {
        let (client, server) = create_memory_transport_pair();
        let (mut client_recv, _client_send) = client.into_split();
        let (_server_recv, mut server_send) = server.into_split();
        let cx = Cx::for_testing();
        let response = JsonRpcResponse::success(
            RequestId::Number(7),
            serde_json::json!({
                "resultType": "complete",
                "opaque": {"origin": "memory"}
            }),
        );
        let expected = Codec::new()
            .encode_response(&response)
            .expect("response fits the default memory codec limit");
        let expected = expected
            .strip_suffix(b"\n")
            .expect("codec source includes an NDJSON delimiter");

        server_send
            .send(&cx, &JsonRpcMessage::Response(response.clone()))
            .expect("memory sender commits one bounded source document");
        let received = client_recv
            .recv_with_source(&cx)
            .expect("memory receive retains the committed source");

        assert_eq!(received.source(), expected);
        let JsonRpcMessage::Response(actual_response) = received.message() else {
            panic!("the committed response source must retain its response variant");
        };
        assert_eq!(
            actual_response, &response,
            "typed message is derived from the one committed source document"
        );
    }

    #[test]
    fn unsplit_source_receive_preserves_exact_numbers_and_terminal_close() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();
        let exact = serde_json::Value::Number(
            "7.30e-2"
                .parse::<serde_json::Number>()
                .expect("valid JSON number"),
        );
        let response = JsonRpcResponse::success(
            RequestId::Number(7),
            serde_json::json!({
                "resultType": "complete", "content": [], "com.example/exact": exact,
            }),
        );
        let expected = Codec::new().encode_response(&response).unwrap();
        server
            .send(&cx, &JsonRpcMessage::Response(response.clone()))
            .unwrap();
        let received = client.recv_with_source(&cx).unwrap();
        assert_eq!(received.source(), expected.strip_suffix(b"\n").unwrap());
        let JsonRpcMessage::Response(admitted) = received.message() else {
            panic!("the retained source must decode to the committed response");
        };
        assert_eq!(admitted, &response);
        assert!(
            std::str::from_utf8(received.source())
                .unwrap()
                .contains("7.30e-2")
        );

        server
            .send(&cx, &JsonRpcMessage::Response(response.clone()))
            .unwrap();
        client.close(&cx).unwrap();
        assert!(matches!(
            client.recv_with_source(&cx),
            Err(TransportError::Closed)
        ));
        assert!(matches!(
            server.send(&cx, &JsonRpcMessage::Response(response)),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn unsplit_source_receive_cancellation_does_not_consume_committed_input() {
        let (mut client, mut server) = create_memory_transport_pair();
        let live = Cx::for_testing();
        let stopped = Cx::for_testing();
        let response = JsonRpcResponse::success(RequestId::Number(9), serde_json::json!({}));
        server
            .send(&live, &JsonRpcMessage::Response(response.clone()))
            .unwrap();
        stopped.set_cancel_requested(true);
        assert!(matches!(
            client.recv_with_source(&stopped),
            Err(TransportError::Cancelled)
        ));
        let JsonRpcMessage::Response(admitted) =
            client.recv_with_source(&live).unwrap().into_message()
        else {
            panic!("the live caller receives the response left queued by cancellation");
        };
        assert_eq!(admitted, response);
        assert!(!client.is_closed());
    }

    #[test]
    fn unsplit_receive_eof_preserves_only_the_live_reply_direction() {
        let cx = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        let reply = JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(7),
            serde_json::json!({"ok": true}),
        ));
        for close_replies in [false, true] {
            let (client, mut server) = create_memory_transport_pair_with_capacity(1);
            let (mut replies, mut requests) = client.into_split();
            requests.close(&cx).unwrap();
            if close_replies {
                replies.close(&cx).unwrap();
            }
            assert!(matches!(server.recv(&cx), Err(TransportError::Closed)));
            assert_eq!(server.is_closed(), close_replies);
            assert!(matches!(
                server.recv_with_source(&stopped),
                Err(TransportError::Closed)
            ));
            if close_replies {
                assert!(matches!(
                    server.send(&stopped, &reply),
                    Err(TransportError::Closed)
                ));
            } else {
                assert!(matches!(
                    server.send_with_commit_status(&stopped, &reply),
                    Err(TransportSendError::CancelledBeforeCommit)
                ));
                server.send(&cx, &reply).unwrap();
                assert_eq!(json(&replies.recv(&cx).unwrap()), json(&reply));
            }

            let (reader, mut writer) = server.into_split();
            assert!(reader.is_closed());
            assert_eq!(writer.is_closed(), close_replies);
            if !close_replies {
                writer.send(&cx, &reply).unwrap();
                writer.close(&cx).unwrap();
                assert_eq!(json(&replies.recv(&cx).unwrap()), json(&reply));
                assert!(matches!(replies.recv(&cx), Err(TransportError::Closed)));
            }
        }
    }

    #[test]
    fn unsplit_send_disconnect_preserves_pending_input_across_split() {
        let cx = Cx::for_testing();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        let message = JsonRpcMessage::Request(JsonRpcRequest::new("ping", None, 12_i64));
        for split in [false, true] {
            let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
            client.send(&cx, &message).unwrap();
            client.close(&cx).unwrap();
            assert!(matches!(
                server.send(&cx, &message),
                Err(TransportError::Closed)
            ));
            assert!(!server.is_closed());
            assert!(matches!(
                server.recv(&stopped),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(server.receiver.len(), 1);
            let frame = if split {
                let (mut reader, writer) = server.into_split();
                assert!(writer.is_closed());
                assert!(!reader.is_closed());
                let frame = reader.recv_with_source(&cx).unwrap();
                assert!(matches!(reader.recv(&cx), Err(TransportError::Closed)));
                frame
            } else {
                let frame = server.recv_with_source(&cx).unwrap();
                assert!(server.is_closed());
                assert!(matches!(server.recv(&stopped), Err(TransportError::Closed)));
                frame
            };
            assert_eq!(frame.source(), serde_json::to_vec(&message).unwrap());
        }
    }

    #[test]
    fn split_halves_drop_notifies_the_matching_peer() {
        let (client, server) = create_memory_transport_pair();
        let (_client_recv, client_send) = client.into_split();
        let (mut server_recv, _server_send) = server.into_split();
        let cx = Cx::for_testing();

        drop(client_send);
        assert!(matches!(server_recv.recv(&cx), Err(TransportError::Closed)));
        assert!(server_recv.is_closed());

        let (client, server) = create_memory_transport_pair();
        let (_client_recv, mut client_send) = client.into_split();
        let (server_recv, _server_send) = server.into_split();

        drop(server_recv);
        let request = JsonRpcMessage::Request(JsonRpcRequest::new("peer/dropped", None, 4_i64));
        assert!(matches!(
            client_send.send(&cx, &request),
            Err(TransportError::Closed)
        ));
        assert!(client_send.is_closed());
    }

    #[test]
    fn test_multiple_messages() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Send multiple messages
        for i in 1..=5 {
            let request = JsonRpcRequest::new(format!("method_{i}"), None, i as i64);
            client.send_request(&cx, &request).unwrap();
        }

        // Receive all messages
        for i in 1..=5 {
            let msg = server.recv(&cx).unwrap();
            assert!(
                matches!(msg, JsonRpcMessage::Request(_)),
                "Expected request"
            );
            let JsonRpcMessage::Request(req) = msg else {
                return;
            };
            assert_eq!(req.method, format!("method_{i}"));
        }
    }

    #[test]
    fn test_cancellation_on_recv() {
        let (client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Don't send anything, so recv will block

        // Set up cancellation
        cx.set_cancel_requested(true);

        // Recv should return cancelled immediately
        let result = server.recv(&cx);
        assert!(matches!(result, Err(TransportError::Cancelled)));

        // Keep client alive to prevent disconnection error
        drop(client);
    }

    #[test]
    fn test_cancellation_on_send() {
        let (mut client, _server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        cx.set_cancel_requested(true);

        let request = JsonRpcRequest::new("test", None, 1i64);
        let result = client.send_request(&cx, &request);
        assert!(matches!(result, Err(TransportError::Cancelled)));
    }

    #[test]
    fn test_close_signals_disconnection() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Close client
        client.close(&cx).unwrap();
        drop(client);

        // Server should get closed error on recv
        let result = server.recv(&cx);
        assert!(matches!(result, Err(TransportError::Closed)));
    }

    #[test]
    fn test_send_after_close_fails() {
        let (mut client, _server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        client.close(&cx).unwrap();

        let request = JsonRpcRequest::new("test", None, 1i64);
        let result = client.send_request(&cx, &request);
        assert!(matches!(result, Err(TransportError::Closed)));
    }

    #[test]
    fn test_recv_after_close_fails() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Send a message before closing
        let request = JsonRpcRequest::new("test", None, 1i64);
        client.send_request(&cx, &request).unwrap();

        // Close server
        server.close(&cx).unwrap();

        // Recv should fail
        let result = server.recv(&cx);
        assert!(matches!(result, Err(TransportError::Closed)));
    }

    #[test]
    fn test_cross_thread_communication() {
        let (mut client, mut server) = create_memory_transport_pair();

        let server_handle = thread::spawn(move || {
            let cx = Cx::for_testing();

            // Receive request
            let msg = server.recv(&cx).unwrap();
            assert!(
                matches!(msg, JsonRpcMessage::Request(_)),
                "Expected request"
            );
            let JsonRpcMessage::Request(req) = msg else {
                return;
            };
            let request_id = req.id.clone().unwrap();

            // Send response
            let response = JsonRpcResponse::success(request_id, serde_json::json!({"ok": true}));
            server.send_response(&cx, &response).unwrap();
        });

        let client_handle = thread::spawn(move || {
            let cx = Cx::for_testing();

            // Send request
            let request = JsonRpcRequest::new("cross_thread_test", None, 42i64);
            client.send_request(&cx, &request).unwrap();

            // Receive response
            let msg = client.recv(&cx).unwrap();
            assert!(
                matches!(msg, JsonRpcMessage::Response(_)),
                "Expected response"
            );
            let JsonRpcMessage::Response(resp) = msg else {
                return;
            };
            assert!(resp.result.is_some());
        });

        server_handle.join().unwrap();
        client_handle.join().unwrap();
    }

    #[test]
    fn test_builder_custom_poll_interval() {
        use std::time::Duration;

        let (client, server) = MemoryTransportBuilder::new()
            .poll_interval(Duration::from_millis(5))
            .build();

        assert_eq!(client.poll_interval, Duration::from_millis(5));
        assert_eq!(server.poll_interval, Duration::from_millis(5));
    }

    #[test]
    fn test_is_closed() {
        let (mut client, server) = create_memory_transport_pair();

        assert!(!client.is_closed());
        assert!(!server.is_closed());

        let cx = Cx::for_testing();
        client.close(&cx).unwrap();

        assert!(client.is_closed());
        // Server doesn't know yet until recv fails
        assert!(!server.is_closed());
    }

    #[test]
    fn test_with_poll_interval() {
        use std::time::Duration;

        let (client, _server) = create_memory_transport_pair();
        let client = client.with_poll_interval(Duration::from_millis(100));

        assert_eq!(client.poll_interval, Duration::from_millis(100));
    }

    #[test]
    fn test_debug_format() {
        let (client, _server) = create_memory_transport_pair();
        let debug = format!("{client:?}");
        assert!(debug.contains("MemoryTransport"));
        assert!(debug.contains("closed: false"));
    }

    #[test]
    fn test_debug_format_closed() {
        let (mut client, _server) = create_memory_transport_pair();
        let cx = Cx::for_testing();
        client.close(&cx).unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("closed: true"));
    }

    #[test]
    fn test_send_response_and_receive() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        let response =
            JsonRpcResponse::success(RequestId::Number(99), serde_json::json!({"val": 42}));
        server.send_response(&cx, &response).unwrap();

        let msg = client.recv(&cx).unwrap();
        let JsonRpcMessage::Response(resp) = msg else {
            panic!("expected response");
        };
        assert_eq!(resp.id, Some(RequestId::Number(99)));
    }

    #[test]
    fn test_send_to_dropped_peer_fails() {
        let (mut client, server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Drop server, so the receiver is gone
        drop(server);

        let request = JsonRpcRequest::new("test", None, 1i64);
        let result = client.send_request(&cx, &request);
        assert!(matches!(result, Err(TransportError::Closed)));
        assert!(client.is_closed());
        assert!(client.sender.is_none());

        cx.set_cancel_requested(true);
        assert!(matches!(
            client.send_request(&cx, &request),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn test_recv_from_dropped_peer_returns_closed() {
        let (client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Drop client sender
        drop(client);

        let result = server.recv(&cx);
        assert!(matches!(result, Err(TransportError::Closed)));
        assert!(server.is_closed());
    }

    #[test]
    fn only_full_memory_send_proves_backpressure_before_commit() {
        let (mut client, mut peer) = create_memory_transport_pair_with_capacity(1);
        let cx = Cx::for_testing();
        let first = JsonRpcMessage::Request(JsonRpcRequest::new("first", None, 1i64));
        let next = JsonRpcMessage::Request(JsonRpcRequest::new("next", None, 2i64));
        client.send_with_commit_status(&cx, &first).unwrap();
        assert!(matches!(
            client.send_with_commit_status(&cx, &next),
            Err(TransportSendError::BackpressureBeforeCommit(error))
                if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert!(!client.is_closed());
        assert_eq!(json(&peer.recv(&cx).unwrap()), json(&first));
        client.send_with_commit_status(&cx, &next).unwrap();
        assert_eq!(json(&peer.recv(&cx).unwrap()), json(&next));
        drop(peer);
        assert!(matches!(
            client.send_with_commit_status(&cx, &next),
            Err(TransportSendError::Uncertain(TransportError::Closed))
        ));
        assert!(client.is_closed());
    }

    #[test]
    fn test_create_pair_with_capacity() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(2);
        let cx = Cx::for_testing();

        client
            .send_request(&cx, &JsonRpcRequest::new("first", None, 1i64))
            .unwrap();
        client
            .send_request(&cx, &JsonRpcRequest::new("second", None, 2i64))
            .unwrap();

        let full = client
            .send_request(&cx, &JsonRpcRequest::new("rejected", None, 3i64))
            .expect_err("the third message must exceed capacity two");
        assert!(matches!(
            full,
            TransportError::Io(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));

        let JsonRpcMessage::Request(first) = server.recv(&cx).unwrap() else {
            panic!("expected first request");
        };
        assert_eq!(first.method, "first");

        client
            .send_request(&cx, &JsonRpcRequest::new("third", None, 3i64))
            .unwrap();
        let JsonRpcMessage::Request(second) = server.recv(&cx).unwrap() else {
            panic!("expected second request");
        };
        let JsonRpcMessage::Request(third) = server.recv(&cx).unwrap() else {
            panic!("expected third request");
        };
        assert_eq!(second.method, "second");
        assert_eq!(third.method, "third");
    }

    #[test]
    #[should_panic(expected = "channel capacity must be non-zero")]
    fn test_create_pair_rejects_zero_capacity() {
        let _ = create_memory_transport_pair_with_capacity(0);
    }

    #[test]
    fn test_builder_default() {
        let builder = MemoryTransportBuilder::default();
        let (client, server) = builder.build();
        assert_eq!(client.poll_interval, DEFAULT_POLL_INTERVAL);
        assert_eq!(server.poll_interval, DEFAULT_POLL_INTERVAL);
    }

    #[test]
    fn test_close_is_idempotent() {
        let (mut client, _server) = create_memory_transport_pair();
        let cx = Cx::for_testing();
        client.close(&cx).unwrap();
        assert!(client.is_closed());
        // Close again - should not panic
        client.close(&cx).unwrap();
        assert!(client.is_closed());
    }

    #[test]
    fn close_discards_queued_messages_and_closed_precedes_cancellation() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(2);
        let cx = Cx::for_testing();
        client
            .send_request(&cx, &JsonRpcRequest::new("first", None, 1_i64))
            .unwrap();
        client
            .send_request(&cx, &JsonRpcRequest::new("second", None, 2_i64))
            .unwrap();
        assert_eq!(server.receiver.len(), 2);

        server.close(&cx).unwrap();

        assert_eq!(server.receiver.len(), 0);
        cx.set_cancel_requested(true);
        assert!(matches!(server.recv(&cx), Err(TransportError::Closed)));
        assert!(matches!(
            server.send_request(&cx, &JsonRpcRequest::new("closed", None, 3_i64)),
            Err(TransportError::Closed)
        ));
    }

    #[test]
    fn test_message_ordering() {
        let (mut client, mut server) = create_memory_transport_pair();
        let cx = Cx::for_testing();

        // Send 10 messages
        for i in 0..10 {
            let request = JsonRpcRequest::new(format!("msg_{i}"), None, i as i64);
            client.send_request(&cx, &request).unwrap();
        }

        // Verify they arrive in order
        for i in 0..10 {
            let msg = server.recv(&cx).unwrap();
            let JsonRpcMessage::Request(req) = msg else {
                panic!("expected request");
            };
            assert_eq!(req.method, format!("msg_{i}"));
        }
    }

    #[test]
    fn idle_split_receive_wakes_for_data_and_disconnect_before_the_poll_interval() {
        let (mut client, server) = MemoryTransportBuilder::new()
            .poll_interval(Duration::from_secs(6))
            .build();
        let (mut incoming, _outgoing) = server.into_split();
        let (started, starting) = std::sync::mpsc::sync_channel(0);
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let cx = Cx::for_testing();
            for _ in 0..2 {
                started.send(()).unwrap();
                let message = TransportRecvHalf::recv(&mut incoming, &cx);
                finished.send(message).unwrap();
            }
        });
        let cx = Cx::for_testing();
        starting.recv().unwrap();
        thread::sleep(Duration::from_millis(20));
        let request = JsonRpcRequest::new("wake", None, 1_i64);
        client.send_request(&cx, &request).unwrap();
        let message = result
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(json(&message), json(&JsonRpcMessage::Request(request)));

        starting.recv().unwrap();
        thread::sleep(Duration::from_millis(20));
        client.close(&cx).unwrap();
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(2)),
            Ok(Err(TransportError::Closed))
        ));
        worker.join().unwrap();
    }

    #[test]
    fn test_cancellation_during_poll() {
        let started = std::time::Instant::now();
        let (_client, mut server) = MemoryTransportBuilder::new()
            .poll_interval(Duration::from_secs(6))
            .build();

        let cx = Cx::for_testing();

        // Cancel after a short delay from another thread
        let cx_clone = cx.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            cx_clone.set_cancel_requested(true);
        });

        let result = server.recv(&cx);
        assert!(matches!(result, Err(TransportError::Cancelled)));
        assert!(started.elapsed() < Duration::from_secs(2));

        handle.join().unwrap();
    }

    /// JSON-RPC protocol values do not implement `PartialEq`; tests compare
    /// the JSON each one serializes to.
    fn json(value: &impl serde::Serialize) -> serde_json::Value {
        serde_json::to_value(value).expect("JSON-RPC test values serialize")
    }

    fn exhausted_contexts() -> [Cx; 3] {
        [
            Cx::for_testing_with_budget(
                asupersync::Budget::new().with_deadline(asupersync::Time::ZERO),
            ),
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(0)),
            Cx::for_testing_with_budget(asupersync::Budget::new().with_cost_quota(0)),
        ]
    }

    #[test]
    fn memory_send_rejects_exhausted_budgets_without_publishing() {
        for stopped in exhausted_contexts() {
            let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
            let request = JsonRpcRequest::new("budget/send", None, 71_i64);
            assert!(matches!(
                client.send_request(&stopped, &request),
                Err(TransportError::Cancelled)
            ));
            assert!(stopped.cancel_reason().is_some());
            assert_eq!(server.receiver.len(), 0);
            assert!(!client.is_closed());

            // Change only masking: the same exhausted context can finish
            // bounded cleanup, without clearing its eventual cancellation.
            stopped.masked(|| client.send_request(&stopped, &request).unwrap());
            let live = Cx::for_testing();
            let JsonRpcMessage::Request(received) = server.recv(&live).unwrap() else {
                panic!("masked publication must retain request direction");
            };
            assert_eq!(json(&received), json(&request));
            assert!(matches!(
                client.send_request(&stopped, &request),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(server.receiver.len(), 0);

            client.send_request(&live, &request).unwrap();
            assert!(matches!(server.recv(&live), Ok(JsonRpcMessage::Request(_))));
        }
    }

    #[test]
    fn memory_receive_rejects_exhausted_budgets_without_consuming() {
        for stopped in exhausted_contexts() {
            let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
            let live = Cx::for_testing();
            let request = JsonRpcRequest::new("budget/receive", None, 72_i64);
            client.send_request(&live, &request).unwrap();
            assert!(matches!(
                server.recv(&stopped),
                Err(TransportError::Cancelled)
            ));
            assert!(stopped.cancel_reason().is_some());
            assert_eq!(server.receiver.len(), 1);
            assert!(!server.is_closed());

            let JsonRpcMessage::Request(received) = server.recv(&live).unwrap() else {
                panic!("a refused receive must leave the original message queued");
            };
            assert_eq!(json(&received), json(&request));
            assert_eq!(server.receiver.len(), 0);
        }
    }

    #[test]
    fn memory_split_masked_cancellation_preserves_committed_source() {
        let (client, server) = create_memory_transport_pair_with_capacity(1);
        let (_client_recv, mut send) = client.into_split();
        let (mut recv, _server_send) = server.into_split();
        let stopped = Cx::for_testing();
        stopped.set_cancel_requested(true);
        let request = JsonRpcRequest::new("masked/round-trip", None, 73_i64);
        let expected = Codec::new().encode_request(&request).unwrap();
        let message = JsonRpcMessage::Request(request);

        assert!(matches!(
            send.send(&stopped, &message),
            Err(TransportError::Cancelled)
        ));
        assert_eq!(recv.receiver.as_ref().unwrap().len(), 0);
        stopped.masked(|| send.send(&stopped, &message).unwrap());
        assert!(matches!(
            recv.recv_with_source(&stopped),
            Err(TransportError::Cancelled)
        ));
        assert_eq!(recv.receiver.as_ref().unwrap().len(), 1);
        stopped.masked(|| {
            let frame = recv.recv_with_source(&stopped).unwrap();
            assert_eq!(frame.source(), expected.strip_suffix(b"\n").unwrap());
            assert_eq!(json(frame.message()), json(&message));
        });
        assert_eq!(recv.receiver.as_ref().unwrap().len(), 0);
        assert!(!send.is_closed());
        assert!(!recv.is_closed());
        assert!(matches!(
            recv.recv(&stopped),
            Err(TransportError::Cancelled)
        ));
    }

    #[test]
    fn memory_idle_receive_observes_deadline_and_remains_reusable() {
        let (client, mut server) = MemoryTransportBuilder::new()
            .poll_interval(Duration::from_secs(10))
            .build();
        let mut client = Some(client);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            // Checkpoints observe quotas; the runtime, not checkpoint(),
            // debits them. A real deadline advances even while sync I/O waits.
            let clock = Cx::for_testing();
            let cx =
                Cx::for_testing_with_budget(clock.budget_for_timeout(Duration::from_millis(20)));
            let cancelled = matches!(server.recv(&cx), Err(TransportError::Cancelled));
            let reason = cx.cancel_reason().map(|reason| reason.kind);
            done_tx
                .send((cancelled, reason, server.is_closed()))
                .unwrap();
            server
        });

        // This is a deadlock watchdog, not a latency assertion. Even a broken
        // receive is released by dropping the peer before joining the worker.
        let completed = done_rx.recv_timeout(Duration::from_secs(5));
        if completed.is_err() {
            drop(client.take());
        }
        let mut server = handle.join().unwrap();
        assert!(matches!(
            completed,
            Ok((true, Some(asupersync::CancelKind::Deadline), false))
        ));
        let live = Cx::for_testing();
        let request = JsonRpcRequest::new("after-deadline", None, 94_i64);
        client
            .as_mut()
            .unwrap()
            .send_request(&live, &request)
            .unwrap();
        let JsonRpcMessage::Request(received) = server.recv(&live).unwrap() else {
            panic!("a deadline must not poison the endpoint");
        };
        assert_eq!(json(&received), json(&request));
    }

    pub(super) struct CancelOnWake(pub(super) Cx);

    impl std::task::Wake for CancelOnWake {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.set_cancel_requested(true);
        }
    }

    #[test]
    fn memory_send_reports_success_when_publication_wakes_a_cancelling_peer() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let sending_cx = Cx::for_testing();
        let waker = std::task::Waker::from(std::sync::Arc::new(CancelOnWake(sending_cx.clone())));
        let mut task_cx = std::task::Context::from_waker(&waker);
        let mut receiving = std::pin::pin!(server.recv_async(&live));
        assert!(std::future::Future::poll(receiving.as_mut(), &mut task_cx).is_pending());

        let request = JsonRpcRequest::new("commit/send", None, 95_i64);
        client.send_request(&sending_cx, &request).unwrap();
        assert!(sending_cx.is_cancel_requested());
        let std::task::Poll::Ready(Ok(JsonRpcMessage::Request(received))) =
            std::future::Future::poll(receiving.as_mut(), &mut task_cx)
        else {
            panic!("publication must succeed even if its wake requests cancellation");
        };
        assert_eq!(json(&received), json(&request));
    }

    #[test]
    fn memory_receive_reports_success_when_dequeue_wakes_a_cancelling_sender() {
        let (mut client, mut server) = create_memory_transport_pair_with_capacity(1);
        let live = Cx::for_testing();
        let receiving_cx = Cx::for_testing();
        let first = JsonRpcRequest::new("commit/receive", None, 96_i64);
        client.send_request(&live, &first).unwrap();
        let second = JsonRpcMessage::Request(JsonRpcRequest::new("not-committed", None, 97_i64));
        {
            let waker =
                std::task::Waker::from(std::sync::Arc::new(CancelOnWake(receiving_cx.clone())));
            let mut task_cx = std::task::Context::from_waker(&waker);
            let mut sending = std::pin::pin!(client.send_async(&live, &second));
            assert!(std::future::Future::poll(sending.as_mut(), &mut task_cx).is_pending());

            let JsonRpcMessage::Request(received) = server.recv(&receiving_cx).unwrap() else {
                panic!("dequeue must succeed even if its wake requests cancellation");
            };
            assert!(receiving_cx.is_cancel_requested());
            assert_eq!(json(&received), json(&first));
        }
        assert_eq!(server.receiver.len(), 0);
        client.send_request(&live, &first).unwrap();
        let JsonRpcMessage::Request(received) = server.recv(&live).unwrap() else {
            panic!("the dropped pending sender must leave the endpoint usable");
        };
        assert_eq!(json(&received), json(&first));
    }

    #[test]
    fn channel_frame_debug_reports_only_source_size() {
        let first = br#"{"jsonrpc":"2.0","id":1,"result":{"text":"alpha"}}"#;
        let second = br#"{"jsonrpc":"2.0","id":2,"result":{"text":"bravo"}}"#;
        let raw = ChannelFrame::from_json_bytes(first.as_slice()).unwrap();
        let admitted = ReceivedTransportFrame::admit(second.as_slice()).unwrap();
        let forwarded = ChannelFrame::from_frame(admitted);
        assert_ne!(raw, forwarded);
        assert_eq!(raw.len(), forwarded.len());
        assert_eq!(format!("{raw:?}"), format!("{forwarded:?}"));
        assert_eq!(format!("{raw:#?}"), format!("{forwarded:#?}"));
        assert!(format!("{raw:?}").contains(&format!("source_bytes: {}", first.len())));
        assert_eq!(raw.as_bytes(), first);
        assert_eq!(forwarded.into_received_frame().unwrap().source(), second);
    }

    #[test]
    fn channel_frame_validates_explicit_framing_and_roundtrips() {
        let request = JsonRpcMessage::Request(JsonRpcRequest::new(
            "tools/call",
            Some(serde_json::json!({"name": "echo"})),
            7_i64,
        ));
        let frame = ChannelFrame::encode(&request).expect("valid request encodes");
        assert!(!frame.is_empty());
        assert_eq!(frame.len(), frame.as_bytes().len());
        assert!(!frame.as_bytes().contains(&b'\n'));
        assert!(!frame.as_bytes().contains(&b'\r'));

        let decoded = frame.decode().expect("frame decodes cleanly");
        assert_eq!(json(&decoded), json(&request));

        let reparsed = ChannelFrame::from_json_bytes(frame.as_bytes().to_vec())
            .expect("single-line JSON-RPC document is admitted");
        assert_eq!(reparsed, frame);

        // Reject empty input.
        assert!(matches!(
            ChannelFrame::from_json_bytes(Vec::new()),
            Err(TransportError::Io(ref err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));

        // Reject embedded LF and CR line breaks.
        let mut with_lf = frame.as_bytes().to_vec();
        with_lf.push(b'\n');
        assert!(matches!(
            ChannelFrame::from_json_bytes(with_lf),
            Err(TransportError::Io(ref err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));
        let mut with_cr = frame.as_bytes().to_vec();
        with_cr.push(b'\r');
        assert!(matches!(
            ChannelFrame::from_json_bytes(with_cr),
            Err(TransportError::Io(ref err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));

        // Reject malformed JSON-RPC envelope.
        assert!(matches!(
            ChannelFrame::from_json_bytes(br#"{"not":"jsonrpc"}"#.to_vec()),
            Err(TransportError::Codec(_))
        ));

        // Enforce explicit size ceiling.
        let too_small = frame.len() - 1;
        assert!(matches!(
            ChannelFrame::encode_with_max_size(&request, too_small),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(_)))
        ));
        assert!(matches!(
            ChannelFrame::from_json_bytes_with_max_size(frame.as_bytes().to_vec(), too_small),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(n))) if n == frame.len()
        ));
    }

    #[test]
    fn from_channels_enforces_ingress_limit_after_send_disconnect() {
        let cx = Cx::for_testing();
        let exact = br#"{"jsonrpc":"2.0","id":7,"result":{"value":1.00}}"#;
        let mut oversized = exact.to_vec();
        oversized.push(b' ');
        let message = JsonRpcMessage::Request(JsonRpcRequest::new("ping", None, 7_i64));
        for split in [false, true] {
            let (output, peer_reader) = channel(1);
            let (input, receiver) = channel(2);
            let mut endpoint =
                MemoryTransport::from_channels(output, receiver).with_max_message_size(exact.len());
            drop(peer_reader);
            assert!(matches!(
                endpoint.send(&cx, &message),
                Err(TransportError::Closed)
            ));

            // Both envelopes are valid. Only the extra byte exceeds the local limit.
            for bytes in [oversized.as_slice(), exact.as_slice()] {
                input
                    .try_send(ChannelFrame::from_json_bytes(bytes).unwrap())
                    .unwrap();
            }
            drop(input);
            assert!(!endpoint.is_closed());
            let (rejected, accepted) = if split {
                let (mut reader, writer) = endpoint.into_split();
                assert!(writer.is_closed());
                (reader.recv(&cx), reader.recv_with_source(&cx))
            } else {
                (endpoint.recv(&cx), endpoint.recv_with_source(&cx))
            };
            assert!(matches!(
                rejected,
                Err(TransportError::Codec(crate::CodecError::MessageTooLarge(n))) if n == exact.len() + 1
            ));
            assert_eq!(accepted.unwrap().source(), exact);
        }
    }

    #[test]
    fn from_channels_carries_bidirectional_frames_with_ingress_bounds_and_disconnect() {
        let cx = Cx::for_testing();
        let (c2s_tx, c2s_rx) = channel(1);
        let (s2c_tx, s2c_rx) = channel(1);

        let request =
            JsonRpcRequest::new("nerve/ping", Some(serde_json::json!({"seq": 1})), 11_i64);
        let encoded_len = serde_json::to_vec(&request).unwrap().len();

        let mut client =
            MemoryTransport::from_channels(c2s_tx, s2c_rx).with_max_message_size(encoded_len);
        let mut server = MemoryTransport::from_channels(s2c_tx.clone(), c2s_rx)
            .with_max_message_size(encoded_len);
        assert_eq!(client.max_message_size(), encoded_len);
        assert_eq!(server.max_message_size(), encoded_len);

        // Bidirectional exchange across caller-supplied channels.
        client.send_request(&cx, &request).unwrap();
        let JsonRpcMessage::Request(received_req) = server.recv(&cx).unwrap() else {
            panic!("expected request");
        };
        assert_eq!(received_req.method, "nerve/ping");
        assert_eq!(received_req.id, Some(RequestId::Number(11)));

        // Capacity-1 backpressure observed before commit on caller-supplied channel.
        let reply_small =
            JsonRpcResponse::success(RequestId::Number(11), serde_json::json!({"ok": 1}));
        server.send_response(&cx, &reply_small).unwrap();
        let second_reply = JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(12),
            serde_json::json!({"ok": 2}),
        ));
        assert!(matches!(
            server.send_with_commit_status(&cx, &second_reply),
            Err(TransportSendError::BackpressureBeforeCommit(_))
        ));
        let JsonRpcMessage::Response(received_resp) = client.recv(&cx).unwrap() else {
            panic!("expected response");
        };
        assert_eq!(received_resp.id, Some(RequestId::Number(11)));

        // Direct caller injection exceeding receiver's configured max_message_size
        // is rejected symmetrically on ingress without closing the endpoint.
        let oversized = ChannelFrame::encode(&JsonRpcMessage::Response(JsonRpcResponse::success(
            RequestId::Number(99),
            serde_json::json!({"blob": "x".repeat(encoded_len + 16)}),
        )))
        .unwrap();
        s2c_tx.try_send(oversized).unwrap();
        assert!(matches!(
            client.recv(&cx),
            Err(TransportError::Codec(crate::CodecError::MessageTooLarge(n))) if n > encoded_len
        ));
        assert!(!client.is_closed());

        // Dropping all peer senders surfaces clean disconnect.
        drop(s2c_tx);
        drop(server);
        assert!(matches!(client.recv(&cx), Err(TransportError::Closed)));
        assert!(client.is_closed());
    }
}
