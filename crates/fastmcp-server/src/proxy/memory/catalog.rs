//! Request-owned core subscriptions on the proxy's native receive driver.

use fastmcp_client::{MemorySubscriptionEvent, MemorySubscriptionExecution};
use fastmcp_protocol::SubscriptionFilter;

use super::{
    Arc, BoxFuture, Cx, McpContext, McpError, McpRequestCancellation, McpResult, MemoryClient,
    MemoryTurn, Mutex, ProxyMemoryClient, drive_native_request_with_priority,
    next_native_subscription_event,
};
use crate::proxy::{ProxyCatalogListener, ProxyCatalogListenerEvent, ProxyNativeCatalogCleanup};

/// Sealed opening for a native memory or asynchronous stdio catalog listener.
#[doc(hidden)]
pub struct PreparedProxyMemoryCatalogListener {
    backend: ProxyMemoryClient,
    notifications: SubscriptionFilter,
}

impl PreparedProxyMemoryCatalogListener {
    pub(super) fn new(
        backend: ProxyMemoryClient,
        notifications: SubscriptionFilter,
    ) -> McpResult<Self> {
        // Catalog and Tasks streams have separate owners and authorization.
        // Refuse an extension filter before locking, allocating an execution,
        // driving another listener, or publishing any upstream request.
        if !notifications.additional.is_empty()
            || !crate::catalog_filter_requests_events(&notifications)
        {
            return Err(McpError::invalid_params(
                "Native proxy catalog listeners require only core notification filters",
            ));
        }
        Ok(Self {
            backend,
            notifications,
        })
    }

    pub(in crate::proxy) async fn open(
        self,
        ctx: &McpContext,
    ) -> McpResult<Box<dyn ProxyCatalogListener>> {
        ctx.ensure_live()?;
        let metadata = self.backend.request_metadata(ctx)?;
        let execution = self
            .backend
            .open_subscription(ctx, self.notifications, metadata)
            .await?;
        Ok(Box::new(MemoryCatalogListener {
            client: self.backend.client,
            stop: self.backend.stop,
            execution: Some(execution),
            context: ctx.clone(),
            finished: false,
            cleanup: None,
        }))
    }
}

struct MemoryCatalogListener {
    client: Arc<Mutex<MemoryClient>>,
    stop: McpRequestCancellation,
    execution: Option<MemorySubscriptionExecution>,
    context: McpContext,
    finished: bool,
    cleanup: Option<BoxFuture<'static, ()>>,
}

impl MemoryCatalogListener {
    fn begin_cleanup(&mut self) {
        self.finished = true;
        if self.execution.take().is_none() || self.cleanup.is_some() {
            return;
        }
        // Dropping this execution elects only its own cancellation. If another
        // operation owns the receive turn, its next bounded drive flushes the
        // queued control. Never close a healthy sibling to acquire the lock.
        let Ok(client) = self.client.try_lock_owned() else {
            return;
        };
        let turn = MemoryTurn {
            client,
            cx: self.context.cx().clone(),
            retired: false,
        };
        self.cleanup = Some(Box::pin(async move {
            let _ = turn.finish(Ok(())).await;
        }));
    }

    async fn finish_cleanup(&mut self) {
        self.begin_cleanup();
        if let Some(cleanup) = self.cleanup.as_mut() {
            cleanup.await;
        }
        self.cleanup = None;
    }
}

impl ProxyCatalogListener for MemoryCatalogListener {
    fn native_cleanup(&self) -> Option<ProxyNativeCatalogCleanup> {
        Some(ProxyNativeCatalogCleanup { _private: () })
    }

    fn finish_native_cleanup(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(self.finish_cleanup())
    }

    fn next_async<'a>(
        &'a mut self,
        cx: &'a Cx,
        cancellation: &'a McpRequestCancellation,
    ) -> BoxFuture<'a, McpResult<ProxyCatalogListenerEvent>> {
        Box::pin(async move {
            if self.finished {
                self.finish_cleanup().await;
                return Ok(ProxyCatalogListenerEvent::Terminal);
            }
            let context = self.context.clone().with_request_cx(cx.clone());
            let wire_cancellation = McpRequestCancellation::new();
            let outcome = drive_native_request_with_priority(
                &context,
                &wire_cancellation,
                &self.stop,
                async {
                    loop {
                        let event = next_native_subscription_event(
                            &self.client,
                            cx,
                            &wire_cancellation,
                            self.execution
                                .as_mut()
                                .expect("live listener retains its owner"),
                        )
                        .await?;
                        // The native client correlates every subscription event
                        // before this point. Connection logs and unrelated
                        // progress cannot become catalog events.
                        match event {
                            Some(MemorySubscriptionEvent::Acknowledged { accepted, .. }) => {
                                return Ok(ProxyCatalogListenerEvent::Acknowledged(accepted));
                            }
                            Some(MemorySubscriptionEvent::Notification(notification)) => {
                                return Ok(ProxyCatalogListenerEvent::Notification(*notification));
                            }
                            Some(MemorySubscriptionEvent::Terminal) => {
                                self.finished = true;
                                self.execution = None;
                                return Ok(ProxyCatalogListenerEvent::Terminal);
                            }
                            #[cfg(feature = "tasks")]
                            Some(MemorySubscriptionEvent::Task(_)) => {
                                return Err(McpError::invalid_request(
                                    "Tasks notification entered a proxy catalog subscription",
                                ));
                            }
                            None => asupersync::runtime::yield_now().await,
                        }
                    }
                },
                |_| false,
                Some(cancellation),
            )
            .await;
            if outcome.is_err() {
                self.finish_cleanup().await;
            }
            outcome
        })
    }
}
