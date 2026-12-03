//! Request-owned core subscriptions on the proxy's native receive driver.

use fastmcp_client::{
    MemorySubscriptionEvent, MemorySubscriptionExecution, SubscriptionTimeoutPolicy,
};
use fastmcp_protocol::SubscriptionFilter;

use super::*;
use crate::proxy::{
    ProxyCatalogListener, ProxyCatalogListenerEvent, ProxyNativeCatalogCleanup,
    await_proxy_operation_or_cancellation,
};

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
        let mut metadata = self.backend.request_metadata(ctx)?;
        // Progress and request logs are not generic subscription events. Their
        // absence also prevents listener activity from refreshing a different
        // request's progress deadline or inheriting its logging preference.
        metadata.additional_metadata.remove("progressToken");
        metadata
            .additional_metadata
            .remove(FINAL_LOG_LEVEL_META_KEY);
        let connection = Arc::clone(&self.backend.client);
        let client = await_proxy_request_or_cancellation(ctx, async {
            OwnedMutexGuard::lock(Arc::clone(&connection), ctx.cx())
                .await
                .map_err(memory_lock_error)
        })
        .await?;
        ctx.ensure_live()?;
        let mut turn = MemoryTurn {
            client,
            cx: ctx.cx().clone(),
            retired: false,
        };
        let cancellation = McpRequestCancellation::new();
        let opening = drive_native_request(
            ctx,
            &cancellation,
            turn.client.subscribe_with_metadata(
                ctx.cx(),
                &cancellation,
                self.notifications,
                SubscriptionTimeoutPolicy::default(),
                metadata,
            ),
        )
        .await;
        let execution = match opening {
            Ok(execution) => execution,
            Err(error) => {
                let cleanup = turn.client.flush_deferred_controls(ctx.cx()).await;
                turn.retired = cleanup.is_ok();
                return Err(match cleanup {
                    Err(cleanup)
                        if error.code == McpErrorCode::RequestCancelled
                            && cleanup.code != McpErrorCode::RequestCancelled =>
                    {
                        cleanup
                    }
                    _ => error,
                });
            }
        };
        if let Err(error) = ctx.ensure_live() {
            drop(execution);
            turn.retired = turn.client.flush_deferred_controls(ctx.cx()).await.is_ok();
            return Err(error.into());
        }
        turn.retired = true;
        drop(turn);
        Ok(Box::new(MemoryCatalogListener {
            client: connection,
            execution: Some(execution),
            context: ctx.clone(),
            finished: false,
            cleanup: None,
        }))
    }
}

struct MemoryCatalogListener {
    client: Arc<Mutex<MemoryClient>>,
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
        let mut turn = MemoryTurn {
            client,
            cx: self.context.cx().clone(),
            retired: false,
        };
        self.cleanup = Some(Box::pin(async move {
            let cx = turn.cx.clone();
            let retired = turn.client.flush_deferred_controls(&cx).await.is_ok();
            turn.mark_retired(retired);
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
                async {
                    loop {
                        let mut client = await_proxy_operation_or_cancellation(
                            cx,
                            &wire_cancellation,
                            Box::pin(async {
                                OwnedMutexGuard::lock(Arc::clone(&self.client), cx)
                                    .await
                                    .map_err(memory_lock_error)
                            }),
                        )
                        .await?;
                        let event = client
                            .poll_subscription_event(
                                cx,
                                &wire_cancellation,
                                self.execution
                                    .as_mut()
                                    .expect("live listener retains its owner"),
                            )
                            .await;
                        // A sibling can retire while this bounded receive turn
                        // owns the driver. Flush its control before returning an
                        // event, even if this listener will never be polled again.
                        let cleanup = client.flush_deferred_controls(cx).await;
                        // The native client correlates every subscription event
                        // before this point. Connection logs and unrelated
                        // progress cannot become catalog events.
                        let _ = client.take_server_notifications();
                        drop(client);
                        let event = event?;
                        cleanup?;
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
