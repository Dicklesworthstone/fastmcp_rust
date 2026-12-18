//! Official Tasks over the proxy's owned native memory/stdio connection.

use fastmcp_client::{
    FinalToolCallOutcome, MemorySubscriptionEvent, MemorySubscriptionExecution,
    SubscriptionTimeoutPolicy,
};
use fastmcp_protocol::{FinalCoreResult, SubscriptionFilter};

use super::{
    Arc, BoxFuture, CoreRequest, CoreResult, Cx, FINAL_LOG_LEVEL_META_KEY,
    FinalProgressNotificationParams, FinalRequestMeta, McpContext, McpError, McpErrorCode,
    McpRequestCancellation, McpResult, MemoryClient, MemoryCoreRequest, MemoryTurn, Mutex,
    ProtocolEra, ProxyAsyncRequest, ProxyMemoryClient, drive_native_request,
    drive_native_request_with_priority, memory_requires_async, next_native_subscription_event,
    relay_upstream_log_message,
};
use crate::proxy::{
    ProxyFinalTaskListener, ProxyFinalTaskListenerEvent, ProxyFinalTaskOperation,
    ProxyFinalTaskResponse, ProxyNativeCatalogCleanup,
};

impl ProxyMemoryClient {
    pub(super) fn require_tasks_relay(&self) -> McpResult<()> {
        self.ensure_open()?;
        if !self.tasks_active {
            return Err(McpError::invalid_request(
                "Proxy memory Tasks require the native client's explicit Tasks policy",
            ));
        }
        crate::proxy::discovery_admits_final_tasks_relay(&self.discovery)
    }

    pub(super) fn task_request_metadata(&self, ctx: &McpContext) -> McpResult<FinalRequestMeta> {
        self.require_tasks_relay()?;
        let mut metadata = self.request_metadata(ctx)?;
        metadata.client_capabilities.extensions = Some(std::collections::BTreeMap::from([(
            fastmcp_protocol::TASKS_EXTENSION.to_owned(),
            serde_json::json!({}),
        )]));
        Ok(metadata)
    }
}

/// Sealed request prepared without starting native I/O under the route lock.
#[doc(hidden)]
pub struct PreparedProxyMemoryTaskRequest {
    backend: ProxyMemoryClient,
    operation: ProxyFinalTaskOperation,
}

impl PreparedProxyMemoryTaskRequest {
    pub(super) fn new(backend: ProxyMemoryClient, operation: ProxyFinalTaskOperation) -> Self {
        Self { backend, operation }
    }

    pub(in crate::proxy) async fn execute(
        self,
        ctx: &McpContext,
        on_progress: &mut (dyn FnMut(FinalProgressNotificationParams) + Send),
    ) -> McpResult<ProxyFinalTaskResponse> {
        Box::pin(async move {
            ctx.ensure_live()?;
            let Self { backend, operation } = self;
            let metadata = backend.task_request_metadata(ctx)?;
            if let ProxyFinalTaskOperation::CallTool { name, arguments } = operation {
                let parameters = serde_json::json!({
                    "name": name, "arguments": arguments, "_meta": metadata,
                });
                let request =
                    CoreRequest::decode(ProtocolEra::Modern2026, "tools/call", Some(&parameters))
                        .map_err(|error| {
                        McpError::invalid_params(format!(
                            "Invalid native proxy Tasks call: {error}"
                        ))
                    })?;
                let result = Box::new(MemoryCoreRequest {
                    backend,
                    allow_tasks: true,
                })
                .execute(ctx, request, on_progress)
                .await?;
                return Ok(ProxyFinalTaskResponse::CallTool(match result {
                    CoreResult::Final(FinalCoreResult::ToolsCall { result, .. }) => {
                        FinalToolCallOutcome::Complete(result)
                    }
                    CoreResult::Final(FinalCoreResult::ToolsCallInputRequired {
                        result, ..
                    }) => FinalToolCallOutcome::InputRequired(result),
                    CoreResult::Final(FinalCoreResult::ToolsCallTask { result }) => {
                        FinalToolCallOutcome::Task(result)
                    }
                    _ => {
                        return Err(McpError::invalid_request(
                            "Unexpected native proxy Tasks tool result",
                        ));
                    }
                }));
            }

            let client = backend.lock_open_client(ctx).await?;
            ctx.ensure_live()?;
            let mut turn = MemoryTurn {
                client,
                cx: ctx.cx().clone(),
                retired: false,
            };
            let _ = turn.client.take_server_notifications();
            let cancellation = McpRequestCancellation::new();
            let mut forward_log = |message| {
                backend.propagate_stop(ctx, &cancellation);
                if !cancellation.is_cancel_requested() {
                    relay_upstream_log_message(ctx, &message);
                    backend.propagate_stop(ctx, &cancellation);
                }
            };
            let outcome = Box::pin(drive_native_request(
                ctx,
                &cancellation,
                &backend.stop,
                async {
                    match operation {
                        ProxyFinalTaskOperation::Get { task_id } => turn
                            .client
                            .get_task_final_with_metadata(
                                ctx.cx(),
                                &cancellation,
                                task_id,
                                metadata,
                                &mut forward_log,
                            )
                            .await
                            .map(ProxyFinalTaskResponse::Get),
                        ProxyFinalTaskOperation::Update {
                            task,
                            input_responses,
                        } => turn
                            .client
                            .update_task_final_with_metadata(
                                ctx.cx(),
                                &cancellation,
                                &task,
                                input_responses,
                                metadata,
                                &mut forward_log,
                            )
                            .await
                            .map(ProxyFinalTaskResponse::Update),
                        ProxyFinalTaskOperation::Cancel { task_id } => turn
                            .client
                            .cancel_task_final_with_metadata(
                                ctx.cx(),
                                &cancellation,
                                task_id,
                                metadata,
                                &mut forward_log,
                            )
                            .await
                            .map(ProxyFinalTaskResponse::Cancel),
                        ProxyFinalTaskOperation::CallTool { .. } => unreachable!("handled above"),
                    }
                },
            ))
            .await;
            let _ = turn.client.take_server_notifications();
            let cleanup = turn.client.flush_deferred_controls(ctx.cx()).await;
            turn.retired = cleanup.is_ok();
            match (outcome, cleanup) {
                (Err(error), Err(cleanup))
                    if error.code == McpErrorCode::RequestCancelled
                        && cleanup.code != McpErrorCode::RequestCancelled =>
                {
                    Err(cleanup)
                }
                (Err(error), _) | (Ok(_), Err(error)) => Err(error),
                (Ok(result), Ok(())) => Ok(result),
            }
        })
        .await
    }
}

/// Sealed opening for one independently owned native Task subscription.
#[doc(hidden)]
pub struct PreparedProxyMemoryTaskListener {
    backend: ProxyMemoryClient,
    notifications: SubscriptionFilter,
}

impl PreparedProxyMemoryTaskListener {
    pub(super) fn new(backend: ProxyMemoryClient, notifications: SubscriptionFilter) -> Self {
        Self {
            backend,
            notifications,
        }
    }

    pub(in crate::proxy) async fn open(
        self,
        ctx: &McpContext,
    ) -> McpResult<Box<dyn ProxyFinalTaskListener>> {
        Box::pin(async move {
            ctx.ensure_live()?;
            let mut metadata = self.backend.task_request_metadata(ctx)?;
            metadata.additional_metadata.remove("progressToken");
            metadata
                .additional_metadata
                .remove(FINAL_LOG_LEVEL_META_KEY);
            admit_task_filter(&self.notifications)?;
            let connection = Arc::clone(&self.backend.client);
            let client = self.backend.lock_open_client(ctx).await?;
            ctx.ensure_live()?;
            let mut turn = MemoryTurn {
                client,
                cx: ctx.cx().clone(),
                retired: false,
            };
            let cancellation = McpRequestCancellation::new();
            let opening = Box::pin(drive_native_request(
                ctx,
                &cancellation,
                &self.backend.stop,
                turn.client.subscribe_with_metadata(
                    ctx.cx(),
                    &cancellation,
                    self.notifications,
                    SubscriptionTimeoutPolicy::default(),
                    metadata,
                ),
            ))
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
            if let Err(error) = ctx
                .ensure_live()
                .map_err(McpError::from)
                .and_then(|()| self.backend.ensure_open())
            {
                drop(execution);
                turn.retired = turn.client.flush_deferred_controls(ctx.cx()).await.is_ok();
                return Err(error);
            }
            turn.retired = true;
            drop(turn);
            Ok(Box::new(MemoryTaskListener {
                client: connection,
                stop: self.backend.stop.clone(),
                execution: Some(execution),
                context: ctx.clone(),
                finished: false,
                cleanup: None,
            }) as Box<dyn ProxyFinalTaskListener>)
        })
        .await
    }
}

fn admit_task_filter(filter: &SubscriptionFilter) -> McpResult<()> {
    let ids = fastmcp_protocol::task_subscription_ids(filter)
        .map_err(|_| McpError::invalid_params("Invalid proxy Tasks subscription filter"))?;
    if ids.is_none_or(|ids| ids.is_empty())
        || filter.tools_list_changed == Some(true)
        || filter.resources_list_changed == Some(true)
        || filter.prompts_list_changed == Some(true)
        || filter
            .resource_subscriptions
            .as_ref()
            .is_some_and(|uris| !uris.is_empty())
        || filter
            .additional
            .keys()
            .any(|key| key != fastmcp_protocol::tasks_extension::TASK_SUBSCRIPTION_IDS_KEY)
    {
        return Err(McpError::invalid_params(
            "Native proxy Tasks listeners require only explicit Task IDs",
        ));
    }
    Ok(())
}

struct MemoryTaskListener {
    client: Arc<Mutex<MemoryClient>>,
    stop: McpRequestCancellation,
    execution: Option<MemorySubscriptionExecution>,
    context: McpContext,
    finished: bool,
    cleanup: Option<BoxFuture<'static, ()>>,
}

impl MemoryTaskListener {
    fn begin_cleanup(&mut self) {
        self.finished = true;
        if self.execution.take().is_none() || self.cleanup.is_some() {
            return;
        }
        // Dropping only this owner elects its cancellation immediately. When
        // another operation owns the reader, that operation services deferred
        // controls before its next bounded receive turn. Never wait forever
        // for a sibling or terminate its subscription just to acquire custody.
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

impl ProxyFinalTaskListener for MemoryTaskListener {
    fn next(
        &mut self,
        _cx: &Cx,
        _cancellation: &McpRequestCancellation,
    ) -> McpResult<ProxyFinalTaskListenerEvent> {
        Err(memory_requires_async())
    }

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
    ) -> BoxFuture<'a, McpResult<ProxyFinalTaskListenerEvent>> {
        Box::pin(async move {
            if self.finished {
                self.finish_cleanup().await;
                return Ok(ProxyFinalTaskListenerEvent::Terminal);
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
                        // Connection logs and unrelated progress have no place in
                        // a Task status stream. The native executor never treats
                        // either as this subscription's activity or deadline refresh.
                        match event {
                            Some(MemorySubscriptionEvent::Acknowledged { accepted, .. }) => {
                                return Ok(ProxyFinalTaskListenerEvent::Acknowledged(accepted));
                            }
                            Some(MemorySubscriptionEvent::Task(notification)) => {
                                return Ok(ProxyFinalTaskListenerEvent::Notification(
                                    *notification,
                                ));
                            }
                            Some(MemorySubscriptionEvent::Terminal) => {
                                self.finished = true;
                                self.execution = None;
                                return Ok(ProxyFinalTaskListenerEvent::Terminal);
                            }
                            Some(MemorySubscriptionEvent::Notification(_)) => {
                                return Err(McpError::invalid_request(
                                    "Core notification entered a proxy Tasks subscription",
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

#[cfg(test)]
mod tests;
