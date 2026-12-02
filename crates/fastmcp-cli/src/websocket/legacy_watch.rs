//! Caller-driven observation for an initialized exact-2024 WebSocket.

use super::*;
use fastmcp_protocol::{JsonRpcRequest, ServerCapabilities, SubscriptionFilter};

fn validate_capabilities(
    capabilities: &ServerCapabilities,
    filter: &SubscriptionFilter,
) -> McpResult<()> {
    let tools = filter.tools_list_changed != Some(true)
        || capabilities.tools.as_ref().is_some_and(|value| value.list_changed);
    let resources = filter.resources_list_changed != Some(true)
        || capabilities.resources.as_ref().is_some_and(|value| value.list_changed);
    let prompts = filter.prompts_list_changed != Some(true)
        || capabilities.prompts.as_ref().is_some_and(|value| value.list_changed);
    let updates = filter.resource_subscriptions.as_ref().is_none_or(Vec::is_empty)
        || capabilities.resources.as_ref().is_some_and(|value| value.subscribe);
    if !tools || !resources || !prompts || !updates {
        return Err(McpError::invalid_params(
            "legacy WebSocket peer does not advertise every requested watch capability",
        ));
    }
    filter.validate_resource_subscriptions().map_err(|_| {
        McpError::invalid_params("legacy watch resource filters must be bounded absolute URIs")
    })?;
    Ok(())
}

fn selected(filter: &SubscriptionFilter, notification: &JsonRpcRequest) -> bool {
    match notification.method.as_str() {
        "notifications/tools/list_changed" => filter.tools_list_changed == Some(true),
        "notifications/resources/list_changed" => filter.resources_list_changed == Some(true),
        "notifications/prompts/list_changed" => filter.prompts_list_changed == Some(true),
        "notifications/resources/updated" => notification
            .params
            .as_ref()
            .and_then(|params| params.get("uri"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|uri| {
                filter.resource_subscriptions.as_ref().is_some_and(|resources| {
                    resources.iter().any(|requested| requested == uri)
                })
            }),
        _ => false,
    }
}

pub(super) async fn execute<IO>(
    cx: &Cx,
    client: &mut WebSocketClient<IO>,
    filter: SubscriptionFilter,
    control: &mut WatchControl,
    output: &mut WatchOutput,
) -> McpResult<WatchEnd>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Admit the whole selection before the first subscription side effect.
    // The CLI never resolves or fetches resource URIs.
    validate_capabilities(client.session().server_capabilities(), &filter)?;
    for uri in filter.resource_subscriptions.iter().flatten() {
        control
            .wait(cx, async {
                client.subscribe_resource(cx, uri).await.map_err(|error| {
                    operation_failure(error, "legacy watch resource subscription was not admitted")
                })
            })
            .await?;
    }
    output.legacy_ready(cx, control.budget, &filter)?;
    let cancellation = McpRequestCancellation::new();
    loop {
        let notification = control
            .wait(cx, async {
                client.poll_legacy_notification(cx, Some(&cancellation)).await.map_err(|error| {
                    operation_failure(
                        error,
                        "legacy WebSocket watch ended before its event limit; observation is incomplete",
                    )
                })
            })
            .await?;
        if let Some(notification) = notification
            && selected(&filter, &notification)
            && let Some(end) = output.observe_legacy(cx, control.budget, &notification)?
        {
            return Ok(end);
        }
        // Discarded valid categories do not consume the event allowance, but
        // they do consume the original observation budget and yield the caller.
        watch_remaining(cx, control.budget)?;
        asupersync::runtime::yield_now().await;
    }
}
