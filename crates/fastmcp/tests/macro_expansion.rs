//! Integration tests for procedural macro expansion.
//!
//! These tests verify that `#[tool]`, `#[resource]`, `#[prompt]`, and
//! `#[derive(JsonSchema)]` macros generate correct handler implementations
//! with proper trait impls, parameter extraction, schema generation,
//! doc comments, async handling, and return type conversion.

// Test-specific clippy allowances:
// - unused_async: async functions are intentionally async to test macro handling
// - struct_field_names: test structs use explicit naming for clarity
// - similar_names: test functions have intentionally similar names
// - too_many_lines: test file needs comprehensive coverage
// - unnecessary_wraps: testing Result return type handling
// - enum_variant_names: test enums for schema testing
// - dead_code: test structs/enums exist only for schema generation testing
#![allow(clippy::unused_async)]
#![allow(clippy::struct_field_names)]
#![allow(clippy::similar_names)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::enum_variant_names)]
#![allow(dead_code)]

use asupersync::conformance::{ConformanceTarget, LabRuntimeTarget};
use asupersync::{LabConfig, LabRuntime};
use fastmcp_rust::serde_json::json;
#[cfg(feature = "tasks")]
use fastmcp_rust::{
    ApplicationTaskSupervisor, FinalTaskRuntime, FinalTaskRuntimeConfig, FinalTaskSupervisorFuture,
    FinalTaskSupervisorHandoff, FinalTaskWorkDescriptor, InMemoryFinalTaskStore,
    MISSING_REQUIRED_CLIENT_CAPABILITY_ERROR_CODE,
};
use fastmcp_rust::{
    CacheScope, CacheTtl, CompleteResult, Content, ContentBlock, Cx, EmbeddedResourceContents,
    FinalAbsoluteUri, FinalCallToolResult, FinalGetPromptResult, FinalPromptMessage,
    FinalReadResourceResult, FinalToolOutcome, Implementation, InboundRequestContext,
    InboundRequestTransport, InputRequiredResult, JsonRpcRequest, JsonSchema,
    MODERN_PROTOCOL_VERSION, McpContext, McpError, McpOutcome, McpResult, ModernConnection,
    Outcome, PromptHandler, PromptMessage, ResourceContent, ResourceHandler, ResultMeta, Role,
    ToolHandler, prompt, resource, tool,
};
use fastmcp_server::Server;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
#[cfg(feature = "tasks")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "tasks")]
use std::task::Poll;

#[cfg(feature = "tasks")]
#[test]
fn task_retirement_admission_is_forwarded_by_all_facade_routes() {
    fn forwarded<'a>(
        admission: fastmcp_rust::FinalTaskRetirementAdmission<'a>,
    ) -> fastmcp_rust::modern::FinalTaskRetirementAdmission<'a> {
        let admission: fastmcp_rust::server::FinalTaskRetirementAdmission<'a> = admission;
        admission
    }

    let _: for<'a> fn(
        fastmcp_server::FinalTaskRetirementAdmission<'a>,
    ) -> fastmcp_rust::modern::FinalTaskRetirementAdmission<'a> = forwarded;
}

fn test_ctx() -> McpContext {
    McpContext::new(Cx::for_testing(), 1)
}

fn run_outcome<T, F>(future: F) -> McpOutcome<T>
where
    T: Send + 'static,
    F: Future<Output = McpOutcome<T>> + Send + 'static,
{
    let mut runtime = LabRuntime::new(LabConfig::new(0xF45A_5A11).max_steps(2_000));
    LabRuntimeTarget::block_on(&mut runtime, future)
}

fn expect_outcome_ok<T>(outcome: McpOutcome<T>) -> T {
    match outcome {
        Outcome::Ok(value) => value,
        Outcome::Err(error) => panic!("expected successful handler outcome, got {error}"),
        Outcome::Cancelled(_) => panic!("expected successful handler outcome, got cancellation"),
        Outcome::Panicked(_) => panic!("expected successful handler outcome, got panic"),
    }
}

fn expect_text(content: &Content) -> &str {
    if let Content::Text { text } = content {
        text
    } else {
        assert!(
            matches!(content, Content::Text { .. }),
            "Expected Text content"
        );
        ""
    }
}

// MAC-01 / TOOL-02 / RES-02: wire names must never become dispatch locals.
mod parameter_hygiene {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TOOL_CALLS: AtomicUsize = AtomicUsize::new(0);
    static ASYNC_TOOL_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[tool]
    fn arguments(arguments: serde_json::Value, amount: u32) -> String {
        TOOL_CALLS.fetch_add(1, Ordering::SeqCst);
        format!("nested={};amount={amount}", arguments["amount"])
    }

    #[test]
    fn tool_arguments_read_the_validated_top_level_fields() {
        TOOL_CALLS.store(0, Ordering::SeqCst);
        let request = test_ctx();
        let wire = json!({"arguments": {"amount": 999}, "amount": 7});
        let content = Arguments
            .call(&request, wire.clone())
            .expect("valid arguments");
        assert_eq!(expect_text(&content[0]), "nested=999;amount=7");
        assert_eq!(TOOL_CALLS.load(Ordering::SeqCst), 1);

        // A valid nested value cannot rescue an invalid top-level argument.
        let error = Arguments
            .call(
                &request,
                json!({"arguments": {"amount": 7}, "amount": "bad"}),
            )
            .expect_err("the top-level amount remains the source of truth");
        assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
        assert_eq!(TOOL_CALLS.load(Ordering::SeqCst), 1);

        on_caller_runtime(async {
            let connection = ModernConnection::new();
            let server = Server::new("macro-tool-hygiene", "1.0")
                .tool(Arguments)
                .try_build()
                .expect("the generated input schema registers");
            let response = schema_bound_wire_call(&server, &connection, "arguments", wire).await;
            let result = schema_bound_complete(response);
            assert_eq!(result["content"][0]["text"], "nested=999;amount=7");
        });
        assert_eq!(TOOL_CALLS.load(Ordering::SeqCst), 2);
    }

    #[tool(defaults(ctx = 2, optional = 3))]
    async fn ctx(
        request: &McpContext,
        arguments: String,
        ctx: u32,
        optional: Option<u32>,
        tail: Option<String>,
    ) -> McpResult<String> {
        request.checkpoint()?;
        ASYNC_TOOL_CALLS.fetch_add(1, Ordering::SeqCst);
        asupersync::runtime::yield_now().await;
        Ok(format!("{arguments}:{ctx}:{optional:?}:{tail:?}"))
    }

    #[test]
    fn async_tool_context_defaults_and_optional_arguments_keep_their_owners() {
        ASYNC_TOOL_CALLS.store(0, Ordering::SeqCst);
        for (wire, expected) in [
            (json!({"arguments": "payload"}), "payload:2:Some(3):None"),
            (
                json!({"arguments": "payload", "ctx": 7, "optional": 8, "tail": "end"}),
                "payload:7:Some(8):Some(\"end\")",
            ),
        ] {
            let request = test_ctx();
            let content =
                expect_outcome_ok(run_outcome(
                    async move { Ctx.call_async(&request, wire).await },
                ));
            assert_eq!(expect_text(&content[0]), expected);
        }
        let request = test_ctx();
        let outcome = run_outcome(async move {
            Ctx.call_async(&request, json!({"arguments": "payload", "ctx": "bad"}))
                .await
        });
        let Outcome::Err(error) = outcome else {
            panic!("an invalid wire ctx must fail before the async handler");
        };
        assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
        assert_eq!(ASYNC_TOOL_CALLS.load(Ordering::SeqCst), 2);
    }

    #[resource(uri = "hygiene://sync/{uri}/{uri_params}/{ctx}/{tail}")]
    fn uri(
        request: &McpContext,
        uri: String,
        uri_params: String,
        ctx: u32,
        tail: u32,
    ) -> McpResult<String> {
        request.checkpoint()?;
        Ok(format!("{uri}:{uri_params}:{ctx}:{tail}"))
    }

    #[test]
    fn resource_parameters_preserve_context_and_full_routed_uri() {
        let request = test_ctx();
        let full_uri = "hygiene://sync/page/slot/7/9";
        let mut parameters = HashMap::from([
            ("uri".to_owned(), "page".to_owned()),
            ("uri_params".to_owned(), "slot".to_owned()),
            ("ctx".to_owned(), "7".to_owned()),
            ("tail".to_owned(), "9".to_owned()),
        ]);
        let contents = UriResource
            .read_with_uri(&request, full_uri, &parameters)
            .expect("all captures retain their wire values");
        assert_eq!(contents[0].uri, full_uri);
        assert_eq!(contents[0].text.as_deref(), Some("page:slot:7:9"));

        parameters.insert("tail".to_owned(), "bad".to_owned());
        let error = UriResource
            .read_with_uri(&request, full_uri, &parameters)
            .expect_err("invalid later captures cannot be hidden by uri_params");
        assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);

        on_caller_runtime(async {
            let connection = ModernConnection::new();
            let server = Server::new("macro-resource-hygiene", "1.0")
                .resource(UriResource)
                .try_build()
                .expect("the resource template registers");
            let request = JsonRpcRequest::new(
                "resources/read",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "uri": full_uri,
                })),
                64_i64,
            );
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request)
                .await
                .expect("the resource read returns a wire response");
            let result = schema_bound_complete(response);
            assert_eq!(result["contents"][0]["uri"], full_uri);
            assert_eq!(result["contents"][0]["text"], "page:slot:7:9");
        });
    }

    #[resource(uri = "hygiene://async/{uri}{?uri_params,ctx,tail}")]
    async fn uri_params(
        request: &McpContext,
        uri: String,
        uri_params: Option<String>,
        ctx: Option<u32>,
        tail: Option<u32>,
    ) -> McpResult<String> {
        request.checkpoint()?;
        asupersync::runtime::yield_now().await;
        Ok(format!("{uri}:{uri_params:?}:{ctx:?}:{tail:?}"))
    }

    #[test]
    fn async_resource_optional_parameters_preserve_full_routed_uri() {
        for (full_uri, parameters, expected) in [
            (
                "hygiene://async/page",
                HashMap::from([("uri".to_owned(), "page".to_owned())]),
                "page:None:None:None",
            ),
            (
                "hygiene://async/page?uri_params=slot&ctx=7&tail=9",
                HashMap::from([
                    ("uri".to_owned(), "page".to_owned()),
                    ("uri_params".to_owned(), "slot".to_owned()),
                    ("ctx".to_owned(), "7".to_owned()),
                    ("tail".to_owned(), "9".to_owned()),
                ]),
                "page:Some(\"slot\"):Some(7):Some(9)",
            ),
        ] {
            let request = test_ctx();
            let contents = expect_outcome_ok(run_outcome(async move {
                UriParamsResource
                    .read_async_with_uri(&request, full_uri, &parameters)
                    .await
            }));
            assert_eq!(contents[0].uri, full_uri);
            assert_eq!(contents[0].text.as_deref(), Some(expected));
        }
    }

    mod resumable {
        use super::*;
        use fastmcp_rust::MrtrCompletedInputs;
        use fastmcp_rust::server::FinalMethodOutcome;

        #[tool]
        fn request_cx(
            request: &McpContext,
            resume_inputs: String,
            ctx: Option<&MrtrCompletedInputs>,
            value: u32,
        ) -> fastmcp_rust::FinalToolOutcome {
            request
                .checkpoint()
                .expect("the request context remains intact");
            fastmcp_rust::FinalToolOutcome::Complete(final_tool_payload(&format!(
                "{resume_inputs}:{value}:{}",
                ctx.is_none()
            )))
        }

        #[resource(uri = "hygiene://resume/{uri_params}/{tail}")]
        async fn uri(
            request: &McpContext,
            uri_params: String,
            ctx: Option<&MrtrCompletedInputs>,
            tail: u32,
        ) -> FinalMethodOutcome<FinalReadResourceResult> {
            request
                .checkpoint()
                .expect("the request context remains intact");
            asupersync::runtime::yield_now().await;
            FinalMethodOutcome::Complete(final_resource_payload(&format!(
                "{uri_params}:{tail}:{}",
                ctx.is_none()
            )))
        }

        #[prompt]
        fn arguments(
            request: &McpContext,
            resume_inputs: String,
            ctx: Option<&MrtrCompletedInputs>,
            tail: u32,
        ) -> FinalMethodOutcome<FinalGetPromptResult> {
            request
                .checkpoint()
                .expect("the request context remains intact");
            FinalMethodOutcome::Complete(final_prompt_payload(&format!(
                "{resume_inputs}:{tail}:{}",
                ctx.is_none()
            )))
        }

        #[test]
        fn mrtr_parameter_names_do_not_replace_dispatch_owners() {
            for retry_hook in [false, true] {
                expect_outcome_ok(run_outcome(async move {
                    let request = test_ctx();
                    let wire = json!({"resume_inputs": "tool", "value": 7});
                    let tool = if retry_hook {
                        RequestCx
                            .call_final_outcome_async_resuming_in_request(
                                &request,
                                request.cx(),
                                wire,
                                None,
                            )
                            .await
                    } else {
                        RequestCx
                            .call_final_outcome_async_in_request(&request, request.cx(), wire)
                            .await
                    };
                    let FinalToolOutcome::Complete(tool) = expect_outcome_ok(tool) else {
                        panic!("the tool returned a complete result");
                    };
                    let ContentBlock::Text { text, .. } = &tool.payload.content[0] else {
                        panic!("the tool returned its argument text");
                    };
                    assert_eq!(text, "tool:7:true");

                    let parameters = HashMap::from([
                        ("uri_params".to_owned(), "resource".to_owned()),
                        ("tail".to_owned(), "9".to_owned()),
                    ]);
                    let resource = if retry_hook {
                        UriResource
                            .read_final_outcome_async_with_uri_resuming_in_request(
                                &request,
                                request.cx(),
                                "hygiene://resume/resource/9",
                                &parameters,
                                None,
                            )
                            .await
                    } else {
                        UriResource
                            .read_final_outcome_async_with_uri_in_request(
                                &request,
                                request.cx(),
                                "hygiene://resume/resource/9",
                                &parameters,
                            )
                            .await
                    };
                    let FinalMethodOutcome::Complete(resource) = expect_outcome_ok(resource) else {
                        panic!("the resource returned a complete result");
                    };
                    let EmbeddedResourceContents::Text { text, .. } = &resource.payload.contents[0]
                    else {
                        panic!("the resource returned its argument text");
                    };
                    assert_eq!(text, "resource:9:true");

                    let parameters = HashMap::from([
                        ("resume_inputs".to_owned(), "prompt".to_owned()),
                        ("tail".to_owned(), "11".to_owned()),
                    ]);
                    let prompt = if retry_hook {
                        ArgumentsPrompt
                            .get_final_outcome_async_resuming_in_request(
                                &request,
                                request.cx(),
                                parameters,
                                None,
                            )
                            .await
                    } else {
                        ArgumentsPrompt
                            .get_final_outcome_async_in_request(&request, request.cx(), parameters)
                            .await
                    };
                    let FinalMethodOutcome::Complete(prompt) = expect_outcome_ok(prompt) else {
                        panic!("the prompt returned a complete result");
                    };
                    let ContentBlock::Text { text, .. } = &prompt.payload.messages[0].content
                    else {
                        panic!("the prompt returned its argument text");
                    };
                    assert_eq!(text, "prompt:11:true");
                    Outcome::Ok(())
                }));
            }
        }
    }
}

/// Final input responses are a public, validated correlation map rather than
/// a caller-assembled JSON object. The root, modern, and prelude spellings
/// must remain constructible from a facade-only dependency.
#[test]
fn facade_final_input_response_surface_is_constructible() {
    use fastmcp_rust::{FinalInputResponseCorrelationError, FinalInputResponses, modern, prelude};

    let root = FinalInputResponses::try_from_entries(Vec::new()).expect("empty root responses");
    let modern =
        modern::FinalInputResponses::try_from_entries(Vec::new()).expect("empty modern responses");
    let prelude = prelude::FinalInputResponses::try_from_entries(Vec::new())
        .expect("empty prelude responses");

    assert!(root.is_empty());
    assert!(modern.is_empty());
    assert!(prelude.is_empty());
    assert_eq!(
        FinalInputResponseCorrelationError::MissingResponse.to_string(),
        "missing final input response"
    );
}

/// The experimental facade exposes the caller-driven async URI/Upgrade client
/// and the era-pinned async server lifecycle. Synchronous split-transport
/// client wrappers must not reappear through the facade.
#[cfg(feature = "websocket-experimental")]
#[test]
fn facade_websocket_surface_is_namespace_consistent() {
    use fastmcp_rust::{
        AsyncWsClientTransport, AsyncWsServerTransport, Cx, McpResult, prelude, server, transport,
    };

    async fn composes_actual_async_websocket_client(cx: &Cx) -> McpResult<()> {
        let transport = AsyncWsClientTransport::connect(cx, "ws://127.0.0.1:9000/mcp")
            .await
            .map_err(|error| McpError::internal_error(error.to_string()))?;
        let client = fastmcp_rust::ClientBuilder::new()
            .connect_websocket_with_cx(cx, transport)
            .await?;
        let _ = client.session();

        let modern_transport = AsyncWsClientTransport::connect(cx, "ws://127.0.0.1:9001/mcp")
            .await
            .map_err(|error| McpError::internal_error(error.to_string()))?;
        let modern_client = fastmcp_rust::modern::ClientBuilder::new()
            .connect_websocket_with_cx(cx, modern_transport)
            .await?;
        let _ = modern_client.session();

        let modern_listener = fastmcp_rust::modern::server_builder("modern-ws", "1.0")
            .build()
            .bind_websocket(cx, "127.0.0.1:0")
            .await?;
        let _ = modern_listener.local_addr()?;

        #[cfg(feature = "legacy-2024-11-05")]
        {
            let legacy_transport = AsyncWsClientTransport::connect(cx, "ws://127.0.0.1:9002/mcp")
                .await
                .map_err(|error| McpError::internal_error(error.to_string()))?;
            let legacy_client = fastmcp_rust::legacy_2024::ClientBuilder::new()
                .connect_websocket_with_cx(cx, legacy_transport)
                .await?;
            let _ = legacy_client.server_capabilities();

            let auto_client = fastmcp_rust::auto::ClientBuilder::new()
                .connect_websocket_auto_with_cx(cx, move |_| async move {
                    AsyncWsClientTransport::connect(cx, "ws://127.0.0.1:9003/mcp")
                        .await
                        .map_err(|error| McpError::internal_error(error.to_string()))
                })
                .await?;
            let _ = auto_client.session();

            let legacy_listener = fastmcp_rust::legacy_2024::server_builder("legacy-ws", "1.0")
                .build()
                .bind_websocket(cx, "127.0.0.1:0")
                .await?;
            let _ = legacy_listener.local_addr()?;
        }

        Ok(())
    }

    async fn binds_modern_websocket(
        server: fastmcp_rust::modern::Server,
        cx: &Cx,
    ) -> McpResult<()> {
        let listener = server.bind_websocket(cx, "127.0.0.1:0").await?;
        let _ = listener.local_addr()?;
        Ok(())
    }

    #[cfg(feature = "legacy-2024-11-05")]
    async fn binds_legacy_websocket(
        server: fastmcp_rust::legacy_2024::Server,
        cx: &Cx,
    ) -> McpResult<()> {
        let listener = server.bind_websocket(cx, "127.0.0.1:0").await?;
        let _ = listener.local_addr()?;
        Ok(())
    }

    fn exposes_async_websocket_types<IO>() {
        let _: Option<AsyncWsClientTransport<IO>> = None;
        let _: Option<AsyncWsServerTransport<()>> = None;
        let _: Option<server::BoundWebSocketServer> = None;
        let _: Option<server::WebSocketServerShutdown> = None;
        let _: Option<transport::websocket::WebSocketListener> = None;
        let _: Option<transport::websocket::WebSocketUpgradeAdmission> = None;
        let _: Option<prelude::WebSocketResponse> = None;
        let _: Option<prelude::BoundWebSocketServer> = None;
        let _: Option<prelude::WebSocketServerShutdown> = None;
        let _ = binds_modern_websocket;
        #[cfg(feature = "legacy-2024-11-05")]
        {
            let _ = binds_legacy_websocket;
        }
    }

    let _ = composes_actual_async_websocket_client;
    let _ = exposes_async_websocket_types::<()>;
}

// This module intentionally imports every macro dependency through the facade
// only. It is a focused packaging proof: a downstream user needs neither a
// component crate nor serde_json/asupersync as a direct dependency.
mod facade_only_macro_compile_proofs {
    use fastmcp_rust::{
        CompleteResult, Content, FinalCallToolResult, JsonSchema, McpContext, PromptHandler,
        PromptMessage, ResourceContent, ResourceHandler, Role, ToolHandler, prompt, resource, tool,
    };

    #[derive(JsonSchema)]
    struct FacadeOnlySchema {
        title: String,
    }

    #[tool]
    fn facade_only_legacy_tool(name: String) -> String {
        format!("hello, {name}")
    }

    #[cfg_attr(feature = "tasks", tool(tasks))]
    #[cfg_attr(not(feature = "tasks"), tool)]
    fn facade_only_final_task_tool() -> fastmcp_rust::FinalToolOutcome {
        fastmcp_rust::FinalToolOutcome::Complete(CompleteResult::new(
            FinalCallToolResult {
                content: Vec::new(),
                is_error: false,
                structured_content: None,
            },
            super::final_result_meta(),
        ))
    }

    #[resource(uri = "facade://macro-proof")]
    fn facade_only_resource(_ctx: &McpContext) -> String {
        "facade resource".to_string()
    }

    #[prompt]
    fn facade_only_prompt(name: String) -> Vec<PromptMessage> {
        vec![PromptMessage {
            role: Role::User,
            content: Content::text(name),
        }]
    }

    #[test]
    fn facade_only_paths_compile_every_macro_family_and_keep_legacy_names() {
        assert_eq!(FacadeOnlySchema::json_schema()["type"], "object");
        assert_eq!(
            FacadeOnlyLegacyTool.definition().name,
            "facade_only_legacy_tool"
        );
        assert_eq!(
            FacadeOnlyFinalTaskTool.declares_final_tasks(),
            cfg!(feature = "tasks")
        );
        assert_eq!(
            FacadeOnlyResourceResource.definition().uri,
            "facade://macro-proof"
        );
        assert_eq!(
            FacadeOnlyPromptPrompt.definition().name,
            "facade_only_prompt"
        );

        #[cfg(feature = "legacy-2024-11-05")]
        {
            let _: Option<fastmcp_rust::legacy_2024::CancelledParams> = None;
            let _: Option<fastmcp_rust::legacy_2024::InitializeParams> = None;
            let _: Option<fastmcp_rust::legacy_2024::Tool> = None;
        }
        let _: Option<fastmcp_rust::modern::FinalCallToolParams> = None;
        let _: Option<ResourceContent> = None;
    }
}

/// An Apps UI declaration belongs only to the final catalog projection.  The
/// legacy tool definition remains its exact legacy shape even when the Apps
/// facade feature is selected.
#[cfg(feature = "apps")]
#[tool(ui(resource_uri = "ui://apps.example.test/weather", visibility = ["model", "app"]))]
fn facade_apps_ui_metadata_tool() -> String {
    "weather".to_owned()
}

#[cfg(feature = "apps")]
#[test]
fn tool_apps_ui_metadata_is_final_only() {
    let handler = FacadeAppsUiMetadataTool;
    let metadata = handler
        .final_metadata()
        .expect("the Apps UI macro emits final tool metadata");
    assert_eq!(
        metadata.get("ui"),
        Some(&json!({
            "resourceUri": "ui://apps.example.test/weather",
            "visibility": ["model", "app"],
        }))
    );

    let legacy_tool = fastmcp_rust::serde_json::to_value(handler.definition())
        .expect("the legacy tool definition serializes");
    assert!(
        legacy_tool.get("_meta").is_none(),
        "Apps metadata must not be projected onto the exact legacy tool definition"
    );
}

#[cfg(feature = "apps")]
#[test]
fn facade_only_dual_era_apps_and_subscription_surfaces_compile() {
    use fastmcp_rust::{
        FinalAbsoluteUri, FinalCoreResult, HttpSubscriptionListener, MAX_MCP_APPS_CSP_DOMAIN_BYTES,
        MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE, MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES,
        MAX_MCP_APPS_UI_METADATA_MEMBERS, MCP_APPS_DEPRECATED_RESOURCE_URI_METADATA_KEY,
        MCP_APPS_UI_METADATA_KEY, McpAppsDisplayMode, McpAppsLifecycleError, McpAppsMetadataError,
        McpAppsResourceBinding, McpAppsResourceBindingError, McpAppsResourceCsp,
        McpAppsResourceMetadata, McpAppsResourcePermission, McpAppsResourcePermissions,
        McpAppsResultProjectionError, McpAppsToolMetadata, McpAppsToolResult,
        McpAppsToolVisibility, McpAppsViewLifecycle, ModernHttpResponseStream,
        ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionListener, RequestId, SseLimits,
        SubscriptionFilter, modern, prelude, project_final_core_tools_call_result,
    };

    let resource_uri = FinalAbsoluteUri::parse("ui://apps.example.test/view")
        .expect("facade must expose final absolute URI parsing");
    let metadata =
        McpAppsToolMetadata::try_new(Some(resource_uri), Some(vec![McpAppsToolVisibility::Model]))
            .expect("facade must expose valid final MCP Apps metadata admission");
    assert_eq!(
        metadata.effective_visibility(),
        &[McpAppsToolVisibility::Model]
    );
    assert!(
        metadata
            .to_open_metadata()
            .expect("facade metadata encoding must remain available")
            .entries()
            .contains_key(MCP_APPS_UI_METADATA_KEY)
    );

    let csp = McpAppsResourceCsp::try_new(
        Some(vec!["https://api.example.test".to_owned()]),
        None,
        None,
        None,
    )
    .expect("facade must expose bounded MCP Apps CSP admission");
    let permissions = McpAppsResourcePermissions {
        camera: Some(McpAppsResourcePermission {}),
        ..McpAppsResourcePermissions::default()
    };
    let resource_metadata = McpAppsResourceMetadata::try_new(
        Some(csp),
        Some(permissions),
        Some("apps.example.test".to_owned()),
        Some(true),
    )
    .expect("facade must expose bounded MCP Apps resource metadata admission");
    assert_eq!(resource_metadata.prefers_border, Some(true));
    let tool_result = McpAppsToolResult::try_new(Vec::new(), false, None)
        .expect("facade must expose bounded MCP Apps tool-result construction");
    assert!(tool_result.content.is_empty());
    assert_eq!(McpAppsDisplayMode::Pip, McpAppsDisplayMode::Pip);

    let mut lifecycle = McpAppsViewLifecycle::default();
    lifecycle
        .begin_initialize()
        .expect("final Apps lifecycle initialization must be admitted");
    lifecycle
        .initialization_succeeded()
        .expect("final Apps lifecycle initialization response must be admitted");
    lifecycle
        .admit_initialized()
        .expect("final Apps lifecycle notification must be admitted");
    assert!(lifecycle.permits_application_traffic());

    let non_ui_uri = FinalAbsoluteUri::parse("https://apps.example.test/view")
        .expect("only the URI scheme differs from the accepted metadata baseline");
    assert_eq!(
        McpAppsToolMetadata::try_new(Some(non_ui_uri), Some(vec![McpAppsToolVisibility::Model]),),
        Err(McpAppsMetadataError::ResourceUriMustUseUiPrefix),
        "changing only the resource URI scheme must be rejected"
    );

    let event = ModernHttpSubscriptionListenEvent::Acknowledged {
        accepted_filter: SubscriptionFilter::default(),
    };
    assert!(matches!(
        event,
        ModernHttpSubscriptionListenEvent::Acknowledged { .. }
    ));

    let _: fn(
        ModernHttpResponseStream,
        RequestId,
        SubscriptionFilter,
        SseLimits,
    ) -> Result<
        ModernHttpSubscriptionListener,
        fastmcp_rust::ModernHttpSubscriptionListenError,
    > = ModernHttpResponseStream::into_final_subscriptions_listener;
    let _: fn(&FinalCoreResult) -> Result<McpAppsToolResult, McpAppsResultProjectionError> =
        project_final_core_tools_call_result;
    let _: fn(&modern::FinalTool) -> Result<Option<McpAppsResourceBinding>, McpAppsMetadataError> =
        modern::FinalTool::mcp_apps_resource_binding;
    let _: fn(
        &modern::FinalResource,
    ) -> Result<Option<McpAppsResourceMetadata>, McpAppsMetadataError> =
        modern::FinalResource::mcp_apps_metadata;

    let _: Option<HttpSubscriptionListener<'static>> = None;
    let _: Option<modern::ModernHttpSubscriptionListenEvent> = None;
    let _: Option<modern::ModernHttpSubscriptionListener> = None;
    let _: Option<prelude::McpAppsToolMetadata> = None;
    let _: Option<prelude::McpAppsResourceBinding> = None;
    let _: Option<prelude::McpAppsResourceCsp> = None;
    let _: Option<prelude::McpAppsResourcePermission> = None;
    let _: Option<prelude::McpAppsResourcePermissions> = None;
    let _: Option<prelude::McpAppsToolResult> = None;
    let _: Option<prelude::McpAppsViewLifecycle> = None;
    let _: Option<prelude::HttpSubscriptionListener<'static>> = None;
    let _: Option<prelude::ModernHttpSubscriptionListenEvent> = None;
    let _: Option<prelude::ModernHttpSubscriptionListener> = None;
    let _: usize = prelude::MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE;
    let _: usize = prelude::MAX_MCP_APPS_CSP_DOMAIN_BYTES;
    let _: usize = prelude::MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES;
    let _: usize = prelude::MAX_MCP_APPS_UI_METADATA_MEMBERS;
    assert_eq!(prelude::MCP_APPS_UI_METADATA_KEY, MCP_APPS_UI_METADATA_KEY);
    let _: Option<McpAppsLifecycleError> = None;
    let _: Option<McpAppsResourceBindingError> = None;
    let _: usize = MAX_MCP_APPS_UI_METADATA_MEMBERS;
    let _: usize = MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES;
    let _: usize = MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE;
    let _: usize = MAX_MCP_APPS_CSP_DOMAIN_BYTES;
    assert_eq!(
        MCP_APPS_DEPRECATED_RESOURCE_URI_METADATA_KEY,
        "ui/resourceUri"
    );
}

#[cfg(all(feature = "apps", feature = "legacy-2024-11-05"))]
#[test]
fn facade_only_apps_with_legacy_companion_surfaces_compile() {
    use fastmcp_rust::legacy_2024;

    let _: Option<legacy_2024::LegacyReverseRequestHandlers> = None;
    let _: Option<legacy_2024::LegacySamplingRequestHandler> = None;
    let _: Option<legacy_2024::LegacyRootsRequestHandler> = None;
    let _: Option<fastmcp_rust::LegacySseHttpClient> = None;
}

#[cfg(feature = "proxy")]
#[test]
fn facade_only_typed_proxy_catalogs_compile_for_legacy_and_final_eras() {
    use fastmcp_rust::{
        CoreResult, FinalPrompt, FinalResource, FinalResourceTemplate, FinalTool, JsonValue,
        McpContext, McpResult, Prompt, ProtocolEra, ProxyClient, ProxyFinalCatalog,
        ProxyPromptCatalog, ProxyResourceCatalog, ProxyResourceTemplateCatalog, ProxyToolCatalog,
        ProxyTypedCatalog, Resource, ResourceTemplate, Tool,
    };

    let legacy = ProxyTypedCatalog {
        tools: ProxyToolCatalog::Legacy(Vec::<Tool>::new()),
        resources: ProxyResourceCatalog::Legacy(Vec::<Resource>::new()),
        resource_templates: ProxyResourceTemplateCatalog::Legacy(Vec::<ResourceTemplate>::new()),
        prompts: ProxyPromptCatalog::Legacy(Vec::<Prompt>::new()),
    };
    assert_eq!(
        legacy.era().expect("legacy catalog has one exact era"),
        ProtocolEra::Legacy2024
    );

    let final_catalog = ProxyTypedCatalog {
        tools: ProxyToolCatalog::Final(ProxyFinalCatalog::new(Vec::<FinalTool>::new())),
        resources: ProxyResourceCatalog::Final(ProxyFinalCatalog::new(Vec::<FinalResource>::new())),
        resource_templates: ProxyResourceTemplateCatalog::Final(ProxyFinalCatalog::new(Vec::<
            FinalResourceTemplate,
        >::new(
        ))),
        prompts: ProxyPromptCatalog::Final(ProxyFinalCatalog::new(Vec::<FinalPrompt>::new())),
    };
    assert_eq!(
        final_catalog
            .era()
            .expect("final catalog has one exact era"),
        ProtocolEra::Modern2026
    );
    assert!(final_catalog.final_tools().is_some());
    assert!(final_catalog.final_resources().is_some());
    assert!(final_catalog.final_resource_templates().is_some());
    assert!(final_catalog.final_prompts().is_some());

    let _: fn(&ProxyClient) -> McpResult<ProxyTypedCatalog> = ProxyClient::catalog_typed;
    let _: fn(&ProxyClient, &McpContext, &str, JsonValue) -> McpResult<CoreResult> =
        ProxyClient::call_tool_typed;
    let _: fn(&ProxyClient, &McpContext, &str) -> McpResult<CoreResult> =
        ProxyClient::read_resource_typed;
    let _: fn(
        &ProxyClient,
        &McpContext,
        &str,
        std::collections::HashMap<String, String>,
    ) -> McpResult<CoreResult> = ProxyClient::get_prompt_typed;
}

// ============================================================================
// #[tool] expansion tests
// ============================================================================

/// A simple greeting tool.
#[tool]
fn greet_simple(name: String) -> String {
    format!("Hello, {name}!")
}

#[test]
fn tool_definition_name_from_fn() {
    let handler = GreetSimple;
    let def = handler.definition();
    assert_eq!(def.name, "greet_simple");
}

#[test]
fn tool_definition_description_from_doc_comment() {
    let handler = GreetSimple;
    let def = handler.definition();
    assert_eq!(def.description, Some("A simple greeting tool.".to_string()));
}

#[test]
fn tool_definition_input_schema_string_param() {
    let handler = GreetSimple;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert!(props.contains_key("name"));
    assert_eq!(props["name"]["type"], "string");
}

#[test]
fn tool_definition_required_params() {
    let handler = GreetSimple;
    let def = handler.definition();
    let required = def.input_schema["required"].as_array().unwrap();
    assert!(required.iter().any(|v| v.as_str() == Some("name")));
}

#[test]
fn tool_call_returns_text_content() {
    let handler = GreetSimple;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"name": "World"})).unwrap();
    assert_eq!(result.len(), 1);
    let text = expect_text(&result[0]);
    assert_eq!(text, "Hello, World!");
}

// --- Tool with name override ---

/// This description should be used.
#[tool(name = "custom_name")]
fn tool_with_custom_name() -> String {
    "ok".to_string()
}

#[test]
fn tool_name_override() {
    let handler = ToolWithCustomName;
    let def = handler.definition();
    assert_eq!(def.name, "custom_name");
}

// --- Tool with description override ---

/// This doc comment should be ignored.
#[tool(description = "Explicit description")]
fn tool_with_desc_override() -> String {
    "ok".to_string()
}

#[test]
fn tool_description_override() {
    let handler = ToolWithDescOverride;
    let def = handler.definition();
    assert_eq!(def.description, Some("Explicit description".to_string()));
}

// --- Tool with no doc comment and no description attr ---

#[tool]
fn tool_no_description() -> String {
    "ok".to_string()
}

#[test]
fn tool_no_description_is_none() {
    let handler = ToolNoDescription;
    let def = handler.definition();
    assert!(def.description.is_none());
}

// --- Tool with multiple parameters (required + optional) ---

/// Adds two numbers.
#[tool]
fn add_numbers(a: i64, b: i64, label: Option<String>) -> String {
    let sum = a + b;
    match label {
        Some(l) => format!("{l}: {sum}"),
        None => format!("{sum}"),
    }
}

#[test]
fn tool_multiple_params_definition() {
    let handler = AddNumbers;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert!(props.contains_key("a"));
    assert!(props.contains_key("b"));
    assert!(props.contains_key("label"));
    assert_eq!(props["a"]["type"], "integer");
    assert_eq!(props["b"]["type"], "integer");
}

#[test]
fn tool_required_excludes_optional() {
    let handler = AddNumbers;
    let def = handler.definition();
    let required: Vec<&str> = def.input_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"a"));
    assert!(required.contains(&"b"));
    assert!(!required.contains(&"label"));
}

#[test]
fn tool_call_with_required_params() {
    let handler = AddNumbers;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"a": 3, "b": 4})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "7");
}

#[test]
fn tool_call_with_optional_param() {
    let handler = AddNumbers;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"a": 3, "b": 4, "label": "Sum"}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "Sum: 7");
}

#[test]
fn tool_call_missing_required_param_errors() {
    let handler = AddNumbers;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"a": 3}));
    assert!(result.is_err());
}

#[test]
fn tool_call_optional_param_explicit_null_matches_omitted() {
    let handler = AddNumbers;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"a": 3, "b": 4, "label": null}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "7");
}

#[test]
fn tool_call_required_param_still_rejects_null() {
    let handler = AddNumbers;
    let ctx = test_ctx();
    // `a` is i64, not Option<i64>: explicit null stays a loud type error.
    let result = handler.call(&ctx, json!({"a": null, "b": 4}));
    assert!(result.is_err());
}

// --- Tool with default parameter value ---

/// Greets with a default punctuation suffix.
#[tool(defaults(punctuation = "!"))]
fn greet_with_default(name: String, punctuation: String) -> String {
    format!("Hello, {name}{punctuation}")
}

#[test]
fn tool_default_param_not_required_and_in_schema() {
    let handler = GreetWithDefault;
    let def = handler.definition();
    let required = def.input_schema["required"].as_array().unwrap();
    assert!(!required.iter().any(|v| v.as_str() == Some("punctuation")));

    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["punctuation"]["default"], "!");
}

#[test]
fn tool_call_uses_default_param_when_missing() {
    let handler = GreetWithDefault;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"name": "World"})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "Hello, World!");
}

// --- Tool with a defaulted Option parameter ---

/// Echoes with a defaulted optional suffix.
#[tool(defaults(suffix = "?"))]
fn echo_defaulted_option(msg: String, suffix: Option<String>) -> String {
    format!("{msg}{}", suffix.unwrap_or_default())
}

#[test]
fn tool_defaulted_option_omitted_uses_default() {
    let handler = EchoDefaultedOption;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"msg": "hi"})).unwrap();
    assert_eq!(expect_text(&result[0]), "hi?");
}

#[test]
fn tool_defaulted_option_explicit_null_uses_default() {
    let handler = EchoDefaultedOption;
    let ctx = test_ctx();
    // null is the wire spelling of "omitted", so the default applies.
    let result = handler
        .call(&ctx, json!({"msg": "hi", "suffix": null}))
        .unwrap();
    assert_eq!(expect_text(&result[0]), "hi?");
}

#[test]
fn tool_defaulted_option_value_wins() {
    let handler = EchoDefaultedOption;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"msg": "hi", "suffix": "!"}))
        .unwrap();
    assert_eq!(expect_text(&result[0]), "hi!");
}

// --- Tool with context parameter ---

/// Tool that uses context.
#[tool]
fn tool_with_context(ctx: &McpContext, msg: String) -> String {
    // Just verify we got a valid context
    let _id = ctx.request_id();
    format!("ctx:{msg}")
}

#[test]
fn tool_with_context_call() {
    let handler = ToolWithContext;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"msg": "hello"})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "ctx:hello");
}

#[test]
fn tool_with_context_schema_excludes_ctx() {
    let handler = ToolWithContext;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    // Context should not appear in schema
    assert!(!props.contains_key("ctx"));
    assert!(props.contains_key("msg"));
}

// --- Tool returning Vec<Content> directly ---

/// Returns multiple content items.
#[tool]
fn multi_content() -> Vec<Content> {
    vec![
        Content::Text {
            text: "first".to_string(),
        },
        Content::Text {
            text: "second".to_string(),
        },
    ]
}

#[test]
fn tool_returning_vec_content() {
    let handler = MultiContent;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({})).unwrap();
    assert_eq!(result.len(), 2);
}

// --- Tool returning McpResult<String> ---

/// Fallible tool.
#[tool]
fn fallible_tool(succeed: bool) -> McpResult<String> {
    if succeed {
        Ok("success".to_string())
    } else {
        Err(fastmcp_rust::McpError::internal_error("failed"))
    }
}

#[test]
fn tool_result_ok() {
    let handler = FallibleTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"succeed": true})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "success");
}

#[test]
fn tool_result_err() {
    let handler = FallibleTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"succeed": false}));
    assert!(result.is_err());
}

// --- Tool with no parameters ---

/// Returns a fixed value.
#[tool]
fn no_params_tool() -> String {
    "fixed".to_string()
}

#[test]
fn tool_no_params_empty_schema() {
    let handler = NoParamsTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert!(props.is_empty());
    let required = def.input_schema["required"].as_array().unwrap();
    assert_eq!(required.len(), 0);
}

#[test]
fn tool_no_params_call() {
    let handler = NoParamsTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "fixed");
}

// --- Tool with timeout ---

/// Tool with custom timeout.
#[tool(timeout = "30s")]
fn timed_tool() -> String {
    "ok".to_string()
}

#[test]
fn tool_timeout_30s() {
    let handler = TimedTool;
    let timeout = handler.timeout();
    assert_eq!(timeout, Some(std::time::Duration::from_secs(30)));
}

// --- Tool with complex timeout ---

/// Tool with compound timeout.
#[tool(timeout = "1h30m")]
fn long_timed_tool() -> String {
    "ok".to_string()
}

#[test]
fn tool_timeout_compound() {
    let handler = LongTimedTool;
    let timeout = handler.timeout();
    assert_eq!(timeout, Some(std::time::Duration::from_mins(90)));
}

// --- Tool with bool parameter ---

/// Check bool schema.
#[tool]
fn bool_tool(flag: bool) -> String {
    format!("{flag}")
}

#[test]
fn tool_bool_param_schema() {
    let handler = BoolTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["flag"]["type"], "boolean");
}

// --- Tool with Vec parameter ---

/// Check Vec schema.
#[tool]
fn vec_tool(items: Vec<String>) -> String {
    items.join(", ")
}

#[test]
fn tool_vec_param_schema() {
    let handler = VecTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["items"]["type"], "array");
    assert_eq!(props["items"]["items"]["type"], "string");
}

#[test]
fn tool_vec_param_call() {
    let handler = VecTool;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"items": ["a", "b", "c"]}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "a, b, c");
}

// --- Tool with f64 parameter ---

/// Check numeric schema.
#[tool]
fn float_tool(value: f64) -> String {
    format!("{value:.2}")
}

#[test]
fn tool_float_param_schema() {
    let handler = FloatTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["value"]["type"], "number");
}

// --- Async tool ---

/// An async greeting tool.
#[tool]
async fn async_greet(name: String) -> String {
    format!("Hello async, {name}!")
}

#[test]
fn async_tool_definition() {
    let handler = AsyncGreet;
    let def = handler.definition();
    assert_eq!(def.name, "async_greet");
    assert_eq!(def.description, Some("An async greeting tool.".to_string()));
}

#[test]
fn async_tool_call() {
    let handler = AsyncGreet;
    let ctx = test_ctx();
    let result = expect_outcome_ok(run_outcome(async move {
        handler.call_async(&ctx, json!({"name": "Rust"})).await
    }));
    let text = expect_text(&result[0]);
    assert_eq!(text, "Hello async, Rust!");
}

// --- Async tool with context ---

/// Async tool with context.
#[tool]
async fn async_ctx_tool(ctx: &McpContext, val: String) -> String {
    let _id = ctx.request_id();
    format!("async:{val}")
}

#[test]
fn async_tool_with_context_call() {
    let handler = AsyncCtxTool;
    let ctx = test_ctx();
    let result = expect_outcome_ok(run_outcome(async move {
        handler.call_async(&ctx, json!({"val": "test"})).await
    }));
    let text = expect_text(&result[0]);
    assert_eq!(text, "async:test");
}

// --- Tool default trait methods ---

#[test]
fn tool_default_icon_is_none() {
    let handler = GreetSimple;
    assert!(handler.icon().is_none());
}

#[test]
fn tool_default_version_is_none() {
    let handler = GreetSimple;
    assert!(handler.version().is_none());
}

#[test]
fn tool_default_tags_are_empty() {
    let handler = GreetSimple;
    assert_eq!(handler.tags().len(), 0);
}

#[test]
fn tool_default_annotations_is_none() {
    let handler = GreetSimple;
    assert!(handler.annotations().is_none());
}

#[test]
fn tool_default_output_schema_is_none() {
    let handler = GreetSimple;
    assert!(handler.output_schema().is_none());
}

#[test]
fn tool_default_timeout_is_none() {
    let handler = GreetSimple;
    assert!(handler.timeout().is_none());
}

// --- Tool with output_schema ---

/// Tool with explicit output schema.
#[tool(output_schema = serde_json::json!({
    "type": "object",
    "properties": {
        "result": { "type": "string" },
        "count": { "type": "integer" }
    },
    "required": ["result"]
}))]
fn tool_with_output_schema(input: String) -> String {
    format!("processed: {input}")
}

#[test]
fn tool_output_schema_is_set() {
    let handler = ToolWithOutputSchema;
    let schema = handler.output_schema();
    assert!(schema.is_some());
    let schema = schema.unwrap();
    assert_eq!(schema["type"], "object");
    let props = schema["properties"].as_object().unwrap();
    assert!(props.contains_key("result"));
    assert!(props.contains_key("count"));
}

#[test]
fn tool_output_schema_in_definition() {
    let handler = ToolWithOutputSchema;
    let def = handler.definition();
    assert!(def.output_schema.is_some());
    let schema = def.output_schema.unwrap();
    assert_eq!(schema["type"], "object");
    let content = handler
        .call(&test_ctx(), json!({"input": "legacy"}))
        .expect("legacy inline-schema string conversion remains available");
    assert_eq!(expect_text(&content[0]), "processed: legacy");
}

// --- Schema-bound ordinary return values on registered modern tools ---

#[derive(serde::Serialize, JsonSchema)]
struct SchemaBoundResponse {
    value: Option<String>,
    error: Option<String>,
}

static SCHEMA_BOUND_TYPED_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static SCHEMA_BOUND_TYPED_MAPPINGS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn schema_bound_response_error(kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    Some(json!({
        "value": null,
        "error": match kind {
            fastmcp_rust::ToolErrorKind::InputValidation => "input-validation",
            fastmcp_rust::ToolErrorKind::Handler => "handler",
        }
    }))
}

fn schema_bound_counted_error(kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    SCHEMA_BOUND_TYPED_MAPPINGS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    schema_bound_response_error(kind)
}

#[tool(output_schema = SchemaBoundResponse, error_mapper = schema_bound_counted_error)]
fn schema_bound_typed_response(input: String) -> McpResult<SchemaBoundResponse> {
    SCHEMA_BOUND_TYPED_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if input == "handler-error" {
        return Err(McpError::tool_error(
            "schema-bound handler rejected the request",
        ));
    }
    Ok(SchemaBoundResponse {
        value: Some(format!("processed: {input}")),
        error: None,
    })
}

fn schema_bound_any_root_schema() -> serde_json::Value {
    json!({
        "type": ["null", "boolean", "integer", "string", "array", "object"],
        "items": {"type": "integer"}
    })
}

fn schema_bound_json_root(mode: &str) -> serde_json::Value {
    match mode {
        "null" => json!(null),
        "false" => json!(false),
        "zero" => json!(0),
        "empty-string" => json!(""),
        "array" => json!([0, 2, 7]),
        "empty-array" => json!([]),
        "object" => json!({}),
        "invalid-array" => json!([0, "2", 7]),
        _ => panic!("the fixture accepts only declared JSON root cases"),
    }
}

#[tool(
    output_schema = schema_bound_any_root_schema(),
    error_mapper = schema_bound_response_error
)]
fn schema_bound_inline_direct(mode: String) -> serde_json::Value {
    schema_bound_json_root(&mode)
}

#[tool(
    output_schema = schema_bound_any_root_schema(),
    error_mapper = schema_bound_response_error
)]
async fn schema_bound_inline_async(mode: String) -> serde_json::Value {
    schema_bound_json_root(&mode)
}

#[tool(
    output_schema = schema_bound_any_root_schema(),
    error_mapper = schema_bound_response_error
)]
fn schema_bound_inline_result(mode: String) -> Result<serde_json::Value, String> {
    if mode == "handler-error" {
        return Err("generic application error".to_owned());
    }
    Ok(schema_bound_json_root(&mode))
}

#[tool(
    output_schema = schema_bound_any_root_schema(),
    error_mapper = schema_bound_response_error
)]
async fn schema_bound_inline_mcp_result(mode: String) -> McpResult<serde_json::Value> {
    match mode.as_str() {
        "cancelled" => Err(McpError::request_cancelled()),
        "internal" => Err(McpError::internal_error("private internal fixture failure")),
        "handler-error" => Err(McpError::tool_error("application tool failure")),
        _ => Ok(schema_bound_json_root(&mode)),
    }
}

async fn schema_bound_wire_call(
    server: &Server,
    connection: &ModernConnection,
    name: &str,
    arguments: serde_json::Value,
) -> fastmcp_rust::JsonRpcResponse {
    let request = JsonRpcRequest::new(
        "tools/call",
        Some(json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "name": name,
            "arguments": arguments,
        })),
        64_i64,
    );
    server
        .dispatch_stateless(&facade_final_inbound(connection), &request)
        .await
        .expect("a registered modern tool call receives a wire response")
}

fn schema_bound_complete(response: fastmcp_rust::JsonRpcResponse) -> serde_json::Value {
    assert!(response.error.is_none(), "{:?}", response.error);
    let result = response.result.expect("the complete response has a result");
    assert_eq!(result["resultType"], "complete");
    result
}

fn assert_schema_bound_success(result: &serde_json::Value, expected: &serde_json::Value) {
    assert_eq!(result.get("structuredContent"), Some(expected));
    assert!(!result["isError"].as_bool().unwrap_or(false));
    let content = result["content"].as_array().expect("complete text content");
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["type"], "text");
    let text = content[0]["text"].as_str().expect("JSON text fallback");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(text).expect("fallback is serialized JSON"),
        *expected
    );
}

#[test]
fn tool_schema_bound_typed_return_and_errors_reach_registered_modern_dispatch() {
    on_caller_runtime(async {
        use std::sync::atomic::Ordering;

        SCHEMA_BOUND_TYPED_CALLS.store(0, Ordering::SeqCst);
        SCHEMA_BOUND_TYPED_MAPPINGS.store(0, Ordering::SeqCst);
        let connection = ModernConnection::new();
        let server = Server::new("schema-bound-typed", "1.0.0")
            .tool(SchemaBoundTypedResponse)
            .try_build()
            .expect("the typed output and both mapped errors admit");
        assert_eq!(SCHEMA_BOUND_TYPED_MAPPINGS.load(Ordering::SeqCst), 2);

        let invalid = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "schema_bound_typed_response",
                json!({"input": 7}),
            )
            .await,
        );
        assert_eq!(invalid["isError"], true);
        assert_eq!(
            invalid["structuredContent"],
            json!({"value": null, "error": "input-validation"})
        );
        assert_eq!(SCHEMA_BOUND_TYPED_CALLS.load(Ordering::SeqCst), 0);

        let success = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "schema_bound_typed_response",
                json!({"input": "seven"}),
            )
            .await,
        );
        assert_schema_bound_success(
            &success,
            &json!({"value": "processed: seven", "error": null}),
        );
        assert_eq!(SCHEMA_BOUND_TYPED_CALLS.load(Ordering::SeqCst), 1);

        let failed = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "schema_bound_typed_response",
                json!({"input": "handler-error"}),
            )
            .await,
        );
        assert_eq!(failed["isError"], true);
        assert_eq!(
            failed["structuredContent"],
            json!({"value": null, "error": "handler"})
        );
        assert_eq!(SCHEMA_BOUND_TYPED_CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(
            SCHEMA_BOUND_TYPED_MAPPINGS.load(Ordering::SeqCst),
            2,
            "dispatch consumes immutable error mappings admitted at registration"
        );
    });
}

#[test]
fn tool_schema_bound_inline_outputs_preserve_all_json_roots_and_result_algebras() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let server = Server::new("schema-bound-json", "1.0.0")
            .tool(SchemaBoundInlineDirect)
            .tool(SchemaBoundInlineAsync)
            .tool(SchemaBoundInlineResult)
            .tool(SchemaBoundInlineMcpResult)
            .try_build()
            .expect("sync, async, Result and McpResult schema-bound tools admit");

        for name in [
            "schema_bound_inline_direct",
            "schema_bound_inline_async",
            "schema_bound_inline_result",
            "schema_bound_inline_mcp_result",
        ] {
            for mode in [
                "null",
                "false",
                "zero",
                "empty-string",
                "array",
                "empty-array",
                "object",
            ] {
                let result = schema_bound_complete(
                    schema_bound_wire_call(&server, &connection, name, json!({"mode": mode})).await,
                );
                assert_schema_bound_success(&result, &schema_bound_json_root(mode));
            }

            let invalid = schema_bound_wire_call(
                &server,
                &connection,
                name,
                json!({"mode": "invalid-array"}),
            )
            .await;
            assert!(invalid.result.is_none());
            assert_eq!(
                invalid
                    .error
                    .expect("invalid output remains a protocol error")
                    .code
                    .as_i32(),
                Some(-32603)
            );
        }

        for name in [
            "schema_bound_inline_result",
            "schema_bound_inline_mcp_result",
        ] {
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    name,
                    json!({"mode": "handler-error"}),
                )
                .await,
            );
            assert_eq!(result["isError"], true);
            assert_eq!(
                result["structuredContent"],
                json!({"value": null, "error": "handler"})
            );
        }

        for (mode, expected_code) in [("cancelled", -32004), ("internal", -32603)] {
            let response = schema_bound_wire_call(
                &server,
                &connection,
                "schema_bound_inline_mcp_result",
                json!({"mode": mode}),
            )
            .await;
            assert!(response.result.is_none());
            assert_eq!(
                response
                    .error
                    .expect("terminal errors bypass tool-error mapping")
                    .code
                    .as_i32(),
                Some(expected_code)
            );
        }
    });
}

fn schema_bound_incompatible_error(kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    match kind {
        fastmcp_rust::ToolErrorKind::InputValidation => schema_bound_response_error(kind),
        fastmcp_rust::ToolErrorKind::Handler => Some(json!({"value": null, "error": 7})),
    }
}

#[tool(output_schema = SchemaBoundResponse, error_mapper = schema_bound_incompatible_error)]
fn schema_bound_invalid_mapper(input: String) -> SchemaBoundResponse {
    SchemaBoundResponse {
        value: Some(input),
        error: None,
    }
}

#[test]
fn tool_schema_bound_incompatible_mapper_refuses_registration_before_catalog_mutation() {
    let mut router = fastmcp_rust::Router::new();
    router.add_tool(GreetSimple).expect("baseline tool admits");
    let before = serde_json::to_value(router.tools()).expect("catalog serializes");
    let error = router
        .add_tool(SchemaBoundInvalidMapper)
        .expect_err("one mismatched error branch refuses the complete registration");
    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InternalError);
    assert_eq!(
        error.message,
        "tool error structured-content mapper does not satisfy outputSchema"
    );
    assert_eq!(serde_json::to_value(router.tools()).unwrap(), before);
    assert!(router.get_tool("greet_simple").is_some());
    assert!(router.get_tool("schema_bound_invalid_mapper").is_none());
}

mod schema_bound_nested_mapper {
    use super::SchemaBoundResponse;

    #[fastmcp_rust::tool(
        output_schema = SchemaBoundResponse,
        error_mapper = super::schema_bound_response_error
    )]
    fn parent_mapping(input: String) -> SchemaBoundResponse {
        SchemaBoundResponse {
            value: Some(input),
            error: None,
        }
    }

    fn sibling_mapping(kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
        super::schema_bound_response_error(kind)
    }

    #[fastmcp_rust::tool(
        output_schema = SchemaBoundResponse,
        error_mapper = self::sibling_mapping
    )]
    fn self_mapping(input: String) -> SchemaBoundResponse {
        SchemaBoundResponse {
            value: Some(input),
            error: None,
        }
    }
}

#[test]
fn tool_schema_bound_error_mapper_paths_resolve_at_the_declaration_site() {
    assert_eq!(
        schema_bound_nested_mapper::ParentMapping
            .final_tool_error_structured_content(fastmcp_rust::ToolErrorKind::InputValidation),
        Some(json!({"value": null, "error": "input-validation"}))
    );
    assert_eq!(
        schema_bound_nested_mapper::SelfMapping
            .final_tool_error_structured_content(fastmcp_rust::ToolErrorKind::Handler),
        Some(json!({"value": null, "error": "handler"}))
    );
}

// --- Final complete tool result projection ---

fn final_tool_payload(text: &str) -> CompleteResult<FinalCallToolResult> {
    CompleteResult::new(
        FinalCallToolResult {
            content: vec![
                ContentBlock::text(text),
                ContentBlock::image("aGVsbG8=", "image/png").expect("image content"),
                ContentBlock::audio("aGVsbG8=", "audio/ogg").expect("audio content"),
                ContentBlock::resource(
                    "final://tool/embedded-resource",
                    "embedded",
                    Some("text/plain".to_string()),
                )
                .expect("embedded resource content"),
            ],
            is_error: false,
            structured_content: None,
        },
        final_result_meta(),
    )
}

#[tool(output_schema = serde_json::json!({
    "type": "object",
    "properties": { "answer": { "type": "string" } },
    "required": ["answer"]
}))]
fn final_complete_tool_direct() -> CompleteResult<FinalCallToolResult> {
    final_tool_payload("direct")
}

#[tool]
fn final_complete_tool_result() -> Result<CompleteResult<FinalCallToolResult>, McpError> {
    Ok(final_tool_payload("result"))
}

#[tool]
fn final_complete_tool_mcp_result() -> McpResult<CompleteResult<FinalCallToolResult>> {
    Ok(final_tool_payload("mcp-result"))
}

#[test]
fn tool_final_complete_results_project_exact_legacy_content_and_output_schema() {
    let direct = FinalCompleteToolDirect;
    assert_eq!(
        direct.output_schema(),
        Some(json!({
            "type": "object",
            "properties": { "answer": { "type": "string" } },
            "required": ["answer"]
        }))
    );
    assert_eq!(direct.definition().output_schema, direct.output_schema());

    let ctx = test_ctx();
    let handlers: [Box<dyn ToolHandler>; 3] = [
        Box::new(direct),
        Box::new(FinalCompleteToolResult),
        Box::new(FinalCompleteToolMcpResult),
    ];

    for (handler, expected_text) in handlers.into_iter().zip(["direct", "result", "mcp-result"]) {
        let content = handler
            .call(&ctx, json!({}))
            .expect("final complete result projects");
        assert_eq!(content.len(), 4);
        assert_eq!(expect_text(&content[0]), expected_text);
        assert!(matches!(
            &content[1],
            Content::Image { data, mime_type } if data == "aGVsbG8=" && mime_type == "image/png"
        ));
        assert!(matches!(
            &content[2],
            Content::Audio { data, mime_type } if data == "aGVsbG8=" && mime_type == "audio/ogg"
        ));
        let Content::Resource { resource } = &content[3] else {
            panic!("embedded final resource must preserve the legacy content variant");
        };
        assert_eq!(resource.uri.as_str(), "final://tool/embedded-resource");
        assert_eq!(resource.mime_type.as_deref(), Some("text/plain"));
        assert_eq!(resource.text.as_deref(), Some("embedded"));
        assert!(resource.blob.is_none());

        let complete = handler
            .call_final(&ctx, json!({}))
            .expect("explicit final results retain their exact result algebra");
        assert_eq!(complete.payload.content.len(), 4);
        assert!(complete.payload.structured_content.is_none());
        assert_eq!(
            complete
                .meta
                .final_server_info()
                .expect("final metadata is valid")
                .expect("explicit metadata retains server identity")
                .name,
            "macro-expansion-test"
        );
    }
}

#[tool]
fn final_complete_tool_with_resource_link() -> CompleteResult<FinalCallToolResult> {
    CompleteResult::new(
        FinalCallToolResult {
            content: vec![
                ContentBlock::resource_link("final://tool/embedded-resource", "embedded")
                    .expect("resource link content"),
            ],
            is_error: false,
            structured_content: None,
        },
        final_result_meta(),
    )
}

#[test]
fn tool_final_complete_resource_link_rejects_lossy_legacy_projection() {
    let error = FinalCompleteToolWithResourceLink
        .call(&test_ctx(), json!({}))
        .expect_err("changing only to a resource link must reject lossy legacy projection");

    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InternalError);
    assert_eq!(
        error.message,
        "final tool content cannot be projected exactly through the legacy handler"
    );
}

// --- Final tool outcome algebra ---

fn final_tool_outcome(mode: &str) -> FinalToolOutcome {
    match mode {
        "complete" => FinalToolOutcome::Complete(final_tool_payload("outcome-complete")),
        "input-required" => FinalToolOutcome::InputRequired(
            InputRequiredResult::new(None, Some("retry-state".to_string()), final_result_meta())
                .expect("request state makes input-required valid"),
        ),
        #[cfg(feature = "tasks")]
        "create-task" => FinalToolOutcome::CreateTask {
            work_descriptor: FinalTaskWorkDescriptor::new(json!({
                "operation": "macro-expansion-final-task"
            }))
            .expect("non-null final task work descriptor"),
            status_message: Some("queued".to_string()),
        },
        _ => unreachable!("test calls only supported final tool outcome modes"),
    }
}

fn facade_final_tool_outcome_request(
    tool_name: &str,
    mode: &str,
    declare_tasks: bool,
) -> JsonRpcRequest {
    let client_capabilities = if declare_tasks {
        json!({
            "extensions": { "io.modelcontextprotocol/tasks": {} },
        })
    } else {
        json!({})
    };
    JsonRpcRequest::new(
        "tools/call",
        Some(json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": client_capabilities,
            },
            "name": tool_name,
            "arguments": { "mode": mode },
        })),
        64_i64,
    )
}

/// Runs a test body on a caller-owned runtime, so dispatch awaits on its Cx.
fn on_caller_runtime(body: impl Future<Output = ()>) {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("the caller runtime builds")
        .block_on(body);
}

fn facade_final_inbound(connection: &ModernConnection) -> InboundRequestContext {
    InboundRequestContext::with_modern_connection(
        Cx::current().expect("the caller runtime installs its Cx"),
        64,
        InboundRequestTransport::Memory,
        connection,
    )
}

#[cfg(feature = "tasks")]
struct NoopFinalTaskSupervisor;

#[cfg(feature = "tasks")]
impl ApplicationTaskSupervisor for NoopFinalTaskSupervisor {
    fn resume<'a>(
        &'a self,
        _cx: &'a Cx,
        _handoff: FinalTaskSupervisorHandoff,
    ) -> FinalTaskSupervisorFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg_attr(feature = "tasks", tool(tasks))]
#[cfg_attr(not(feature = "tasks"), tool)]
fn final_tool_outcome_direct(mode: String) -> fastmcp_rust::FinalToolOutcome {
    final_tool_outcome(&mode)
}

#[tool]
fn final_tool_outcome_result(mode: String) -> Result<fastmcp_rust::FinalToolOutcome, McpError> {
    if mode == "error" {
        return Err(McpError::invalid_params("outcome result rejected"));
    }
    Ok(final_tool_outcome(&mode))
}

#[tool]
fn final_tool_outcome_mcp_result(mode: String) -> McpResult<fastmcp_rust::FinalToolOutcome> {
    Ok(final_tool_outcome(&mode))
}

#[tool]
async fn final_tool_outcome_async_input_required(
    ctx: &McpContext,
    cancel_request: bool,
) -> fastmcp_rust::FinalToolOutcome {
    if cancel_request {
        ctx.cx().set_cancel_requested(true);
    }
    final_tool_outcome("input-required")
}

#[test]
fn tool_final_outcome_variants_reach_the_final_outcome_hook() {
    let ctx = test_ctx();
    assert_eq!(
        FinalToolOutcomeDirect.declares_final_tasks(),
        cfg!(feature = "tasks"),
        "the explicit Tasks opt-in is only emitted when its macro feature is enabled"
    );
    assert!(
        !FinalToolOutcomeResult.declares_final_tasks(),
        "canonical final outcomes do not declare final Tasks without the opt-in"
    );
    let handlers: [Box<dyn ToolHandler>; 3] = [
        Box::new(FinalToolOutcomeDirect),
        Box::new(FinalToolOutcomeResult),
        Box::new(FinalToolOutcomeMcpResult),
    ];

    for handler in handlers {
        assert!(
            handler.declares_final_mrtr(),
            "every canonical final-outcome return algebra can mint InputRequired"
        );
        assert!(
            handler.call(&ctx, json!({"mode": "complete"})).is_err(),
            "the disjoint final outcome must not leak through the legacy hook"
        );

        match handler
            .call_final_outcome(&ctx, json!({"mode": "complete"}))
            .expect("complete outcome is preserved")
        {
            FinalToolOutcome::Complete(result) => {
                let ContentBlock::Text { text, .. } = &result.payload.content[0] else {
                    panic!("complete outcome keeps text content");
                };
                assert_eq!(text, "outcome-complete");
            }
            _ => panic!("expected complete final tool outcome"),
        }

        assert!(matches!(
            handler
                .call_final_outcome(&ctx, json!({"mode": "input-required"}))
                .expect("input-required outcome is preserved"),
            FinalToolOutcome::InputRequired(_)
        ));
        #[cfg(feature = "tasks")]
        assert!(matches!(
            handler
                .call_final_outcome(&ctx, json!({"mode": "create-task"}))
                .expect("task creation outcome is preserved"),
            FinalToolOutcome::CreateTask {
                work_descriptor,
                status_message: Some(ref message),
            } if message == "queued"
                && work_descriptor.as_value() == &json!({
                    "operation": "macro-expansion-final-task"
                })
        ));
    }
}

#[test]
fn facade_final_tool_outcome_encodes_input_required_through_modern_wire() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let server = Server::new("facade-final-outcome", "1.0.0")
            .tool(FinalToolOutcomeResult)
            .build();
        let response = server
            .dispatch_stateless(
                &facade_final_inbound(&connection),
                &facade_final_tool_outcome_request(
                    "final_tool_outcome_result",
                    "input-required",
                    false,
                ),
            )
            .await
            .expect("facade final tools/call returns an input-required wire response");
        let result = response
            .result
            .expect("input-required final tools/call has a result");

        assert!(response.error.is_none());
        assert_eq!(result["resultType"], "input_required");
        let request_state = result["requestState"]
            .as_str()
            .expect("the framework emits an opaque MRTR continuation state");
        assert!(!request_state.is_empty());
        assert_ne!(
            request_state, "retry-state",
            "handler-controlled state must not cross the framework MRTR boundary"
        );
    });
}

#[cfg(feature = "tasks")]
#[test]
fn facade_final_tool_outcome_creates_task_through_modern_wire() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let notifications = std::sync::Arc::new(AtomicUsize::new(0));
        let emitted_notifications = std::sync::Arc::clone(&notifications);
        let runtime = FinalTaskRuntime::in_memory(
            FinalTaskRuntimeConfig::new(60_000, None).expect("valid final task policy"),
            std::sync::Arc::new(move |_| {
                emitted_notifications.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let service_runner = runtime
            .install_task_service(1, std::sync::Arc::new(NoopFinalTaskSupervisor))
            .expect("the facade installs an application-owned task service");
        let service_cx = Cx::current().expect("the caller runtime owns the Task service");
        let mut running_service = std::pin::pin!(service_runner.run(&service_cx));
        let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Future::poll(running_service.as_mut(), &mut task_cx),
            Poll::Pending
        ));
        let server = Server::new("facade-final-task", "1.0.0")
            .tool(FinalToolOutcomeDirect)
            .final_tasks(runtime.clone())
            .expect("final Tasks install through the facade builder")
            .build();
        let response = server
            .dispatch_stateless(
                &facade_final_inbound(&connection),
                &facade_final_tool_outcome_request(
                    "final_tool_outcome_direct",
                    "create-task",
                    true,
                ),
            )
            .await
            .expect("task-capable facade final tools/call returns a wire response");
        assert!(response.error.is_none());
        let result = response.result.expect("task final tools/call has a result");
        assert_eq!(result["resultType"], "task");
        assert_eq!(result["status"], "working");
        assert_eq!(result["statusMessage"], "queued");
        let task_id = fastmcp_rust::FinalTaskId::parse(
            result["taskId"]
                .as_str()
                .expect("task creation wire result includes its public task identifier"),
        )
        .expect("task creation wire result has a valid public task identifier");
        let retained = runtime
            .get_task(&task_id)
            .expect("the created task remains readable from the caller-owned runtime");
        let mut durable_task = result.clone();
        durable_task
            .as_object_mut()
            .expect("task result is an object")
            .remove("resultType");
        assert_eq!(
            serde_json::to_value(retained.task).expect("created task serializes"),
            durable_task,
            "the public task result is the exact durable caller-owned task state"
        );
        assert_eq!(
            notifications.load(Ordering::SeqCst),
            1,
            "creation advertises one durable task state transition"
        );
    });
}

#[cfg(feature = "tasks")]
#[test]
fn facade_final_tool_outcome_rejects_declared_task_without_client_capability() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let notifications = std::sync::Arc::new(AtomicUsize::new(0));
        let emitted_notifications = std::sync::Arc::clone(&notifications);
        let task_store = std::sync::Arc::new(InMemoryFinalTaskStore::default());
        let runtime = FinalTaskRuntime::new(
            task_store.clone(),
            FinalTaskRuntimeConfig::new(60_000, None).expect("valid final task policy"),
            std::sync::Arc::new(move |_| {
                emitted_notifications.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let service_runner = runtime
            .install_task_service(1, std::sync::Arc::new(NoopFinalTaskSupervisor))
            .expect("the facade installs an application-owned task service");
        let service_cx = Cx::current().expect("the caller runtime owns the Task service");
        let mut running_service = std::pin::pin!(service_runner.run(&service_cx));
        let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Future::poll(running_service.as_mut(), &mut task_cx),
            Poll::Pending
        ));
        let retained_task = runtime
            .create_task_with_work(
                FinalTaskWorkDescriptor::new(json!({
                    "operation": "retained-state-for-capability-rejection"
                }))
                .expect("non-null retained task work descriptor"),
                Some("retained before capability rejection".to_owned()),
            )
            .expect("the ready caller-owned runtime creates retained work")
            .task;
        let retained_task_id = retained_task.base().task_id.clone();
        let state_before = serde_json::to_value(
            runtime
                .get_task(&retained_task_id)
                .expect("read retained task before the capability rejection")
                .task,
        )
        .expect("retained task serializes before the capability rejection");
        let task_count_before = task_store.task_count();
        let notifications_before = notifications.load(Ordering::SeqCst);
        let server = Server::new("facade-final-task", "1.0.0")
            .tool(FinalToolOutcomeDirect)
            .final_tasks(runtime.clone())
            .expect("final Tasks install through the facade builder")
            .build();
        let response = server
            .dispatch_stateless(
                &facade_final_inbound(&connection),
                &facade_final_tool_outcome_request(
                    "final_tool_outcome_direct",
                    "create-task",
                    false,
                ),
            )
            .await
            .expect("missing task capability returns a JSON-RPC error response");

        assert!(response.result.is_none());
        let error = response
            .error
            .expect("missing task capability returns the final capability error");
        assert_eq!(
            error.code,
            MISSING_REQUIRED_CLIENT_CAPABILITY_ERROR_CODE.into()
        );
        assert_eq!(
            error.data,
            Some(json!({
                "requiredCapabilities": {
                    "extensions": { "io.modelcontextprotocol/tasks": {} },
                },
            }))
        );
        assert_eq!(
            serde_json::to_value(
                runtime
                    .get_task(&retained_task_id)
                    .expect("read retained task after the capability rejection")
                    .task,
            )
            .expect("retained task serializes after the capability rejection"),
            state_before,
            "removing only the client Tasks capability leaves durable task state unchanged"
        );
        assert_eq!(
            task_store.task_count(),
            task_count_before,
            "removing only the client Tasks capability cannot add another durable task"
        );
        assert_eq!(
            notifications.load(Ordering::SeqCst),
            notifications_before,
            "removing only the client Tasks capability emits no task transition"
        );
    });
}

#[cfg(not(feature = "tasks"))]
#[test]
fn facade_final_tool_outcome_rejects_undeclared_task_before_router_admission() {
    let ctx = test_ctx();
    let outcome = run_outcome(async move {
        FinalToolOutcomeDirect
            .call_final_outcome_async(&ctx, json!({"mode": "create-task"}))
            .await
    });

    match outcome {
        Outcome::Err(error) => {
            assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidRequest);
            assert_eq!(
                error.message,
                "tool returned CreateTask without declaring final Tasks capability"
            );
        }
        Outcome::Ok(_) | Outcome::Cancelled(_) | Outcome::Panicked(_) => {
            panic!("undeclared CreateTask must be rejected before router admission");
        }
    }
}

#[test]
fn tool_final_outcome_result_preserves_mcp_error() {
    let error =
        match FinalToolOutcomeResult.call_final_outcome(&test_ctx(), json!({"mode": "error"})) {
            Err(error) => error,
            Ok(_) => panic!("the handler's McpError must cross the final outcome hook unchanged"),
        };

    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
    assert_eq!(error.message, "outcome result rejected");
}

#[test]
fn async_tool_final_outcome_request_hook_rejects_pre_cancelled_request() {
    let handler = FinalToolOutcomeAsyncInputRequired;
    let request_cx = Cx::for_testing();
    request_cx.set_cancel_requested(true);
    let ctx = McpContext::new(request_cx.clone(), 62);
    let outcome = run_outcome(async move {
        handler
            .call_final_outcome_async_in_request(
                &ctx,
                &request_cx,
                json!({"cancel_request": false}),
            )
            .await
    });

    assert!(matches!(outcome, Outcome::Cancelled(_)));
}

#[test]
fn async_tool_final_outcome_request_hook_discards_post_handler_cancelled_outcome() {
    let handler = FinalToolOutcomeAsyncInputRequired;
    let request_cx = Cx::for_testing();
    let ctx = McpContext::new(request_cx.clone(), 63);
    let outcome = run_outcome(async move {
        handler
            .call_final_outcome_async_in_request(&ctx, &request_cx, json!({"cancel_request": true}))
            .await
    });

    assert!(matches!(outcome, Outcome::Cancelled(_)));
}

// --- Tool with HashMap parameter ---

/// Tool with HashMap parameter.
#[tool]
fn map_tool(metadata: std::collections::HashMap<String, String>) -> String {
    metadata
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn tool_hashmap_param_schema() {
    let handler = MapTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["metadata"]["type"], "object");
    assert_eq!(props["metadata"]["additionalProperties"]["type"], "string");
}

#[test]
fn tool_hashmap_param_call() {
    let handler = MapTool;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"metadata": {"key1": "val1", "key2": "val2"}}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert!(text.contains("key1=val1") || text.contains("key2=val2"));
}

// --- Tool with u32/i32 parameters ---

/// Tool with unsigned integer parameter.
#[tool]
fn uint_tool(count: u32) -> String {
    format!("count: {count}")
}

#[test]
fn tool_u32_param_schema() {
    let handler = UintTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["count"]["type"], "integer");
}

#[test]
fn tool_u32_param_call() {
    let handler = UintTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"count": 42})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "count: 42");
}

/// Tool with signed integer parameter.
#[tool]
fn int_tool(value: i32) -> String {
    format!("value: {value}")
}

#[test]
fn tool_i32_param_schema() {
    let handler = IntTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["value"]["type"], "integer");
}

#[test]
fn tool_i32_param_call_positive() {
    let handler = IntTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"value": 100})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "value: 100");
}

#[test]
fn tool_i32_param_call_negative() {
    let handler = IntTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"value": -50})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "value: -50");
}

// --- Tool with nested Vec ---

/// Tool with nested Vec parameter.
#[tool]
fn nested_vec_tool(matrix: Vec<Vec<i32>>) -> String {
    let rows: Vec<String> = matrix
        .iter()
        .map(|row| {
            row.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect();
    rows.join("; ")
}

#[test]
fn tool_nested_vec_param_schema() {
    let handler = NestedVecTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["matrix"]["type"], "array");
    assert_eq!(props["matrix"]["items"]["type"], "array");
    assert_eq!(props["matrix"]["items"]["items"]["type"], "integer");
}

#[test]
fn tool_nested_vec_param_call() {
    let handler = NestedVecTool;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"matrix": [[1, 2], [3, 4]]}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "1,2; 3,4");
}

// --- Tool with multiple optional parameters ---

/// Tool with all optional parameters.
#[tool]
fn all_optional_tool(a: Option<String>, b: Option<i32>, c: Option<bool>) -> String {
    let a_str = a.unwrap_or_else(|| "none".to_string());
    let b_str = b
        .map(|n| n.to_string())
        .unwrap_or_else(|| "none".to_string());
    let c_str = c
        .map(|b| b.to_string())
        .unwrap_or_else(|| "none".to_string());
    format!("a={a_str}, b={b_str}, c={c_str}")
}

#[test]
fn tool_all_optional_none_required() {
    let handler = AllOptionalTool;
    let def = handler.definition();
    let required = def.input_schema["required"].as_array().unwrap();
    assert_eq!(required.len(), 0);
}

#[test]
fn tool_all_optional_call_empty() {
    let handler = AllOptionalTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "a=none, b=none, c=none");
}

#[test]
fn tool_optional_param_schema_is_nullable_union() {
    let handler = AllOptionalTool;
    let def = handler.definition();
    let props = def.input_schema["properties"].as_object().unwrap();
    assert_eq!(props["a"]["type"], json!(["string", "null"]));
    assert_eq!(props["b"]["type"], json!(["integer", "null"]));
    assert_eq!(props["c"]["type"], json!(["boolean", "null"]));
    // Optional params stay out of `required` even though they admit null.
    let required = def.input_schema["required"].as_array().unwrap();
    assert_eq!(required.len(), 0);
}

#[test]
fn tool_all_optional_call_explicit_null_is_omitted() {
    let handler = AllOptionalTool;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"a": null, "b": 42, "c": null}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "a=none, b=42, c=none");
}

#[test]
fn tool_all_optional_call_partial() {
    let handler = AllOptionalTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({"b": 42})).unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "a=none, b=42, c=none");
}

#[test]
fn tool_all_optional_call_full() {
    let handler = AllOptionalTool;
    let ctx = test_ctx();
    let result = handler
        .call(&ctx, json!({"a": "hello", "b": 42, "c": true}))
        .unwrap();
    let text = expect_text(&result[0]);
    assert_eq!(text, "a=hello, b=42, c=true");
}

// --- Tool returning unit ---

/// Tool that returns nothing.
#[tool]
fn unit_tool() {}

#[test]
fn tool_unit_return_empty_content() {
    let handler = UnitTool;
    let ctx = test_ctx();
    let result = handler.call(&ctx, json!({})).unwrap();
    assert!(result.is_empty());
}

// --- Async tool with Result return ---

/// Async tool returning Result.
#[tool]
async fn async_fallible_tool(succeed: bool) -> McpResult<String> {
    if succeed {
        Ok("async success".to_string())
    } else {
        Err(fastmcp_rust::McpError::internal_error("async failed"))
    }
}

#[test]
fn async_fallible_tool_ok() {
    let handler = AsyncFallibleTool;
    let ctx = test_ctx();
    let result = expect_outcome_ok(run_outcome(async move {
        handler.call_async(&ctx, json!({"succeed": true})).await
    }));
    let text = expect_text(&result[0]);
    assert_eq!(text, "async success");
}

#[test]
fn async_fallible_tool_err() {
    let handler = AsyncFallibleTool;
    let ctx = test_ctx();
    let outcome =
        run_outcome(async move { handler.call_async(&ctx, json!({"succeed": false})).await });
    assert!(matches!(outcome, Outcome::Err(_)));
}

// ============================================================================
// #[tool] annotations and version tests
// ============================================================================

/// A read-only, idempotent tool with a version.
#[tool(
    name = "annotated_tool",
    description = "Tool with annotations",
    version = "2.1.0",
    annotations(read_only, idempotent)
)]
fn annotated_tool(_ctx: &McpContext) -> String {
    "read-only result".to_string()
}

#[test]
fn tool_annotations_read_only_and_idempotent() {
    let handler = AnnotatedTool;
    let def = handler.definition();
    assert_eq!(def.name, "annotated_tool");
    assert_eq!(def.version.as_deref(), Some("2.1.0"));
    let ann = def.annotations.expect("annotations should be Some");
    assert_eq!(ann.read_only, Some(true));
    assert_eq!(ann.idempotent, Some(true));
    assert_eq!(ann.destructive, None);
    assert_eq!(ann.open_world_hint, None);
}

/// A destructive tool.
#[tool(annotations(destructive))]
fn destructive_tool(_ctx: &McpContext) -> String {
    "destroyed".to_string()
}

#[test]
fn tool_annotations_destructive_only() {
    let handler = DestructiveTool;
    let def = handler.definition();
    let ann = def.annotations.expect("annotations should be Some");
    assert_eq!(ann.destructive, Some(true));
    assert_eq!(ann.read_only, None);
    assert_eq!(ann.idempotent, None);
}

/// Tool with all annotations set.
#[tool(annotations(read_only, idempotent, destructive, open_world_hint = true))]
fn fully_annotated(_ctx: &McpContext) -> String {
    "full".to_string()
}

#[test]
fn tool_annotations_all_fields() {
    let handler = FullyAnnotated;
    let def = handler.definition();
    let ann = def.annotations.expect("annotations should be Some");
    assert_eq!(ann.read_only, Some(true));
    assert_eq!(ann.idempotent, Some(true));
    assert_eq!(ann.destructive, Some(true));
    assert_eq!(ann.open_world_hint, Some(true));
}

/// Tool with version only, no annotations.
#[tool(version = "0.3.0")]
fn versioned_tool(_ctx: &McpContext) -> String {
    "v0.3.0".to_string()
}

#[test]
fn tool_version_without_annotations() {
    let handler = VersionedTool;
    let def = handler.definition();
    assert_eq!(def.version.as_deref(), Some("0.3.0"));
    assert!(def.annotations.is_none());
}

/// Tool with no annotations and no version (backwards compat).
#[tool]
fn plain_tool(_ctx: &McpContext) -> String {
    "plain".to_string()
}

#[test]
fn tool_no_annotations_no_version_stays_none() {
    let handler = PlainTool;
    let def = handler.definition();
    assert!(def.version.is_none());
    assert!(def.annotations.is_none());
    assert!(def.icon.is_none());
}

/// Tool with an explicit icon source.
#[tool(icon = "https://example.com/tool.png")]
fn icon_tool(_ctx: &McpContext) -> String {
    "icon".to_string()
}

#[test]
fn tool_icon_is_advertised_on_definition() {
    let handler = IconTool;
    let def = handler.definition();
    assert_eq!(
        def.icon.as_ref().and_then(|icon| icon.src.as_deref()),
        Some("https://example.com/tool.png")
    );
    let final_icons = handler
        .final_icons()
        .expect("modern catalog must see the icon");
    assert_eq!(final_icons.len(), 1);
    assert_eq!(final_icons[0].src.as_str(), "https://example.com/tool.png");
}

#[test]
fn tool_without_icon_does_not_invent_one() {
    let def = PlainTool.definition();
    assert!(def.icon.is_none());
}

/// Tool with annotations, version, and tags combined.
#[tool(
    name = "combo_tool",
    version = "1.0.0",
    tags = ["api", "safe"],
    annotations(read_only, idempotent)
)]
fn combo_tool(_ctx: &McpContext) -> String {
    "combo".to_string()
}

#[test]
fn tool_annotations_with_tags_and_version() {
    let handler = ComboTool;
    let def = handler.definition();
    assert_eq!(def.name, "combo_tool");
    assert_eq!(def.version.as_deref(), Some("1.0.0"));
    assert_eq!(def.tags, vec!["api", "safe"]);
    let ann = def.annotations.expect("annotations should be Some");
    assert_eq!(ann.read_only, Some(true));
    assert_eq!(ann.idempotent, Some(true));
    assert_eq!(ann.destructive, None);
}

// ============================================================================
// #[resource] expansion tests
// ============================================================================

/// Application configuration.
#[resource(uri = "config://app")]
fn app_config() -> String {
    r#"{"key": "value"}"#.to_string()
}

#[test]
fn resource_definition_uri() {
    let handler = AppConfigResource;
    let def = handler.definition();
    assert_eq!(def.uri, "config://app");
}

#[test]
fn resource_definition_name_from_fn() {
    let handler = AppConfigResource;
    let def = handler.definition();
    assert_eq!(def.name, "app_config");
}

#[test]
fn resource_definition_description_from_doc_comment() {
    let handler = AppConfigResource;
    let def = handler.definition();
    assert_eq!(
        def.description,
        Some("Application configuration.".to_string())
    );
}

#[test]
fn resource_definition_default_mime_type() {
    let handler = AppConfigResource;
    let def = handler.definition();
    assert_eq!(def.mime_type, Some("text/plain".to_string()));
}

#[test]
fn resource_read_returns_content() {
    let handler = AppConfigResource;
    let ctx = test_ctx();
    let result = handler.read(&ctx).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].text, Some(r#"{"key": "value"}"#.to_string()));
    assert_eq!(result[0].uri, "config://app");
    assert_eq!(result[0].mime_type, Some("text/plain".to_string()));
}

#[test]
fn resource_no_template_for_static_uri() {
    let handler = AppConfigResource;
    assert!(handler.template().is_none());
}

// --- Resource with custom attributes ---

/// Database schema info.
#[resource(
    uri = "db://schema",
    name = "db_schema",
    description = "Database schema",
    mime_type = "application/json"
)]
fn schema_resource() -> String {
    r#"{"tables": []}"#.to_string()
}

#[test]
fn resource_custom_name() {
    let handler = SchemaResourceResource;
    let def = handler.definition();
    assert_eq!(def.name, "db_schema");
}

#[test]
fn resource_custom_description() {
    let handler = SchemaResourceResource;
    let def = handler.definition();
    assert_eq!(def.description, Some("Database schema".to_string()));
}

#[test]
fn resource_custom_mime_type() {
    let handler = SchemaResourceResource;
    let def = handler.definition();
    assert_eq!(def.mime_type, Some("application/json".to_string()));
}

#[test]
fn resource_custom_mime_in_content() {
    let handler = SchemaResourceResource;
    let ctx = test_ctx();
    let result = handler.read(&ctx).unwrap();
    assert_eq!(result[0].mime_type, Some("application/json".to_string()));
}

// --- Resource with URI template ---

/// A file resource.
#[resource(uri = "file://{path}")]
fn file_resource(path: String) -> String {
    format!("contents of {path}")
}

#[test]
fn template_resource_has_template() {
    let handler = FileResourceResource;
    let template = handler.template().expect("should have template");
    assert_eq!(template.uri_template, "file://{path}");
}

#[test]
fn template_resource_read_with_uri() {
    let handler = FileResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("path".to_string(), "readme.md".to_string());
    let result = handler
        .read_with_uri(&ctx, "file://readme.md", &params)
        .unwrap();
    assert_eq!(result[0].text, Some("contents of readme.md".to_string()));
    assert_eq!(result[0].uri, "file://readme.md");
}

// --- Resource with context ---

/// Resource using context.
#[resource(uri = "ctx://info")]
fn ctx_resource(ctx: &McpContext) -> String {
    format!("request_id={}", ctx.request_id())
}

#[test]
fn resource_with_context_read() {
    let handler = CtxResourceResource;
    let ctx = test_ctx();
    let result = handler.read(&ctx).unwrap();
    assert_eq!(result[0].text, Some("request_id=1".to_string()));
}

// --- Async resource ---

/// Async resource.
#[resource(uri = "async://data")]
async fn async_resource() -> String {
    "async data".to_string()
}

#[test]
fn async_resource_definition() {
    let handler = AsyncResourceResource;
    let def = handler.definition();
    assert_eq!(def.uri, "async://data");
    assert_eq!(def.name, "async_resource");
}

#[test]
fn async_resource_read() {
    let handler = AsyncResourceResource;
    let ctx = test_ctx();
    let result = expect_outcome_ok(run_outcome(async move { handler.read_async(&ctx).await }));
    assert_eq!(result[0].text, Some("async data".to_string()));
}

// --- Resource with timeout ---

/// Timed resource.
#[resource(uri = "timed://data", timeout = "5s")]
fn timed_resource() -> String {
    "timed".to_string()
}

#[test]
fn resource_timeout() {
    let handler = TimedResourceResource;
    assert_eq!(handler.timeout(), Some(std::time::Duration::from_secs(5)));
}

// --- Resource returning Result ---

/// Fallible resource.
#[resource(uri = "fallible://data")]
fn fallible_resource() -> McpResult<String> {
    Ok("ok".to_string())
}

#[test]
fn resource_result_ok() {
    let handler = FallibleResourceResource;
    let ctx = test_ctx();
    let result = handler.read(&ctx).unwrap();
    assert_eq!(result[0].text, Some("ok".to_string()));
}

#[resource(uri = "status://{state}", mime_type = "text/plain")]
fn fallible_numeric_resource(state: String) -> McpResult<u64> {
    if state == "ready" {
        Ok(42)
    } else {
        Err(McpError::invalid_params("status unavailable"))
    }
}

#[test]
fn resource_result_fallback_formats_only_the_successful_payload() {
    let handler = FallibleNumericResourceResource;
    let ctx = test_ctx();
    let params = HashMap::from([("state".to_owned(), "ready".to_owned())]);
    let contents = handler
        .read_with_uri(&ctx, "status://ready", &params)
        .expect("the numeric Ok payload is a text resource");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0].uri, "status://ready");
    assert_eq!(contents[0].mime_type.as_deref(), Some("text/plain"));
    assert_eq!(contents[0].text.as_deref(), Some("42"));
    assert!(contents[0].blob.is_none());

    let params = HashMap::from([("state".to_owned(), "missing".to_owned())]);
    let error = handler
        .read_with_uri(&ctx, "status://missing", &params)
        .expect_err("an Err is never converted into resource text");
    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
    assert_eq!(error.message, "status unavailable");
}

#[resource(uri = "flag://{state}")]
async fn fallible_boolean_resource(state: String) -> Result<bool, &'static str> {
    asupersync::runtime::yield_now().await;
    if state == "ready" {
        Ok(true)
    } else {
        Err("flag unavailable")
    }
}

#[test]
fn async_resource_result_fallback_maps_errors_without_formatting_them() {
    for (state, succeeds) in [("ready", true), ("missing", false)] {
        let ctx = test_ctx();
        let params = HashMap::from([("state".to_owned(), state.to_owned())]);
        let outcome = run_outcome(async move {
            FallibleBooleanResourceResource
                .read_async_with_uri(&ctx, &format!("flag://{state}"), &params)
                .await
        });
        if succeeds {
            let contents = expect_outcome_ok(outcome);
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].uri, "flag://ready");
            assert_eq!(contents[0].text.as_deref(), Some("true"));
        } else {
            let Outcome::Err(error) = outcome else {
                panic!("failed resource must retain an error outcome");
            };
            assert_eq!(error.code, fastmcp_rust::McpErrorCode::InternalError);
            assert_eq!(error.message, "flag unavailable");
        }
    }
}

// --- Final complete resource result projection ---

fn final_result_meta() -> ResultMeta {
    ResultMeta::server_generated(Implementation {
        name: "macro-expansion-test".to_string(),
        version: "1.0.0".to_string(),
        title: None,
        description: None,
        website_url: None,
        icons: Vec::new(),
        additional: BTreeMap::new(),
    })
}

fn final_resource_payload(text: &str) -> CompleteResult<FinalReadResourceResult> {
    CompleteResult::new(
        FinalReadResourceResult {
            contents: vec![EmbeddedResourceContents::Text {
                uri: FinalAbsoluteUri::parse("final://resource/content").expect("valid final URI"),
                text: text.to_string(),
                mime_type: Some("application/json".to_string()),
                meta: None,
                additional: BTreeMap::new(),
            }],
            ttl_ms: CacheTtl::milliseconds(0),
            cache_scope: CacheScope::Private,
        },
        final_result_meta(),
    )
}

#[resource(uri = "final://resource/direct")]
fn final_complete_resource_direct() -> CompleteResult<FinalReadResourceResult> {
    final_resource_payload("direct")
}

#[resource(uri = "final://resource/result")]
fn final_complete_resource_result() -> Result<CompleteResult<FinalReadResourceResult>, McpError> {
    Ok(final_resource_payload("result"))
}

#[resource(uri = "final://resource/mcp-result")]
fn final_complete_resource_mcp_result() -> McpResult<CompleteResult<FinalReadResourceResult>> {
    Ok(final_resource_payload("mcp-result"))
}

#[resource(uri = "final://resource/async-outcome")]
async fn async_final_resource_outcome()
-> fastmcp_rust::server::FinalMethodOutcome<FinalReadResourceResult> {
    fastmcp_rust::server::FinalMethodOutcome::Complete(final_resource_payload("async-outcome"))
}

#[test]
fn resource_final_complete_results_keep_final_payloads() {
    let ctx = test_ctx();
    let handlers: [Box<dyn ResourceHandler>; 3] = [
        Box::new(FinalCompleteResourceDirectResource),
        Box::new(FinalCompleteResourceResultResource),
        Box::new(FinalCompleteResourceMcpResultResource),
    ];

    for (handler, expected_text) in handlers.into_iter().zip(["direct", "result", "mcp-result"]) {
        assert!(
            handler.read(&ctx).is_err(),
            "legacy hook must not project final payload"
        );
        let result = handler
            .read_final(&ctx)
            .expect("final complete result remains on the final hook");
        let [
            EmbeddedResourceContents::Text {
                uri,
                text,
                mime_type,
                meta,
                additional,
            },
        ] = result.payload.contents.as_slice()
        else {
            panic!("final resource result contains one text resource");
        };
        assert_eq!(uri.as_str(), "final://resource/content");
        assert_eq!(mime_type.as_deref(), Some("application/json"));
        assert_eq!(text, expected_text);
        assert!(meta.is_none());
        assert!(additional.is_empty());
    }
}

#[test]
fn async_macro_final_resource_outcome_reaches_public_final_resources_read() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let server = Server::new("facade-final-resource-outcome", "1.0.0")
            .resource(AsyncFinalResourceOutcomeResource)
            .build();
        let request = JsonRpcRequest::new(
            "resources/read",
            Some(json!({
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
                "uri": "final://resource/async-outcome",
            })),
            64_i64,
        );
        let response = server
            .dispatch_stateless(&facade_final_inbound(&connection), &request)
            .await
            .expect("the public final resources/read route invokes the async macro outcome hook");
        assert!(
            response.error.is_none(),
            "final resources/read returned an unexpected error: {:?}",
            response.error
        );
        let result = response
            .result
            .expect("final resources/read returns its outcome as a result");
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["contents"][0]["text"], "async-outcome");
    });
}

// --- Resource default trait methods ---

#[test]
fn resource_default_icon_is_none() {
    let handler = AppConfigResource;
    assert!(handler.icon().is_none());
}

#[test]
fn resource_default_version_is_none() {
    let handler = AppConfigResource;
    assert!(handler.version().is_none());
}

#[test]
fn resource_default_tags_are_empty() {
    let handler = AppConfigResource;
    assert_eq!(handler.tags().len(), 0);
}

#[test]
fn resource_default_timeout_is_none() {
    let handler = AppConfigResource;
    assert!(handler.timeout().is_none());
}

// --- Resource with multiple URI template parameters ---

/// A resource with multiple path segments.
#[resource(uri = "files://{directory}/{filename}")]
fn multi_param_resource(directory: String, filename: String) -> String {
    format!("{directory}/{filename}")
}

#[test]
fn resource_multi_param_template() {
    let handler = MultiParamResourceResource;
    let template = handler.template().expect("should have template");
    assert_eq!(template.uri_template, "files://{directory}/{filename}");
}

#[test]
fn resource_multi_param_read_with_uri() {
    let handler = MultiParamResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("directory".to_string(), "docs".to_string());
    params.insert("filename".to_string(), "readme.txt".to_string());
    let result = handler
        .read_with_uri(&ctx, "files://docs/readme.txt", &params)
        .unwrap();
    assert_eq!(result[0].text, Some("docs/readme.txt".to_string()));
}

/// A resource whose two Rust parameters come from one RFC 6570 expression.
#[resource(uri = "macro://resource{?collection*,revision*}")]
fn multi_variable_expression_resource(collection: String, revision: String) -> String {
    format!("{collection}:{revision}")
}

#[test]
fn resource_multi_variable_expression_flattens_every_template_parameter() {
    let handler = MultiVariableExpressionResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("collection".to_string(), "books".to_string());
    params.insert("revision".to_string(), "stable".to_string());
    let result = handler
        .read_with_uri(
            &ctx,
            "macro://resource?collection=books&revision=stable",
            &params,
        )
        .expect("both parameters from one expression reach the resource function");
    assert_eq!(result[0].text, Some("books:stable".to_string()));
}

// --- Resource with optional URI template parameter ---

/// Resource with optional path parameter.
#[resource(uri = "search://{query}")]
fn optional_param_resource(query: Option<String>) -> String {
    match query {
        Some(q) => format!("results for: {q}"),
        None => "no query".to_string(),
    }
}

#[test]
fn resource_optional_param_with_value() {
    let handler = OptionalParamResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("query".to_string(), "rust".to_string());
    let result = handler
        .read_with_uri(&ctx, "search://rust", &params)
        .unwrap();
    assert_eq!(result[0].text, Some("results for: rust".to_string()));
}

#[test]
fn resource_optional_param_without_value() {
    let handler = OptionalParamResourceResource;
    let ctx = test_ctx();
    let params = HashMap::new();
    let result = handler.read_with_uri(&ctx, "search://", &params).unwrap();
    assert_eq!(result[0].text, Some("no query".to_string()));
}

// --- Resource returning McpResult with error case ---

/// Resource that can fail.
#[resource(uri = "fallible://checked")]
fn fallible_error_resource() -> McpResult<String> {
    Err(fastmcp_rust::McpError::invalid_params(
        "resource failed".to_string(),
    ))
}

#[test]
fn resource_result_err() {
    let handler = FallibleErrorResourceResource;
    let ctx = test_ctx();
    let err = handler
        .read(&ctx)
        .expect_err("resource should return an error");
    assert_eq!(err.code, fastmcp_rust::McpErrorCode::InvalidParams);
}

// --- Async resource with context ---

/// Async resource using context.
#[resource(uri = "async-ctx://info")]
async fn async_ctx_resource(ctx: &McpContext) -> String {
    format!("async_request_id={}", ctx.request_id())
}

#[test]
fn async_resource_with_context_definition() {
    let handler = AsyncCtxResourceResource;
    let def = handler.definition();
    assert_eq!(def.uri, "async-ctx://info");
}

#[test]
fn async_resource_with_context_read() {
    let handler = AsyncCtxResourceResource;
    let ctx = test_ctx();
    let result = expect_outcome_ok(run_outcome(async move { handler.read_async(&ctx).await }));
    assert_eq!(result[0].text, Some("async_request_id=1".to_string()));
}

// --- Resource with context AND URI template ---

/// Resource with both context and template params.
#[resource(uri = "ctx-template://{id}")]
fn ctx_template_resource(ctx: &McpContext, id: String) -> String {
    format!("request={}, id={}", ctx.request_id(), id)
}

#[test]
fn resource_ctx_and_template_read() {
    let handler = CtxTemplateResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("id".to_string(), "abc123".to_string());
    let result = handler
        .read_with_uri(&ctx, "ctx-template://abc123", &params)
        .unwrap();
    assert_eq!(result[0].text, Some("request=1, id=abc123".to_string()));
}

// --- Async resource with URI template ---

/// Async templated resource.
#[resource(uri = "async-file://{path}")]
async fn async_template_resource(path: String) -> String {
    format!("async contents of {path}")
}

#[test]
fn async_template_resource_definition() {
    let handler = AsyncTemplateResourceResource;
    let template = handler.template().expect("should have template");
    assert_eq!(template.uri_template, "async-file://{path}");
}

#[test]
fn async_template_resource_read() {
    let handler = AsyncTemplateResourceResource;
    let ctx = test_ctx();
    let mut params = HashMap::new();
    params.insert("path".to_string(), "data.json".to_string());
    let result = expect_outcome_ok(run_outcome(async move {
        handler
            .read_async_with_uri(&ctx, "async-file://data.json", &params)
            .await
    }));
    assert_eq!(
        result[0].text,
        Some("async contents of data.json".to_string())
    );
}

// --- Resource with no description ---

#[resource(uri = "no-desc://data")]
fn no_desc_resource() -> String {
    "data".to_string()
}

#[test]
fn resource_no_description_is_none() {
    let handler = NoDescResourceResource;
    let def = handler.definition();
    assert!(def.description.is_none());
}

// --- Resource with compound timeout ---

/// Resource with compound timeout.
#[resource(uri = "long-timed://data", timeout = "2m30s")]
fn long_timed_resource() -> String {
    "long timed".to_string()
}

#[test]
fn resource_timeout_compound() {
    let handler = LongTimedResourceResource;
    assert_eq!(handler.timeout(), Some(std::time::Duration::from_secs(150)));
}

// --- Resource with version and tags ---

/// Versioned resource with tags.
#[resource(uri = "data://metrics", version = "3.0.0", tags = ["monitoring", "metrics"])]
fn metrics_resource(_ctx: &McpContext) -> String {
    r#"{"cpu": 42}"#.to_string()
}

#[test]
fn resource_version_and_tags() {
    let handler = MetricsResourceResource;
    let def = handler.definition();
    assert_eq!(def.version.as_deref(), Some("3.0.0"));
    assert_eq!(def.tags, vec!["monitoring", "metrics"]);
    assert!(def.icon.is_none());
}

/// Resource with an explicit icon source.
#[resource(uri = "data://icon", icon = "https://example.com/resource.svg")]
fn icon_resource() -> String {
    "icon-resource".to_string()
}

#[test]
fn resource_icon_is_advertised_on_definition() {
    let handler = IconResourceResource;
    let def = handler.definition();
    assert_eq!(
        def.icon.as_ref().and_then(|icon| icon.src.as_deref()),
        Some("https://example.com/resource.svg")
    );
    let final_icons = handler
        .final_icons()
        .expect("modern catalog must see the resource icon");
    assert_eq!(final_icons.len(), 1);
    assert_eq!(
        final_icons[0].src.as_str(),
        "https://example.com/resource.svg"
    );
}

/// Resource with version only.
#[resource(uri = "data://plain", version = "1.0.0")]
fn plain_versioned_resource() -> String {
    "data".to_string()
}

#[test]
fn resource_version_without_tags() {
    let handler = PlainVersionedResourceResource;
    let def = handler.definition();
    assert_eq!(def.version.as_deref(), Some("1.0.0"));
    assert_eq!(def.tags, [] as [std::string::String; 0]);
}

/// Resource with no version or tags (backwards compat).
#[resource(uri = "data://basic")]
fn basic_resource() -> String {
    "basic".to_string()
}

#[test]
fn resource_no_version_no_tags_stays_none() {
    let handler = BasicResourceResource;
    let def = handler.definition();
    assert!(def.version.is_none());
    assert_eq!(def.tags, [] as [std::string::String; 0]);
}

// ============================================================================
// #[prompt] expansion tests
// ============================================================================

/// A greeting prompt.
#[prompt]
fn greeting_prompt(name: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("Greet {name}"),
        },
    }]
}

#[test]
fn prompt_definition_name_from_fn() {
    let handler = GreetingPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.name, "greeting_prompt");
}

#[test]
fn prompt_definition_description_from_doc() {
    let handler = GreetingPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.description, Some("A greeting prompt.".to_string()));
}

#[test]
fn prompt_definition_arguments() {
    let handler = GreetingPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.arguments.len(), 1);
    assert_eq!(def.arguments[0].name, "name");
    assert!(def.arguments[0].required);
    // No doc comment on parameter, so description is None
    assert!(def.arguments[0].description.is_none());
    assert!(def.icon.is_none());
}

/// Prompt with an explicit icon source.
#[prompt(icon = "https://example.com/prompt.png")]
fn icon_prompt(name: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("Greet {name}"),
        },
    }]
}

#[test]
fn prompt_icon_is_advertised_on_definition() {
    let handler = IconPromptPrompt;
    let def = handler.definition();
    assert_eq!(
        def.icon.as_ref().and_then(|icon| icon.src.as_deref()),
        Some("https://example.com/prompt.png")
    );
    let final_icons = handler
        .final_icons()
        .expect("modern catalog must see the prompt icon");
    assert_eq!(final_icons.len(), 1);
    assert_eq!(
        final_icons[0].src.as_str(),
        "https://example.com/prompt.png"
    );
}

/// A greeting prompt with a default argument.
#[prompt(defaults(greeting = "Hi"))]
fn greeting_prompt_with_default(name: String, greeting: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("{greeting} {name}"),
        },
    }]
}

#[test]
fn prompt_default_argument_is_not_required() {
    let handler = GreetingPromptWithDefaultPrompt;
    let def = handler.definition();
    assert_eq!(def.arguments.len(), 2);
    assert_eq!(def.arguments[0].name, "name");
    assert!(def.arguments[0].required);
    assert_eq!(def.arguments[1].name, "greeting");
    assert!(!def.arguments[1].required);
}

#[test]
fn prompt_get_uses_default_argument_when_missing() {
    let handler = GreetingPromptWithDefaultPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("name".to_string(), "Alice".to_string());
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert_eq!(text, "Hi Alice");
}

#[test]
fn prompt_get_returns_messages() {
    let handler = GreetingPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("name".to_string(), "Alice".to_string());
    let result = handler.get(&ctx, args).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].role, Role::User);
    let text = expect_text(&result[0].content);
    assert_eq!(text, "Greet Alice");
}

// --- Prompt with optional arguments ---

/// Review prompt with options.
#[prompt]
fn review_prompt(code: String, focus: Option<String>) -> Vec<PromptMessage> {
    let text = match focus {
        Some(f) => format!("Review (focus: {f}):\n{code}"),
        None => format!("Review:\n{code}"),
    };
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text },
    }]
}

#[test]
fn prompt_optional_arg_not_required() {
    let handler = ReviewPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.arguments.len(), 2);

    let code_arg = &def.arguments[0];
    assert_eq!(code_arg.name, "code");
    assert!(code_arg.required);

    let focus_arg = &def.arguments[1];
    assert_eq!(focus_arg.name, "focus");
    assert!(!focus_arg.required);
}

#[test]
fn prompt_get_without_optional() {
    let handler = ReviewPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("code".to_string(), "fn main() {}".to_string());
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert!(text.starts_with("Review:\n"));
}

#[test]
fn prompt_get_with_optional() {
    let handler = ReviewPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("code".to_string(), "fn main() {}".to_string());
    args.insert("focus".to_string(), "security".to_string());
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert!(text.starts_with("Review (focus: security)"));
}

#[test]
fn prompt_missing_required_arg_errors() {
    let handler = ReviewPromptPrompt;
    let ctx = test_ctx();
    let args = HashMap::new(); // No args provided
    let result = handler.get(&ctx, args);
    assert!(result.is_err());
}

// --- Prompt with name override ---

#[prompt(name = "my_prompt")]
fn prompt_custom_name() -> Vec<PromptMessage> {
    vec![]
}

#[test]
fn prompt_name_override() {
    let handler = PromptCustomNamePrompt;
    let def = handler.definition();
    assert_eq!(def.name, "my_prompt");
}

// --- Prompt with description override ---

/// Doc comment ignored.
#[prompt(description = "Explicit prompt description")]
fn prompt_desc_override() -> Vec<PromptMessage> {
    vec![]
}

#[test]
fn prompt_description_override() {
    let handler = PromptDescOverridePrompt;
    let def = handler.definition();
    assert_eq!(
        def.description,
        Some("Explicit prompt description".to_string())
    );
}

// --- Prompt with timeout ---

/// Timed prompt.
#[prompt(timeout = "10s")]
fn timed_prompt(text: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text },
    }]
}

#[test]
fn prompt_timeout() {
    let handler = TimedPromptPrompt;
    assert_eq!(handler.timeout(), Some(std::time::Duration::from_secs(10)));
}

// --- Prompt with context ---

/// Prompt using context.
#[prompt]
fn ctx_prompt(ctx: &McpContext, msg: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("req:{} msg:{msg}", ctx.request_id()),
        },
    }]
}

#[test]
fn prompt_with_context_call() {
    let handler = CtxPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("msg".to_string(), "hello".to_string());
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert_eq!(text, "req:1 msg:hello");
}

#[test]
fn prompt_with_context_schema_excludes_ctx() {
    let handler = CtxPromptPrompt;
    let def = handler.definition();
    // Only msg should be an argument, not ctx
    assert_eq!(def.arguments.len(), 1);
    assert_eq!(def.arguments[0].name, "msg");
}

// --- Async prompt ---

#[derive(Debug)]
enum PromptLayout {
    Wide,
    Narrow,
}

impl std::str::FromStr for PromptLayout {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "wide" => Ok(Self::Wide),
            "narrow" => Ok(Self::Narrow),
            _ => Err(()),
        }
    }
}

#[prompt(defaults(count = 3, page = 2))]
fn typed_prompt_arguments(
    context: &McpContext,
    arguments: u16,
    ctx: Option<bool>,
    count: u8,
    page: Option<u8>,
    layout: Option<PromptLayout>,
) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!(
                "{} {arguments} {ctx:?} {count} {page:?} {layout:?}",
                context.request_id()
            ),
        },
    }]
}

#[test]
fn typed_prompt_arguments_parse_supplied_values_and_default_only_absent_values() {
    let handler = TypedPromptArgumentsPrompt;
    let ctx = test_ctx();
    let arguments = handler.definition().arguments;
    assert_eq!(arguments.len(), 5);
    assert!(arguments[0].required);
    assert!(arguments[1..].iter().all(|arg| !arg.required));
    let mut wire = HashMap::from([("arguments".to_owned(), "42".to_owned())]);
    let result = handler.get(&ctx, wire.clone()).unwrap();
    assert_eq!(expect_text(&result[0].content), "1 42 None 3 Some(2) None");
    for (name, value) in [
        ("ctx", "true"),
        ("count", "5"),
        ("page", "7"),
        ("layout", "narrow"),
    ] {
        wire.insert(name.to_owned(), value.to_owned());
    }
    let result = handler.get(&ctx, wire.clone()).unwrap();
    assert_eq!(
        expect_text(&result[0].content),
        "1 42 Some(true) 5 Some(7) Some(Narrow)"
    );
    for name in ["arguments", "ctx", "count", "page", "layout"] {
        let mut malformed = wire.clone();
        malformed.insert(name.to_owned(), "private-invalid-input".to_owned());
        let error = handler.get(&ctx, malformed).unwrap_err();
        assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
        assert_eq!(error.message, format!("invalid prompt argument: {name}"));
    }
    let error = handler.get(&ctx, HashMap::new()).unwrap_err();
    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
}

/// An async prompt.
#[prompt]
async fn async_prompt(text: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text },
    }]
}

#[test]
fn async_prompt_definition() {
    let handler = AsyncPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.name, "async_prompt");
}

#[test]
fn async_prompt_get() {
    let handler = AsyncPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("text".to_string(), "async hello".to_string());
    let result = expect_outcome_ok(run_outcome(
        async move { handler.get_async(&ctx, args).await },
    ));
    let text = expect_text(&result[0].content);
    assert_eq!(text, "async hello");
}

#[test]
fn async_generated_handlers_reject_synchronous_trait_entry_points() {
    let ctx = test_ctx();

    let tool_error = AsyncGreet
        .call(&ctx, json!({"name": "Rust"}))
        .expect_err("an async tool has no synchronous execution entry point");
    assert_eq!(tool_error.code, fastmcp_rust::McpErrorCode::InternalError);
    assert!(tool_error.message.contains("call_async"));

    let resource_error = AsyncResourceResource
        .read(&ctx)
        .expect_err("an async resource has no synchronous execution entry point");
    assert_eq!(
        resource_error.code,
        fastmcp_rust::McpErrorCode::InternalError
    );
    assert!(resource_error.message.contains("read_async"));

    let prompt_error = AsyncPromptPrompt
        .get(&ctx, HashMap::new())
        .expect_err("an async prompt has no synchronous execution entry point");
    assert_eq!(prompt_error.code, fastmcp_rust::McpErrorCode::InternalError);
    assert!(prompt_error.message.contains("get_async"));
}

// --- Prompt default trait methods ---

#[test]
fn prompt_default_icon_is_none() {
    let handler = GreetingPromptPrompt;
    assert!(handler.icon().is_none());
}

#[test]
fn prompt_default_version_is_none() {
    let handler = GreetingPromptPrompt;
    assert!(handler.version().is_none());
}

#[test]
fn prompt_default_tags_are_empty() {
    let handler = GreetingPromptPrompt;
    assert_eq!(handler.tags().len(), 0);
}

#[test]
fn prompt_default_timeout_is_none() {
    let handler = GreetingPromptPrompt;
    assert!(handler.timeout().is_none());
}

// --- Prompt with no arguments ---

/// A prompt with no arguments.
#[prompt]
fn no_args_prompt() -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: "Hello!".to_string(),
        },
    }]
}

#[test]
fn prompt_no_args_definition() {
    let handler = NoArgsPromptPrompt;
    let def = handler.definition();
    assert!(def.arguments.is_empty());
}

#[test]
fn prompt_no_args_call() {
    let handler = NoArgsPromptPrompt;
    let ctx = test_ctx();
    let args = HashMap::new();
    let result = handler.get(&ctx, args).unwrap();
    assert_eq!(result.len(), 1);
    let text = expect_text(&result[0].content);
    assert_eq!(text, "Hello!");
}

// --- Prompt returning McpResult ---

/// A fallible prompt.
#[prompt]
fn fallible_prompt(fail: Option<String>) -> McpResult<Vec<PromptMessage>> {
    if fail.is_some() {
        Err(fastmcp_rust::McpError::invalid_params(
            "prompt failed".to_string(),
        ))
    } else {
        Ok(vec![PromptMessage {
            role: Role::User,
            content: Content::Text {
                text: "success".to_string(),
            },
        }])
    }
}

#[test]
fn prompt_result_ok() {
    let handler = FalliblePromptPrompt;
    let ctx = test_ctx();
    let args = HashMap::new();
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert_eq!(text, "success");
}

#[test]
fn prompt_result_err() {
    let handler = FalliblePromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("fail".to_string(), "true".to_string());
    let err = handler
        .get(&ctx, args)
        .expect_err("prompt should return an error");
    assert_eq!(err.code, fastmcp_rust::McpErrorCode::InvalidParams);
}

type AliasedPromptMessages = Vec<PromptMessage>;

#[prompt]
fn fallible_aliased_prompt(fail: Option<String>) -> Result<AliasedPromptMessages, &'static str> {
    if fail.is_some() {
        Err("aliased prompt unavailable")
    } else {
        Ok(vec![PromptMessage {
            role: Role::User,
            content: Content::Text {
                text: "aliased prompt".to_owned(),
            },
        }])
    }
}

#[test]
fn prompt_result_fallback_accepts_message_alias_and_maps_error() {
    let handler = FallibleAliasedPromptPrompt;
    let ctx = test_ctx();
    let messages = handler
        .get(&ctx, HashMap::new())
        .expect("an aliased message vector retains the ordinary prompt contract");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].role, Role::User);
    assert_eq!(expect_text(&messages[0].content), "aliased prompt");

    let error = handler
        .get(
            &ctx,
            HashMap::from([("fail".to_owned(), "true".to_owned())]),
        )
        .expect_err("the same aliased prompt preserves its error branch");
    assert_eq!(error.code, fastmcp_rust::McpErrorCode::InternalError);
    assert_eq!(error.message, "aliased prompt unavailable");
}

#[prompt]
async fn fallible_aliased_async_prompt(fail: Option<String>) -> McpResult<AliasedPromptMessages> {
    asupersync::runtime::yield_now().await;
    if fail.is_some() {
        Err(McpError::invalid_params("async aliased prompt unavailable"))
    } else {
        Ok(vec![PromptMessage {
            role: Role::Assistant,
            content: Content::Text {
                text: "async aliased prompt".to_owned(),
            },
        }])
    }
}

#[test]
fn async_prompt_result_fallback_preserves_mcp_error() {
    for fail in [false, true] {
        let ctx = test_ctx();
        let args = if fail {
            HashMap::from([("fail".to_owned(), "true".to_owned())])
        } else {
            HashMap::new()
        };
        let outcome =
            run_outcome(
                async move { FallibleAliasedAsyncPromptPrompt.get_async(&ctx, args).await },
            );
        if fail {
            let Outcome::Err(error) = outcome else {
                panic!("failed prompt must retain an error outcome");
            };
            assert_eq!(error.code, fastmcp_rust::McpErrorCode::InvalidParams);
            assert_eq!(error.message, "async aliased prompt unavailable");
        } else {
            let messages = expect_outcome_ok(outcome);
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].role, Role::Assistant);
            assert_eq!(expect_text(&messages[0].content), "async aliased prompt");
        }
    }
}

// --- Final complete prompt result projection ---

fn final_prompt_payload(text: &str) -> CompleteResult<FinalGetPromptResult> {
    CompleteResult::new(
        FinalGetPromptResult {
            description: Some("final prompt metadata is projected by the modern layer".to_string()),
            messages: vec![FinalPromptMessage {
                role: Role::Assistant,
                content: ContentBlock::Text {
                    text: text.to_string(),
                    annotations: None,
                    meta: None,
                    additional: BTreeMap::new(),
                },
            }],
        },
        final_result_meta(),
    )
}

#[prompt]
fn final_complete_prompt_direct() -> CompleteResult<FinalGetPromptResult> {
    final_prompt_payload("direct")
}

#[prompt]
fn final_complete_prompt_result() -> Result<CompleteResult<FinalGetPromptResult>, McpError> {
    Ok(final_prompt_payload("result"))
}

#[prompt]
fn final_complete_prompt_mcp_result() -> McpResult<CompleteResult<FinalGetPromptResult>> {
    Ok(final_prompt_payload("mcp-result"))
}

#[test]
fn prompt_final_complete_results_keep_final_payloads() {
    let ctx = test_ctx();
    let handlers: [Box<dyn PromptHandler>; 3] = [
        Box::new(FinalCompletePromptDirectPrompt),
        Box::new(FinalCompletePromptResultPrompt),
        Box::new(FinalCompletePromptMcpResultPrompt),
    ];

    for (handler, expected_text) in handlers.into_iter().zip(["direct", "result", "mcp-result"]) {
        assert!(
            handler.get(&ctx, HashMap::new()).is_err(),
            "legacy hook must not project final payload"
        );
        let result = handler
            .get_final(&ctx, HashMap::new())
            .expect("final complete result remains on the final hook");
        let [FinalPromptMessage { role, content }] = result.payload.messages.as_slice() else {
            panic!("final prompt result contains one message");
        };
        assert_eq!(*role, Role::Assistant);
        assert!(matches!(content, ContentBlock::Text { text, .. } if text == expected_text));
    }
}

// --- Async prompt with context ---

/// Async prompt using context.
#[prompt]
async fn async_ctx_prompt(ctx: &McpContext, msg: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("async_req:{} msg:{msg}", ctx.request_id()),
        },
    }]
}

#[test]
fn async_prompt_with_context_definition() {
    let handler = AsyncCtxPromptPrompt;
    let def = handler.definition();
    // Only msg should be an argument, not ctx
    assert_eq!(def.arguments.len(), 1);
    assert_eq!(def.arguments[0].name, "msg");
}

#[test]
fn async_prompt_with_context_get() {
    let handler = AsyncCtxPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("msg".to_string(), "hello".to_string());
    let result = expect_outcome_ok(run_outcome(
        async move { handler.get_async(&ctx, args).await },
    ));
    let text = expect_text(&result[0].content);
    assert_eq!(text, "async_req:1 msg:hello");
}

// --- Prompt returning multiple messages ---

/// A conversation prompt.
#[prompt]
fn conversation_prompt(topic: String) -> Vec<PromptMessage> {
    vec![
        PromptMessage {
            role: Role::User,
            content: Content::Text {
                text: format!("Let's discuss {topic}"),
            },
        },
        PromptMessage {
            role: Role::Assistant,
            content: Content::Text {
                text: format!("I'd be happy to discuss {topic}"),
            },
        },
        PromptMessage {
            role: Role::User,
            content: Content::Text {
                text: "What are the key points?".to_string(),
            },
        },
    ]
}

#[test]
fn prompt_multiple_messages() {
    let handler = ConversationPromptPrompt;
    let ctx = test_ctx();
    let mut args = HashMap::new();
    args.insert("topic".to_string(), "Rust".to_string());
    let result = handler.get(&ctx, args).unwrap();
    assert_eq!(result.len(), 3);
    assert_eq!(result[0].role, Role::User);
    assert_eq!(result[1].role, Role::Assistant);
    assert_eq!(result[2].role, Role::User);
}

// --- Prompt with no description ---

#[prompt]
fn no_desc_prompt(text: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text { text },
    }]
}

#[test]
fn prompt_no_description_is_none() {
    let handler = NoDescPromptPrompt;
    let def = handler.definition();
    assert!(def.description.is_none());
}

// --- Prompt with compound timeout ---

/// Prompt with compound timeout.
#[prompt(timeout = "1m30s")]
fn compound_timeout_prompt() -> Vec<PromptMessage> {
    vec![]
}

#[test]
fn prompt_timeout_compound() {
    let handler = CompoundTimeoutPromptPrompt;
    assert_eq!(handler.timeout(), Some(std::time::Duration::from_secs(90)));
}

// --- Prompt with all optional arguments ---

/// Prompt with all optional args.
#[prompt]
fn all_optional_prompt(a: Option<String>, b: Option<String>) -> Vec<PromptMessage> {
    let a_str = a.unwrap_or_else(|| "none".to_string());
    let b_str = b.unwrap_or_else(|| "none".to_string());
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("a={a_str}, b={b_str}"),
        },
    }]
}

#[test]
fn prompt_all_optional_none_required() {
    let handler = AllOptionalPromptPrompt;
    let def = handler.definition();
    assert!(def.arguments.iter().all(|arg| !arg.required));
}

#[test]
fn prompt_all_optional_call_empty() {
    let handler = AllOptionalPromptPrompt;
    let ctx = test_ctx();
    let args = HashMap::new();
    let result = handler.get(&ctx, args).unwrap();
    let text = expect_text(&result[0].content);
    assert_eq!(text, "a=none, b=none");
}

// --- Prompt with version and tags ---

/// Versioned prompt with tags.
#[prompt(
    name = "tagged_prompt",
    version = "2.0.0",
    tags = ["greeting", "onboarding"]
)]
fn tagged_prompt(name: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("Welcome {name}"),
        },
    }]
}

#[test]
fn prompt_version_and_tags() {
    let handler = TaggedPromptPrompt;
    let def = handler.definition();
    assert_eq!(def.version.as_deref(), Some("2.0.0"));
    assert_eq!(def.tags, vec!["greeting", "onboarding"]);
}

/// Prompt with no version or tags (backwards compat).
#[prompt]
fn basic_prompt() -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: "hello".to_string(),
        },
    }]
}

#[test]
fn prompt_no_version_no_tags_stays_none() {
    let handler = BasicPromptPrompt;
    let def = handler.definition();
    assert!(def.version.is_none());
    assert_eq!(def.tags, [] as [std::string::String; 0]);
}

// ============================================================================
// #[derive(JsonSchema)] expansion tests
// ============================================================================

/// A person record.
#[derive(JsonSchema)]
struct Person {
    /// The person's name
    name: String,
    /// Optional age
    age: Option<u32>,
    /// List of tags
    tags: Vec<String>,
}

#[test]
fn json_schema_struct_type_is_object() {
    let schema = Person::json_schema();
    assert_eq!(schema["type"], "object");
}

#[test]
fn json_schema_struct_properties() {
    let schema = Person::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert!(props.contains_key("name"));
    assert!(props.contains_key("age"));
    assert!(props.contains_key("tags"));
}

#[test]
fn json_schema_struct_field_types() {
    let schema = Person::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["name"]["type"], "string");
    // Option<u32> widens to a nullable union: explicit null == omitted.
    assert_eq!(props["age"]["type"], json!(["integer", "null"]));
    assert_eq!(props["tags"]["type"], "array");
    assert_eq!(props["tags"]["items"]["type"], "string");
}

#[test]
fn json_schema_struct_required_fields() {
    let schema = Person::json_schema();
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    // name and tags are required, age is Option so not required
    assert!(required.contains(&"name"));
    assert!(required.contains(&"tags"));
    assert!(!required.contains(&"age"));
}

#[test]
fn json_schema_struct_field_descriptions() {
    let schema = Person::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["name"]["description"], "The person's name");
    assert_eq!(props["age"]["description"], "Optional age");
    assert_eq!(props["tags"]["description"], "List of tags");
}

#[test]
fn json_schema_struct_description() {
    let schema = Person::json_schema();
    assert_eq!(schema["description"], "A person record.");
}

// --- Schema with numeric types ---

#[derive(JsonSchema)]
struct NumberTypes {
    integer_val: i64,
    float_val: f64,
    bool_val: bool,
    unsigned_val: u32,
}

#[test]
fn json_schema_numeric_types() {
    let schema = NumberTypes::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["integer_val"]["type"], "integer");
    assert_eq!(props["float_val"]["type"], "number");
    assert_eq!(props["bool_val"]["type"], "boolean");
    assert_eq!(props["unsigned_val"]["type"], "integer");
}

// --- Schema with nested Vec/Option ---

#[derive(JsonSchema)]
struct Nested {
    items: Vec<i32>,
    optional_items: Option<Vec<String>>,
}

#[test]
fn json_schema_nested_vec() {
    let schema = Nested::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["items"]["type"], "array");
    assert_eq!(props["items"]["items"]["type"], "integer");
}

#[test]
fn json_schema_optional_vec() {
    let schema = Nested::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // Option<Vec<String>> → nullable array of strings, not required
    assert_eq!(props["optional_items"]["type"], json!(["array", "null"]));
    assert_eq!(props["optional_items"]["items"]["type"], "string");
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!required.contains(&"optional_items"));
}

// --- Schema with rename attribute ---

#[derive(JsonSchema)]
struct RenamedFields {
    #[json_schema(rename = "firstName")]
    first_name: String,
    #[json_schema(rename = "lastName")]
    last_name: String,
}

#[test]
fn json_schema_rename_attribute() {
    let schema = RenamedFields::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert!(props.contains_key("firstName"));
    assert!(props.contains_key("lastName"));
    assert!(!props.contains_key("first_name"));
    assert!(!props.contains_key("last_name"));
}

// --- Schema with skip attribute ---

#[derive(JsonSchema)]
struct SkippedFields {
    visible: String,
    #[json_schema(skip)]
    hidden: String,
}

#[test]
fn json_schema_skip_attribute() {
    let schema = SkippedFields::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert!(props.contains_key("visible"));
    assert!(!props.contains_key("hidden"));
}

// --- Enum schema ---

/// Color options.
#[derive(JsonSchema)]
enum Color {
    Red,
    Green,
    Blue,
}

#[test]
fn json_schema_unit_enum() {
    let schema = Color::json_schema();
    assert_eq!(schema["type"], "string");
    let variants = schema["enum"].as_array().unwrap();
    assert_eq!(variants.len(), 3);
    assert!(variants.iter().any(|v| v == "Red"));
    assert!(variants.iter().any(|v| v == "Green"));
    assert!(variants.iter().any(|v| v == "Blue"));
}

#[test]
fn json_schema_unit_enum_description() {
    let schema = Color::json_schema();
    assert_eq!(schema["description"], "Color options.");
}

// --- Newtype struct schema ---

#[derive(JsonSchema)]
struct Email(String);

#[test]
fn json_schema_newtype_struct() {
    let schema = Email::json_schema();
    assert_eq!(schema["type"], "string");
}

// --- Unit struct schema ---

#[derive(JsonSchema)]
struct Marker;

#[test]
fn json_schema_unit_struct() {
    let schema = Marker::json_schema();
    assert_eq!(schema["type"], "null");
}

// --- Struct with no doc comments ---

#[derive(JsonSchema)]
struct NoDocStruct {
    field: String,
}

#[test]
fn json_schema_no_description() {
    let schema = NoDocStruct::json_schema();
    // description key should not be present
    assert!(schema.get("description").is_none());
}

// --- Struct with HashMap field ---

#[derive(JsonSchema)]
struct MapStruct {
    metadata: HashMap<String, String>,
}

#[test]
fn json_schema_hashmap_field() {
    let schema = MapStruct::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["metadata"]["type"], "object");
    assert_eq!(props["metadata"]["additionalProperties"]["type"], "string");
}

// --- Empty struct ---

#[derive(JsonSchema)]
struct EmptyStruct {}

#[test]
fn json_schema_empty_struct() {
    let schema = EmptyStruct::json_schema();
    assert_eq!(schema["type"], "object");
    let props = schema["properties"].as_object().unwrap();
    assert!(props.is_empty());
}

// --- Tagged enum schema ---

#[derive(JsonSchema)]
enum Shape {
    Circle(f64),
    Rectangle(String),
    Point,
}

#[test]
fn json_schema_tagged_enum_uses_one_of() {
    let schema = Shape::json_schema();
    let one_of = schema["oneOf"].as_array().unwrap();
    assert_eq!(one_of.len(), 3);
}

// --- Additional primitive types ---

#[derive(JsonSchema)]
struct AllPrimitives {
    i8_val: i8,
    i16_val: i16,
    i32_val: i32,
    u8_val: u8,
    u16_val: u16,
    usize_val: usize,
    isize_val: isize,
}

#[test]
fn json_schema_all_integer_types() {
    let schema = AllPrimitives::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // All integer types should map to "integer"
    for key in [
        "i8_val",
        "i16_val",
        "i32_val",
        "u8_val",
        "u16_val",
        "usize_val",
        "isize_val",
    ] {
        assert_eq!(props[key]["type"], "integer", "Failed for {key}");
    }
}

// --- Tuple struct with multiple fields ---

#[derive(JsonSchema)]
struct Point3D(f64, f64, f64);

#[test]
fn json_schema_tuple_struct_multiple_fields() {
    let schema = Point3D::json_schema();
    assert_eq!(schema["type"], "array");
    let prefix_items = schema["prefixItems"].as_array().unwrap();
    assert_eq!(prefix_items.len(), 3);
    for item in prefix_items {
        assert_eq!(item["type"], "number");
    }
    assert_eq!(schema["minItems"], 3);
    assert_eq!(schema["maxItems"], 3);
}

// --- BTreeMap schema ---

#[derive(JsonSchema)]
struct BTreeMapStruct {
    sorted_map: std::collections::BTreeMap<String, i32>,
}

#[test]
fn json_schema_btreemap_field() {
    let schema = BTreeMapStruct::json_schema();
    let props = schema["properties"].as_object().unwrap();
    assert_eq!(props["sorted_map"]["type"], "object");
    assert_eq!(
        props["sorted_map"]["additionalProperties"]["type"],
        "integer"
    );
}

// --- HashSet/BTreeSet schema ---

#[derive(JsonSchema)]
struct SetStruct {
    hash_set: std::collections::HashSet<String>,
    btree_set: std::collections::BTreeSet<i32>,
}

#[test]
fn json_schema_set_fields() {
    let schema = SetStruct::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // Sets should be arrays with uniqueItems
    assert_eq!(props["hash_set"]["type"], "array");
    assert_eq!(props["hash_set"]["items"]["type"], "string");
    assert_eq!(props["hash_set"]["uniqueItems"], true);

    assert_eq!(props["btree_set"]["type"], "array");
    assert_eq!(props["btree_set"]["items"]["type"], "integer");
    assert_eq!(props["btree_set"]["uniqueItems"], true);
}

// --- Deeply nested types ---

#[derive(JsonSchema)]
struct DeeplyNested {
    matrix: Vec<Vec<i32>>,
    map_of_lists: std::collections::HashMap<String, Vec<String>>,
    optional_map: Option<std::collections::HashMap<String, i32>>,
}

#[test]
fn json_schema_matrix_field() {
    let schema = DeeplyNested::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // Vec<Vec<i32>>
    assert_eq!(props["matrix"]["type"], "array");
    assert_eq!(props["matrix"]["items"]["type"], "array");
    assert_eq!(props["matrix"]["items"]["items"]["type"], "integer");
}

#[test]
fn json_schema_map_of_lists_field() {
    let schema = DeeplyNested::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // HashMap<String, Vec<String>>
    assert_eq!(props["map_of_lists"]["type"], "object");
    assert_eq!(
        props["map_of_lists"]["additionalProperties"]["type"],
        "array"
    );
    assert_eq!(
        props["map_of_lists"]["additionalProperties"]["items"]["type"],
        "string"
    );
}

#[test]
fn json_schema_optional_map_field() {
    let schema = DeeplyNested::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // Option<HashMap<String, i32>> - nullable object, not required
    assert_eq!(props["optional_map"]["type"], json!(["object", "null"]));
    assert_eq!(
        props["optional_map"]["additionalProperties"]["type"],
        "integer"
    );
    // Verify it's not required
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!required.contains(&"optional_map"));
}

// --- Multiple optional fields ---

#[derive(JsonSchema)]
struct ManyOptionals {
    required_field: String,
    opt1: Option<String>,
    opt2: Option<i32>,
    opt3: Option<bool>,
    opt4: Option<Vec<String>>,
}

#[test]
fn json_schema_many_optionals_required() {
    let schema = ManyOptionals::json_schema();
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    // Only required_field should be required
    assert_eq!(required.len(), 1);
    assert!(required.contains(&"required_field"));
}

#[test]
fn json_schema_many_optionals_properties() {
    let schema = ManyOptionals::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // All 5 fields should be present
    assert_eq!(props.len(), 5);
    assert_eq!(props["opt1"]["type"], json!(["string", "null"]));
    assert_eq!(props["opt2"]["type"], json!(["integer", "null"]));
    assert_eq!(props["opt3"]["type"], json!(["boolean", "null"]));
    assert_eq!(props["opt4"]["type"], json!(["array", "null"]));
}

// --- Enum with multiple variant types ---

/// Status with mixed variants.
#[derive(JsonSchema)]
enum StatusVariants {
    /// Pending state.
    Pending,
    /// Running with progress.
    Running(f64),
    /// Complete with result.
    Complete(String),
}

#[test]
fn json_schema_mixed_enum_variants() {
    let schema = StatusVariants::json_schema();
    let one_of = schema["oneOf"].as_array().unwrap();
    assert_eq!(one_of.len(), 3);
}

#[test]
fn json_schema_enum_description() {
    let schema = StatusVariants::json_schema();
    assert_eq!(schema["description"], "Status with mixed variants.");
}

/// Every default Serde enum representation must survive schema admission.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
enum WireEnum {
    Idle,
    Message(String),
    Pair(String, u32),
    Record {
        /// Required work count.
        count: u32,
        label: Option<String>,
    },
    EmptyTuple(),
    EmptyRecord {},
}

#[test]
fn json_schema_external_enum_accepts_actual_serde_payloads() {
    let schema = fastmcp_rust::schema::admit_final_schema(WireEnum::json_schema())
        .expect("derived enum is a valid final-dialect schema");
    for value in [
        WireEnum::Idle,
        WireEnum::Message("hello".to_owned()),
        WireEnum::Pair("work".to_owned(), 3),
        WireEnum::Record {
            count: 3,
            label: None,
        },
        WireEnum::Record {
            count: 3,
            label: Some("work".to_owned()),
        },
        WireEnum::EmptyTuple(),
        WireEnum::EmptyRecord {},
    ] {
        let encoded = serde_json::to_value(&value).expect("enum serializes");
        schema
            .validate(&encoded)
            .expect("actual Serde payload must be admitted");
        assert_eq!(
            serde_json::from_str::<WireEnum>(&serde_json::to_string(&value).unwrap()).unwrap(),
            value
        );
    }
    schema
        .validate(&json!({"Record": {"count": 3}}))
        .expect("omitted Option field stays optional inside a variant");
    assert!(
        schema.schema()["oneOf"][4]["properties"]["EmptyTuple"]
            .get("prefixItems")
            .is_none()
    );
    assert_eq!(
        schema.schema()["oneOf"][3]["properties"]["Record"]["properties"]["count"]["description"],
        "Required work count."
    );
}

#[test]
fn json_schema_external_enum_rejects_wrong_tags_and_payload_shapes() {
    let schema = fastmcp_rust::schema::admit_final_schema(WireEnum::json_schema()).unwrap();
    // Serde accepts this alternate unit representation on input, but emits a
    // string. The generated schema describes its canonical serialized form.
    assert!(schema.validate(&json!({"Idle": null})).is_err());
    for invalid in [
        json!("Unknown"),
        json!({"Message": 3}),
        json!({"Message": "hello", "extra": true}),
        json!({"Message": "hello", "Pair": ["work", 3]}),
        json!({"Pair": {}}),
        json!({"Pair": ["work"]}),
        json!({"Pair": ["work", 3, 4]}),
        json!({"Pair": [3, "work"]}),
        json!({"Record": {}}),
        json!({"Record": {"count": "three"}}),
        json!({"Record": {"count": 3, "label": false}}),
        json!({"EmptyTuple": {}}),
        json!({"EmptyTuple": [1]}),
        json!({"EmptyRecord": []}),
    ] {
        assert!(
            serde_json::from_value::<WireEnum>(invalid.clone()).is_err(),
            "{invalid}"
        );
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
    }
}

#[tool]
fn describe_wire_enum(value: WireEnum) -> String {
    format!("{value:?}")
}

#[test]
fn json_schema_external_enum_reaches_registered_modern_tool() {
    on_caller_runtime(async {
        let server = Server::new("enum-schema", "1.0.0")
            .tool(DescribeWireEnum)
            .build();
        let connection = ModernConnection::new();
        for value in [
            json!("Idle"),
            json!({"Pair": ["work", 3]}),
            json!({"Record": {"count": 3}}),
        ] {
            let request = JsonRpcRequest::new(
                "tools/call",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "describe_wire_enum",
                    "arguments": {"value": value},
                })),
                64_i64,
            );
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request)
                .await
                .expect("registered enum tool produces a response");
            assert!(response.error.is_none(), "{:?}", response.error);
            let result = response.result.expect("enum tool produced a result");
            assert_eq!(result["resultType"], "complete");
            assert!(
                result["content"][0]["text"]
                    .as_str()
                    .is_some_and(|text| !text.is_empty())
            );
        }
    });
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RecursiveSchemaNode {
    value: i32,
    children: Vec<Self>,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
enum RecursiveSchemaExpression {
    Literal(i64),
    Negate(Box<Self>),
    Add(Box<Self>, Box<Self>),
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct RecursiveSchemaBranch {
    label: String,
    edge: Option<Box<RecursiveSchemaEdge>>,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
enum RecursiveSchemaEdge {
    Finish,
    Visit(RecursiveSchemaBranch),
}

#[test]
fn json_schema_recursive_struct_preserves_constraints_at_every_level() {
    let generated = RecursiveSchemaNode::try_json_schema()
        .expect("finite local definitions represent a recursive Vec");
    assert_eq!(generated, RecursiveSchemaNode::json_schema());
    assert_eq!(generated["type"], "object");
    assert_eq!(generated["$defs"].as_object().unwrap().len(), 1);
    let schema = fastmcp_rust::schema::admit_final_schema(generated)
        .expect("every recursive reference resolves inside the standalone document");
    let valid = json!({
        "value": 1,
        "children": [{"value": 2, "children": [{"value": 3, "children": []}]}]
    });
    schema.validate(&valid).expect("nested tree is admitted");
    let tree: RecursiveSchemaNode = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(tree).unwrap(), valid);
    for invalid in [
        json!({"value": 1, "children": [{"value": "two", "children": []}]}),
        json!({"value": 1, "children": [{"value": 2, "children": [], "extra": true}]}),
        json!({"value": 1, "children": [{"value": 2}]}),
    ] {
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<RecursiveSchemaNode>(invalid).is_err());
    }
}

#[test]
fn json_schema_recursive_enum_and_mutual_recursion_follow_serde() {
    let expression_schema =
        fastmcp_rust::schema::admit_final_schema(RecursiveSchemaExpression::json_schema())
            .expect("recursive enum emits a closed local reference graph");
    let expression = RecursiveSchemaExpression::Add(
        Box::new(RecursiveSchemaExpression::Literal(4)),
        Box::new(RecursiveSchemaExpression::Negate(Box::new(
            RecursiveSchemaExpression::Literal(2),
        ))),
    );
    let valid = serde_json::to_value(&expression).unwrap();
    expression_schema.validate(&valid).unwrap();
    assert_eq!(
        serde_json::from_value::<RecursiveSchemaExpression>(valid.clone()).unwrap(),
        expression
    );
    let mut invalid = valid;
    invalid["Add"][1]["Negate"]["Literal"] = json!("two");
    assert!(expression_schema.validate(&invalid).is_err());
    assert!(serde_json::from_value::<RecursiveSchemaExpression>(invalid).is_err());

    let branch_schema =
        fastmcp_rust::schema::admit_final_schema(RecursiveSchemaBranch::json_schema())
            .expect("mutually recursive types resolve in one generation context");
    let valid = json!({
        "label": "root",
        "edge": {"Visit": {"label": "child", "edge": "Finish"}}
    });
    branch_schema.validate(&valid).unwrap();
    serde_json::from_value::<RecursiveSchemaBranch>(valid.clone()).unwrap();
    let mut invalid = valid;
    invalid["edge"]["Visit"]["label"] = json!(false);
    assert!(branch_schema.validate(&invalid).is_err());
    assert!(serde_json::from_value::<RecursiveSchemaBranch>(invalid).is_err());
}

#[derive(JsonSchema)]
struct RecursiveSchemaArray<const N: usize> {
    bytes: [u8; N],
    next: Option<Box<Self>>,
}

#[derive(JsonSchema)]
struct DistinctRecursiveSchemaArrays {
    two: RecursiveSchemaArray<2>,
    three: RecursiveSchemaArray<3>,
}

#[derive(JsonSchema)]
struct RecursiveSchemaPointers {
    boxed: Box<RecursiveSchemaNode>,
    shared: std::sync::Arc<RecursiveSchemaNode>,
    local: std::rc::Rc<RecursiveSchemaNode>,
    slice: Box<[RecursiveSchemaNode]>,
}

#[derive(JsonSchema)]
struct BorrowedRecursiveSchema<'a> {
    label: &'a str,
    child: Option<Box<Self>>,
}

#[test]
fn json_schema_borrowed_recursive_type_uses_static_schema_instantiation() {
    let generated = BorrowedRecursiveSchema::<'static>::try_json_schema()
        .expect("schema generation needs a type identity without constructing a value");
    let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
    let valid = json!({"label": "parent", "child": {"label": "child", "child": null}});
    schema.validate(&valid).unwrap();
    let mut invalid = valid;
    invalid["child"]["label"] = json!(false);
    assert!(schema.validate(&invalid).is_err());
}

#[test]
fn json_schema_recursive_generic_instances_and_shared_pointers_do_not_alias() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(DistinctRecursiveSchemaArrays::json_schema())
            .expect("different const-generic instantiations retain separate definitions");
    assert_eq!(schema.schema()["$defs"].as_object().unwrap().len(), 2);
    let valid = json!({
        "two": {"bytes": [1, 2], "next": {"bytes": [3, 4]}},
        "three": {"bytes": [1, 2, 3], "next": {"bytes": [4, 5, 6]}}
    });
    schema.validate(&valid).unwrap();
    let mut invalid = valid;
    invalid["three"]["next"]["bytes"] = json!([4, 5]);
    assert!(schema.validate(&invalid).is_err());

    let pointers = fastmcp_rust::schema::admit_final_schema(RecursiveSchemaPointers::json_schema())
        .expect("transparent pointers and slices preserve the recursive payload");
    let leaf = json!({"value": 1, "children": []});
    let valid = json!({
        "boxed": leaf.clone(), "shared": leaf.clone(), "local": leaf.clone(),
        "slice": [leaf]
    });
    pointers.validate(&valid).unwrap();
    let mut invalid = valid;
    invalid["shared"]["value"] = json!(false);
    assert!(pointers.validate(&invalid).is_err());
}

/// Every container splices its element schema into a `json!` value position;
/// a derived element expands to a block there.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DerivedElementContainers {
    array: [RecursiveSchemaNode; 2],
    pair: (RecursiveSchemaNode, u8),
    by_name: std::collections::BTreeMap<String, RecursiveSchemaNode>,
    unique: std::collections::BTreeSet<ContainerElementTag>,
    maybe: Vec<Option<RecursiveSchemaNode>>,
}

#[derive(
    Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize, JsonSchema,
)]
enum ContainerElementTag {
    Hot,
    Cold(u8),
}

#[test]
fn json_schema_derived_elements_inside_every_container_admit_serde_payloads() {
    let schema = fastmcp_rust::schema::admit_final_schema(DerivedElementContainers::json_schema())
        .expect("container element schemas are valid final-dialect schemas");
    let leaf = || RecursiveSchemaNode {
        value: 1,
        children: Vec::new(),
    };
    let value = DerivedElementContainers {
        array: [leaf(), leaf()],
        pair: (leaf(), 7),
        by_name: [("a".to_owned(), leaf())].into_iter().collect(),
        unique: [ContainerElementTag::Hot, ContainerElementTag::Cold(2)]
            .into_iter()
            .collect(),
        maybe: vec![Some(leaf()), None],
    };
    let encoded = serde_json::to_value(&value).expect("containers serialize");
    schema
        .validate(&encoded)
        .expect("actual Serde payload must be admitted");
    for (pointer, wrong) in [
        ("/array/1/value", json!("one")),
        ("/pair/0/children", json!({})),
        ("/by_name/a/extra", json!(true)),
        ("/unique/1", json!({"Cold": "two"})),
        ("/maybe/0/value", json!(null)),
    ] {
        let mut invalid = encoded.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let target = invalid.pointer_mut(parent).unwrap();
        match target {
            serde_json::Value::Array(items) => items[key.parse::<usize>().unwrap()] = wrong,
            serde_json::Value::Object(map) => {
                map.insert(key.to_owned(), wrong);
            }
            other => panic!("{pointer} parent is not a container: {other}"),
        }
        assert!(
            schema.validate(&invalid).is_err(),
            "{pointer} must reject a wrong element payload"
        );
    }
}

static RECURSIVE_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn compare_recursive_schema_trees(left: RecursiveSchemaNode, right: RecursiveSchemaNode) -> String {
    RECURSIVE_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    format!("{}:{}", left.value, right.value)
}

#[test]
fn json_schema_recursive_arguments_share_definitions_in_registered_modern_tool() {
    let definition = CompareRecursiveSchemaTrees.definition();
    assert_eq!(definition.input_schema["type"], "object");
    assert_eq!(
        definition.input_schema["$defs"].as_object().unwrap().len(),
        1
    );
    fastmcp_rust::schema::admit_final_schema(definition.input_schema)
        .expect("multiple recursive arguments form one standalone input schema");
    on_caller_runtime(async {
        let server = Server::new("recursive-schema", "1.0.0")
            .tool(CompareRecursiveSchemaTrees)
            .build();
        let connection = ModernConnection::new();
        let request = |arguments| {
            JsonRpcRequest::new(
                "tools/call",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "compare_recursive_schema_trees",
                    "arguments": arguments,
                })),
                64_i64,
            )
        };
        let valid = json!({
            "left": {"value": 1, "children": [{"value": 2, "children": []}]},
            "right": {"value": 3, "children": [{"value": 4, "children": []}]}
        });
        let before = RECURSIVE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        let response = server
            .dispatch_stateless(&facade_final_inbound(&connection), &request(valid.clone()))
            .await
            .expect("registered recursive input tool produces a response");
        assert!(response.error.is_none(), "{:?}", response.error);
        let result = response.result.unwrap();
        assert_eq!(result["resultType"], "complete");
        assert_ne!(result["isError"], json!(true));
        assert_eq!(result["content"][0]["text"], "1:3");
        assert_eq!(
            RECURSIVE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1
        );
        let mut invalid = valid;
        invalid["right"]["children"][0]["value"] = json!("four");
        let response = server
            .dispatch_stateless(&facade_final_inbound(&connection), &request(invalid))
            .await
            .expect("nested invalid input produces a tool execution error");
        assert!(response.error.is_none(), "{:?}", response.error);
        let result = response.result.unwrap();
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["isError"], json!(true));
        assert_eq!(
            RECURSIVE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
            "recursive input validation must finish before the handler runs"
        );
    });
}

// --- Serde enum representations and their registered input schemas ---

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum InternalTaggedSchema {
    StandBy,
    #[serde(rename = "branch-node")]
    Branch {
        node_value: i32,
        #[serde(default)]
        children: Vec<Self>,
        #[serde(skip)]
        transient: bool,
    },
    #[serde(skip)]
    Hidden,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum AdjacentTaggedSchema {
    Idle,
    #[serde(rename = "count")]
    Number(i64),
    Pair(String, bool),
    Named {
        display_name: String,
        #[serde(default)]
        enabled: bool,
    },
    Maybe(Option<String>),
    Nothing(()),
    #[serde(skip)]
    Hidden,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
enum UntaggedOverlappingSchema {
    Small(i32),
    Wide(i64),
    Empty,
    NullValue(()),
    Pair(String, bool),
    Named {
        label: String,
        #[serde(default)]
        count: u32,
    },
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum MixedTaggedSchema {
    Ready,
    Named {
        count: u32,
    },
    #[serde(untagged)]
    TextFallback(String),
    #[serde(untagged)]
    IntegerFallback(i64),
}

fn internal_tagged_schema_fixture() -> InternalTaggedSchema {
    InternalTaggedSchema::Branch {
        node_value: 5,
        children: vec![InternalTaggedSchema::Branch {
            node_value: 9,
            children: vec![InternalTaggedSchema::StandBy],
            transient: false,
        }],
        transient: false,
    }
}

fn assert_enum_schema_roundtrip<T>(schema: &fastmcp_rust::schema::AdmittedSchema, value: T)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let encoded = serde_json::to_value(value).expect("Serde serializes the enum fixture");
    schema
        .validate(&encoded)
        .expect("the generated schema accepts the actual Serde representation");
    let decoded: T = serde_json::from_value(encoded.clone())
        .expect("the actual representation deserializes through Serde");
    assert_eq!(
        serde_json::to_value(decoded).expect("decoded enum serializes"),
        encoded,
        "overlapping untagged variants may change Rust variants but preserve their JSON value"
    );
}

fn assert_enum_schema_rejects<T: serde::de::DeserializeOwned>(
    schema: &fastmcp_rust::schema::AdmittedSchema,
    value: serde_json::Value,
) {
    assert!(
        serde_json::from_value::<T>(value.clone()).is_err(),
        "Serde must reject the planted representation: {value}"
    );
    assert!(
        schema.validate(&value).is_err(),
        "the schema must reject the same representation: {value}"
    );
}

#[test]
fn json_schema_internal_tags_preserve_recursive_fields_defaults_and_closed_objects() {
    let schema = fastmcp_rust::schema::admit_final_schema(InternalTaggedSchema::json_schema())
        .expect("internally tagged recursive schemas admit");
    assert!(schema.schema()["$defs"].is_object());
    assert_enum_schema_roundtrip(&schema, InternalTaggedSchema::StandBy);
    assert_enum_schema_roundtrip(&schema, internal_tagged_schema_fixture());
    let unit_with_extra = json!({"kind": "stand_by", "extra": true});
    schema
        .validate(&unit_with_extra)
        .expect("Serde's internal unit visitor permits extra fields");
    assert_eq!(
        serde_json::from_value::<InternalTaggedSchema>(unit_with_extra).unwrap(),
        InternalTaggedSchema::StandBy
    );
    let defaulted = json!({"kind": "branch-node", "nodeValue": 7});
    schema
        .validate(&defaulted)
        .expect("defaulted children are optional");
    assert_eq!(
        serde_json::from_value::<InternalTaggedSchema>(defaulted).unwrap(),
        InternalTaggedSchema::Branch {
            node_value: 7,
            children: Vec::new(),
            transient: false,
        }
    );

    for invalid in [
        json!({"kind": "branch", "nodeValue": 7}),
        json!({"nodeValue": 7}),
        json!({"kind": "branch-node", "nodeValue": "7"}),
        json!({"kind": "branch-node", "nodeValue": 7, "extra": true}),
        json!({"kind": "hidden"}),
        json!({"kind": "branch-node", "nodeValue": 7, "children": [
            {"kind": "branch-node", "nodeValue": "9"}
        ]}),
    ] {
        assert_enum_schema_rejects::<InternalTaggedSchema>(&schema, invalid);
    }
}

#[test]
fn json_schema_adjacent_tags_preserve_each_payload_form_and_reject_near_neighbors() {
    let schema = fastmcp_rust::schema::admit_final_schema(AdjacentTaggedSchema::json_schema())
        .expect("adjacently tagged schemas admit");
    for value in [
        AdjacentTaggedSchema::Idle,
        AdjacentTaggedSchema::Number(7),
        AdjacentTaggedSchema::Pair("left".to_owned(), true),
        AdjacentTaggedSchema::Named {
            display_name: "ready".to_owned(),
            enabled: true,
        },
        AdjacentTaggedSchema::Maybe(Some("optional".to_owned())),
        AdjacentTaggedSchema::Maybe(None),
        AdjacentTaggedSchema::Nothing(()),
    ] {
        assert_enum_schema_roundtrip(&schema, value);
    }
    let defaulted = json!({"kind": "named", "data": {"displayName": "ready"}});
    schema
        .validate(&defaulted)
        .expect("defaulted named payload field may be omitted");
    assert_eq!(
        serde_json::from_value::<AdjacentTaggedSchema>(defaulted).unwrap(),
        AdjacentTaggedSchema::Named {
            display_name: "ready".to_owned(),
            enabled: false,
        }
    );
    for (accepted, expected) in [
        (
            json!({"kind": "idle", "data": null}),
            AdjacentTaggedSchema::Idle,
        ),
        (json!({"kind": "maybe"}), AdjacentTaggedSchema::Maybe(None)),
    ] {
        assert_eq!(
            serde_json::from_value::<AdjacentTaggedSchema>(accepted.clone()).unwrap(),
            expected
        );
        schema
            .validate(&accepted)
            .expect("explicit unit null and omitted Option content match Serde");
    }
    for edge in [
        json!({"kind": "idle", "data": false}),
        json!({"kind": "nothing"}),
    ] {
        assert_eq!(
            schema.validate(&edge).is_ok(),
            serde_json::from_value::<AdjacentTaggedSchema>(edge.clone()).is_ok(),
            "adjacent content presence must match Serde for {edge}"
        );
    }
    for invalid in [
        json!({"kind": "number", "data": 7}),
        json!({"kind": "count"}),
        json!({"kind": "count", "data": "7"}),
        json!({"kind": "pair", "data": ["left", "true"]}),
        json!({"kind": "pair", "data": ["left", true, 3]}),
        json!({"kind": "named", "data": {"displayName": 7}}),
        json!({"kind": "named", "data": {"displayName": "ready", "extra": 1}}),
        json!({"kind": "count", "data": 7, "extra": 1}),
        json!({"kind": "hidden"}),
    ] {
        assert_enum_schema_rejects::<AdjacentTaggedSchema>(&schema, invalid);
    }
}

#[test]
fn json_schema_untagged_overlapping_integer_and_null_branches_follow_serde() {
    let schema = fastmcp_rust::schema::admit_final_schema(UntaggedOverlappingSchema::json_schema())
        .expect("overlapping untagged alternatives admit");
    assert!(schema.schema()["anyOf"].is_array());
    assert!(schema.schema().get("oneOf").is_none());
    for value in [
        UntaggedOverlappingSchema::Small(7),
        UntaggedOverlappingSchema::Wide(7),
        UntaggedOverlappingSchema::Wide(i64::MAX),
        UntaggedOverlappingSchema::Empty,
        UntaggedOverlappingSchema::NullValue(()),
        UntaggedOverlappingSchema::Pair("left".to_owned(), false),
        UntaggedOverlappingSchema::Named {
            label: "ready".to_owned(),
            count: 2,
        },
    ] {
        assert_enum_schema_roundtrip(&schema, value);
    }
    for invalid in [
        json!(0.5),
        json!(true),
        json!(["left", "false"]),
        json!({"label": 7}),
        json!({"label": "ready", "extra": 1}),
    ] {
        assert_enum_schema_rejects::<UntaggedOverlappingSchema>(&schema, invalid);
    }
    // The interoperable i64 schema omits unsafe bounds; Serde still selects
    // only alternatives whose native Rust ranges can represent this value.
    let outside_rust_range = json!(u64::MAX);
    schema.validate(&outside_rust_range).unwrap();
    assert!(serde_json::from_value::<UntaggedOverlappingSchema>(outside_rust_range).is_err());
}

#[test]
fn json_schema_trailing_untagged_fallbacks_overlap_external_tags_without_exclusion() {
    let schema = fastmcp_rust::schema::admit_final_schema(MixedTaggedSchema::json_schema())
        .expect("tagged alternatives and untagged fallbacks admit together");
    assert!(schema.schema()["anyOf"].is_array());
    for value in [
        MixedTaggedSchema::Ready,
        MixedTaggedSchema::Named { count: 2 },
        MixedTaggedSchema::TextFallback("ready".to_owned()),
        MixedTaggedSchema::TextFallback("future-value".to_owned()),
        MixedTaggedSchema::IntegerFallback(7),
    ] {
        assert_enum_schema_roundtrip(&schema, value);
    }
    for invalid in [
        json!(true),
        json!({"unknown": 7}),
        json!({"named": {"count": "2"}}),
        json!({"named": {"count": 2, "extra": true}}),
        json!({"named": {"count": 2}, "extra": true}),
    ] {
        assert_enum_schema_rejects::<MixedTaggedSchema>(&schema, invalid);
    }
}

static ENUM_REPRESENTATION_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn echo_enum_representations(
    internal: InternalTaggedSchema,
    adjacent: AdjacentTaggedSchema,
) -> String {
    ENUM_REPRESENTATION_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    serde_json::to_string(&(internal, adjacent)).expect("accepted enum values serialize")
}

#[test]
fn json_schema_tagged_enum_inputs_enforce_nested_constraints_before_registered_handler() {
    on_caller_runtime(async {
        let connection = ModernConnection::new();
        let server = Server::new("enum-representation-schema", "1.0.0")
            .tool(EchoEnumRepresentations)
            .try_build()
            .expect("tagged enum input schemas admit through public registration");
        let internal = serde_json::to_value(internal_tagged_schema_fixture()).unwrap();
        let adjacent = serde_json::to_value(AdjacentTaggedSchema::Named {
            display_name: "ready".to_owned(),
            enabled: true,
        })
        .unwrap();
        let valid = json!({"internal": internal, "adjacent": adjacent});
        let before = ENUM_REPRESENTATION_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        let accepted = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "echo_enum_representations",
                valid.clone(),
            )
            .await,
        );
        assert_ne!(accepted["isError"], json!(true));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                accepted["content"][0]["text"].as_str().unwrap(),
            )
            .unwrap(),
            json!([valid["internal"], valid["adjacent"]])
        );
        assert_eq!(
            ENUM_REPRESENTATION_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1
        );

        for (pointer, wrong) in [
            ("/internal/children/0/nodeValue", json!("nine")),
            ("/internal/children/0/kind", json!("unknown")),
            ("/adjacent/data/displayName", json!(false)),
            ("/adjacent/kind", json!("unknown")),
        ] {
            let mut invalid = valid.clone();
            *invalid
                .pointer_mut(pointer)
                .expect("fixture pointer exists") = wrong;
            let rejected = schema_bound_complete(
                schema_bound_wire_call(&server, &connection, "echo_enum_representations", invalid)
                    .await,
            );
            assert_eq!(rejected["isError"], json!(true));
            assert_eq!(
                ENUM_REPRESENTATION_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid nested enum fields must be rejected before handler invocation"
            );
        }
    });
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
enum OptionalUnitChoice {
    First,
    Second,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
enum ConstChoice {
    Allowed,
}

impl ConstChoice {
    fn json_schema() -> serde_json::Value {
        json!({"type": "string", "const": "Allowed"})
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct ConjunctionChoice(ConstChoice);

impl ConjunctionChoice {
    fn json_schema() -> serde_json::Value {
        json!({
            "allOf": [{"type": "string"}, {"enum": ["Allowed"]}],
            "not": {"const": "Denied"}
        })
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum AlreadyNullableChoice {
    Empty(()),
    Choice(ConstChoice),
}

impl AlreadyNullableChoice {
    fn json_schema() -> serde_json::Value {
        json!({"oneOf": [{"type": "null"}, ConstChoice::json_schema()]})
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct DialectChoice(ConstChoice);

impl DialectChoice {
    fn json_schema() -> serde_json::Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "const": "Allowed"
        })
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct OptionalDialectChoice(Option<DialectChoice>);

#[test]
fn json_schema_optional_newtype_keeps_custom_root_dialect_admissible() {
    let schema = fastmcp_rust::schema::admit_final_schema(OptionalDialectChoice::json_schema())
        .expect("the optional newtype retains a valid document-root dialect");
    for value in [
        OptionalDialectChoice(None),
        OptionalDialectChoice(Some(DialectChoice(ConstChoice::Allowed))),
    ] {
        let encoded = serde_json::to_value(&value).unwrap();
        schema
            .validate(&encoded)
            .expect("nullable dialect preserves accepted values");
        assert_eq!(
            serde_json::from_value::<OptionalDialectChoice>(encoded).unwrap(),
            value
        );
    }
    assert!(schema.validate(&json!("Denied")).is_err());
    assert!(serde_json::from_value::<OptionalDialectChoice>(json!("Denied")).is_err());
    assert_eq!(
        schema.schema()["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct IdentifiedChoice(ConstChoice);

impl IdentifiedChoice {
    fn json_schema() -> serde_json::Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://schemas.example.test/nullable-choice",
            "$defs": {"choice": ConstChoice::json_schema()},
            "$ref": "#/$defs/choice"
        })
    }
}

#[derive(JsonSchema)]
struct DescribedIdentifiedSchema {
    /// The annotation must not change the handwritten resource's scope.
    choice: IdentifiedChoice,
}

struct UnscopedManualSchema;

impl UnscopedManualSchema {
    fn json_schema() -> serde_json::Value {
        json!({
            "$defs": {"type_1": {"type": "boolean"}},
            "$ref": "#/$defs/type_1"
        })
    }
}

#[derive(JsonSchema)]
struct DescribedUnscopedSchema {
    recursive: RecursiveSchemaNode,
    /// Adding a description must not bypass handwritten reference admission.
    manual: UnscopedManualSchema,
}

#[test]
fn json_schema_custom_provider_annotations_preserve_resource_boundaries() {
    let schema = fastmcp_rust::schema::admit_final_schema(
        DescribedIdentifiedSchema::try_json_schema()
            .expect("a described handwritten resource keeps its own identity"),
    )
    .unwrap();
    schema.validate(&json!({"choice": "Allowed"})).unwrap();
    assert!(schema.validate(&json!({"choice": "Denied"})).is_err());
    assert_eq!(
        DescribedUnscopedSchema::try_json_schema(),
        Err(fastmcp_rust::schema::SchemaGenerationError::ReferenceResourceBoundary),
        "a described manual local ref cannot capture the generated recursive definition"
    );
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct OptionalIdentifiedChoice {
    choice: Option<IdentifiedChoice>,
}

#[test]
fn json_schema_optional_identified_resource_keeps_its_reference_scope() {
    let schema = fastmcp_rust::schema::admit_final_schema(OptionalIdentifiedChoice::json_schema())
        .expect("an explicitly identified custom resource remains admissible when nullable");
    for encoded in [
        json!({}),
        json!({"choice": null}),
        json!({"choice": "Allowed"}),
    ] {
        schema
            .validate(&encoded)
            .expect("the resource-local ref resolves within its original id");
        serde_json::from_value::<OptionalIdentifiedChoice>(encoded).unwrap();
    }
    assert!(schema.validate(&json!({"choice": "Denied"})).is_err());
    assert!(
        serde_json::from_value::<OptionalIdentifiedChoice>(json!({"choice": "Denied"})).is_err()
    );
    assert_eq!(
        schema.schema()["properties"]["choice"]["anyOf"][0],
        IdentifiedChoice::json_schema()
    );
}

#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct OptionalSchemaArguments {
    unit: Option<OptionalUnitChoice>,
    mixed: Option<WireEnum>,
    constant: Option<ConstChoice>,
    conjunction: Option<ConjunctionChoice>,
    already_nullable: Option<AlreadyNullableChoice>,
}

fn optional_schema_argument_pairs() -> [(serde_json::Value, serde_json::Value); 7] {
    [
        (json!({"unit": "First"}), json!({"unit": "Unknown"})),
        (json!({"mixed": "Idle"}), json!({"mixed": "Unknown"})),
        (
            json!({"mixed": {"Pair": ["work", 3]}}),
            json!({"mixed": {"Pair": ["work"]}}),
        ),
        (
            json!({"constant": "Allowed"}),
            json!({"constant": "Denied"}),
        ),
        (
            json!({"conjunction": "Allowed"}),
            json!({"conjunction": "Denied"}),
        ),
        (
            json!({"already_nullable": "Allowed"}),
            json!({"already_nullable": "Denied"}),
        ),
        (
            json!({"already_nullable": null}),
            json!({"already_nullable": []}),
        ),
    ]
}

#[test]
fn json_schema_optional_custom_types_accept_null_and_actual_serde_payloads() {
    let schema = fastmcp_rust::schema::admit_final_schema(OptionalSchemaArguments::json_schema())
        .expect("nullable custom schemas pass final-dialect admission");
    for value in [
        OptionalSchemaArguments::default(),
        OptionalSchemaArguments {
            unit: Some(OptionalUnitChoice::First),
            mixed: Some(WireEnum::Pair("work".to_owned(), 3)),
            constant: Some(ConstChoice::Allowed),
            conjunction: Some(ConjunctionChoice(ConstChoice::Allowed)),
            already_nullable: Some(AlreadyNullableChoice::Choice(ConstChoice::Allowed)),
        },
        OptionalSchemaArguments {
            unit: Some(OptionalUnitChoice::Second),
            mixed: Some(WireEnum::Idle),
            ..OptionalSchemaArguments::default()
        },
    ] {
        let encoded = serde_json::to_value(&value).unwrap();
        schema
            .validate(&encoded)
            .expect("Some and None preserve their Serde wire form");
        assert_eq!(
            serde_json::from_value::<OptionalSchemaArguments>(encoded).unwrap(),
            value
        );
    }
    schema
        .validate(&json!({}))
        .expect("all optional fields may be absent");
    assert_eq!(
        serde_json::from_value::<OptionalSchemaArguments>(json!({})).unwrap(),
        OptionalSchemaArguments::default()
    );
    // The inner oneOf already matches null. Adding null must use anyOf so the
    // two matching nullable branches cannot cancel each other out.
    assert_eq!(
        serde_json::from_value::<AlreadyNullableChoice>(json!(null)).unwrap(),
        AlreadyNullableChoice::Empty(())
    );
    schema.validate(&json!({"already_nullable": null})).unwrap();
}

#[test]
fn json_schema_optional_custom_types_preserve_non_null_constraints() {
    let schema = fastmcp_rust::schema::admit_final_schema(OptionalSchemaArguments::json_schema())
        .expect("optional argument schema is admitted");
    for (valid, invalid) in optional_schema_argument_pairs() {
        schema
            .validate(&valid)
            .expect("the matched valid control is admitted");
        serde_json::from_value::<OptionalSchemaArguments>(valid).unwrap();
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(
            serde_json::from_value::<OptionalSchemaArguments>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

static OPTIONAL_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn describe_optional_schema(
    unit: Option<OptionalUnitChoice>,
    mixed: Option<WireEnum>,
    constant: Option<ConstChoice>,
    conjunction: Option<ConjunctionChoice>,
    already_nullable: Option<AlreadyNullableChoice>,
) -> McpResult<String> {
    OPTIONAL_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    serde_json::to_string(&OptionalSchemaArguments {
        unit,
        mixed,
        constant,
        conjunction,
        already_nullable,
    })
    .map_err(McpError::from)
}

#[test]
fn json_schema_optional_custom_types_reach_registered_modern_tool() {
    on_caller_runtime(async {
        let server = Server::new("optional-schema", "1.0.0")
            .tool(DescribeOptionalSchema)
            .build();
        let connection = ModernConnection::new();
        let request = |arguments| {
            JsonRpcRequest::new(
                "tools/call",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "describe_optional_schema",
                    "arguments": arguments,
                })),
                64_i64,
            )
        };
        for arguments in [
            json!({}),
            json!({"unit": null, "mixed": null, "constant": null, "conjunction": null,
            "already_nullable": null}),
            json!({"unit": "First", "mixed": {"Pair": ["work", 3]}, "constant": "Allowed",
            "conjunction": "Allowed", "already_nullable": "Allowed"}),
        ] {
            let expected: OptionalSchemaArguments =
                serde_json::from_value(arguments.clone()).unwrap();
            let before = OPTIONAL_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(arguments))
                .await
                .expect("the registered optional tool returns a response");
            assert!(response.error.is_none(), "{:?}", response.error);
            let result = response
                .result
                .expect("tool returned its actual decoded arguments");
            assert_eq!(result["resultType"], "complete");
            assert_ne!(result["isError"], json!(true));
            let actual: OptionalSchemaArguments = serde_json::from_str(
                result["content"][0]["text"]
                    .as_str()
                    .expect("serialized handler arguments"),
            )
            .unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                OPTIONAL_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1
            );
        }
        for (valid, invalid) in optional_schema_argument_pairs() {
            let positive = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(valid))
                .await
                .expect("the matched optional argument reaches the tool");
            assert!(positive.error.is_none());
            let result = positive
                .result
                .expect("the matched positive returns application content");
            assert_eq!(result["resultType"], "complete");
            assert_ne!(result["isError"], json!(true));
            let before = OPTIONAL_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(invalid))
                .await
                .expect("invalid optional values receive a protocol response");
            assert!(
                response.error.is_some()
                    || response
                        .result
                        .as_ref()
                        .is_some_and(|result| result["isError"] == json!(true))
            );
            assert_eq!(
                OPTIONAL_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before,
                "invalid non-null values must not reach application code"
            );
        }
    });
}

#[derive(Debug, Default, PartialEq)]
struct SerdeSchemaLocalState;

/// A bounded scalar with application-local state outside its wire value.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(transparent)]
struct TransparentNamedSchema {
    value: u8,
    #[serde(skip)]
    local: SerdeSchemaLocalState,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(transparent)]
struct TransparentTupleSchema(
    #[serde(skip)] SerdeSchemaLocalState,
    char,
    std::marker::PhantomData<SerdeSchemaLocalState>,
);

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(transparent)]
struct TransparentDefaultedSchema {
    #[serde(default, skip_serializing)]
    local: SerdeSchemaLocalState,
    value: u16,
}

#[test]
fn json_schema_transparent_structs_match_scalar_wire_values_and_skip_markers() {
    let named = fastmcp_rust::schema::admit_final_schema(TransparentNamedSchema::json_schema())
        .expect("a named transparent wrapper advertises its scalar payload");
    assert_eq!(named.schema()["type"], "integer");
    assert_eq!(named.schema()["minimum"], 0);
    assert_eq!(named.schema()["maximum"], 255);
    assert_eq!(
        named.schema()["description"],
        "A bounded scalar with application-local state outside its wire value."
    );
    for value in [json!(0), json!(7), json!(255)] {
        named.validate(&value).unwrap();
        let decoded: TransparentNamedSchema = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.local, SerdeSchemaLocalState);
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }
    for value in [
        json!(-1),
        json!(256),
        json!(7.5),
        json!({"value": 7}),
        json!(null),
    ] {
        assert!(named.validate(&value).is_err(), "{value}");
        assert!(serde_json::from_value::<TransparentNamedSchema>(value).is_err());
    }

    let tuple = fastmcp_rust::schema::admit_final_schema(TransparentTupleSchema::json_schema())
        .expect("skipped local state and PhantomData do not need schema providers");
    for value in [json!("A"), json!("🦀")] {
        tuple.validate(&value).unwrap();
        let decoded: TransparentTupleSchema = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }
    for value in [json!(""), json!("AB"), json!(["A"]), json!(null)] {
        assert!(tuple.validate(&value).is_err(), "{value}");
        assert!(serde_json::from_value::<TransparentTupleSchema>(value).is_err());
    }

    let defaulted =
        fastmcp_rust::schema::admit_final_schema(TransparentDefaultedSchema::json_schema())
            .expect("an auxiliary default and serialization skip select the same payload");
    for value in [json!(0), json!(65535)] {
        defaulted.validate(&value).unwrap();
        let decoded: TransparentDefaultedSchema = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.local, SerdeSchemaLocalState);
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }
    assert!(defaulted.validate(&json!(65536)).is_err());
    assert!(serde_json::from_value::<TransparentDefaultedSchema>(json!(65536)).is_err());
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(transparent)]
struct TransparentConstrainedSchema {
    value: ConstChoice,
}

#[test]
fn json_schema_transparent_struct_preserves_handwritten_payload_constraints() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(TransparentConstrainedSchema::json_schema())
            .expect("a transparent wrapper keeps the complete handwritten payload schema");
    let value = json!("Allowed");
    schema.validate(&value).unwrap();
    let decoded: TransparentConstrainedSchema = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    for invalid in [json!("Denied"), json!({"value": "Allowed"}), json!(null)] {
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<TransparentConstrainedSchema>(invalid).is_err());
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(transparent)]
struct TransparentRecursiveSchema {
    payload: TransparentRecursivePayload,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct TransparentRecursivePayload {
    level: u8,
    child: Option<Box<TransparentRecursiveSchema>>,
}

#[test]
fn json_schema_transparent_recursive_struct_preserves_local_references_and_closed_payload() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(TransparentRecursiveSchema::json_schema())
            .expect("transparent recursion shares the document's bounded definition context");
    assert!(schema.schema()["$defs"].is_object());
    let valid = json!({"level": 3, "child": {"level": 4}});
    schema.validate(&valid).unwrap();
    let decoded: TransparentRecursiveSchema = serde_json::from_value(valid.clone()).unwrap();
    schema
        .validate(&serde_json::to_value(decoded).unwrap())
        .unwrap();
    for (pointer, replacement) in [
        ("/child/level", json!(256)),
        ("/child", json!({"level": 4, "unknown": true})),
        ("/child", json!("invalid")),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<TransparentRecursiveSchema>(invalid).is_err());
    }
    assert!(schema.validate(&json!({"payload": valid})).is_err());
}

static TRANSPARENT_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn transparent_schema_error(_kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    Some(json!(0))
}

#[tool(output_schema = TransparentNamedSchema, error_mapper = transparent_schema_error)]
async fn echo_transparent_schema(
    ctx: &McpContext,
    value: TransparentNamedSchema,
) -> McpResult<TransparentNamedSchema> {
    ctx.checkpoint()?;
    TRANSPARENT_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(value)
}

#[test]
fn json_schema_transparent_tool_input_and_output_reach_registered_modern_dispatch() {
    on_caller_runtime(async {
        let server = Server::new("transparent-schema", "1.0.0")
            .tool(EchoTransparentSchema)
            .try_build()
            .expect("transparent input, scalar output, and mapped errors share the real schema");
        let connection = ModernConnection::new();
        for invalid in [
            json!(-1),
            json!(256),
            json!(7.5),
            json!({"value": 7}),
            json!(null),
        ] {
            let before = TRANSPARENT_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let accepted = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_transparent_schema",
                    json!({"value": 7}),
                )
                .await,
            );
            assert_schema_bound_success(&accepted, &json!(7));
            assert_eq!(
                TRANSPARENT_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1
            );
            let rejected = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_transparent_schema",
                    json!({"value": invalid}),
                )
                .await,
            );
            assert_eq!(rejected["isError"], true);
            assert_eq!(rejected["structuredContent"], 0);
            assert_eq!(
                TRANSPARENT_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid neighboring wire values cannot invoke the application handler"
            );
        }
    });
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct FlattenedSchemaFields {
    /// The user-visible name retained by every flattened envelope.
    user_name: String,
    #[serde(default)]
    retry_count: u8,
    optional_count: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedSchemaEnvelope {
    request_id: String,
    #[serde(flatten)]
    fields: FlattenedSchemaFields,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedSchemaLayer {
    version: u8,
    #[serde(flatten)]
    fields: FlattenedSchemaFields,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct NestedFlattenedSchemaEnvelope {
    tenant: String,
    #[serde(flatten)]
    layer: FlattenedSchemaLayer,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedSchemaNode {
    depth: u8,
    next: Option<Box<Self>>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct RepeatedFlattenedSchemaEnvelope {
    sample: FlattenedSchemaNode,
    #[serde(flatten)]
    current: FlattenedSchemaNode,
}

fn assert_flatten_round_trip<T>(
    schema: &fastmcp_rust::schema::AdmittedSchema,
    value: serde_json::Value,
) where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    schema
        .validate(&value)
        .expect("the flattened wire value validates");
    let decoded: T = serde_json::from_value(value).expect("Serde admits the same flattened value");
    let serialized = serde_json::to_value(&decoded).expect("the flattened value serializes");
    schema
        .validate(&serialized)
        .expect("Serde output validates against the same schema");
    assert_eq!(serde_json::from_value::<T>(serialized).unwrap(), decoded);
}

#[test]
fn json_schema_flattened_names_defaults_and_optional_fields_follow_serde() {
    let generated = FlattenedSchemaEnvelope::try_json_schema()
        .expect("named object composition generates a complete schema");
    assert_eq!(generated, FlattenedSchemaEnvelope::json_schema());
    assert_eq!(generated["required"], json!(["request_id", "userName"]));
    assert!(generated["properties"].get("fields").is_none());
    assert!(
        generated["properties"]["userName"]["description"]
            .as_str()
            .unwrap()
            .contains("user-visible name")
    );
    let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
    for valid in [
        json!({"request_id":"one", "userName":"Ada"}),
        json!({"request_id":"two", "userName":"Grace", "retryCount":7, "optionalCount":null}),
        json!({"request_id":"three", "userName":"Lin", "optionalCount":65_535}),
    ] {
        assert_flatten_round_trip::<FlattenedSchemaEnvelope>(&schema, valid);
    }
    for invalid in [
        json!({"request_id":"one"}),
        json!({"request_id":"one", "user_name":"Ada"}),
        json!({"request_id":"one", "userName":false}),
        json!({"request_id":"one", "userName":"Ada", "retryCount":256}),
        json!({"request_id":"one", "userName":"Ada", "optionalCount":65_536}),
        json!({"request_id":"one", "fields":{"userName":"Ada"}}),
    ] {
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<FlattenedSchemaEnvelope>(invalid).is_err());
    }
}

#[test]
fn json_schema_nested_flattening_retains_each_required_field() {
    let schema = fastmcp_rust::schema::admit_final_schema(
        NestedFlattenedSchemaEnvelope::try_json_schema().unwrap(),
    )
    .unwrap();
    let valid = json!({"tenant":"team", "version":2, "userName":"Ada"});
    assert_flatten_round_trip::<NestedFlattenedSchemaEnvelope>(&schema, valid.clone());
    for field in ["tenant", "version", "userName"] {
        let mut invalid = valid.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(schema.validate(&invalid).is_err(), "missing {field}");
        assert!(serde_json::from_value::<NestedFlattenedSchemaEnvelope>(invalid).is_err());
    }
    let mut invalid = valid;
    invalid["version"] = json!(256);
    assert!(schema.validate(&invalid).is_err());
    assert!(serde_json::from_value::<NestedFlattenedSchemaEnvelope>(invalid).is_err());
}

#[test]
fn json_schema_flattening_reuses_completed_bodies_without_losing_recursive_references() {
    let generated = RepeatedFlattenedSchemaEnvelope::try_json_schema().unwrap();
    assert!(
        generated["$defs"].is_object(),
        "recursive children retain local definitions"
    );
    let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
    let valid = json!({
        "sample":{"depth":1,"next":{"depth":2}},
        "depth":3,"next":{"depth":4,"next":{"depth":5}},
    });
    assert_flatten_round_trip::<RepeatedFlattenedSchemaEnvelope>(&schema, valid.clone());
    for pointer in ["/sample/next/depth", "/next/next/depth"] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).unwrap() = json!(256);
        assert!(schema.validate(&invalid).is_err(), "{pointer}");
        assert!(serde_json::from_value::<RepeatedFlattenedSchemaEnvelope>(invalid).is_err());
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedTypedMapEnvelope {
    request_id: String,
    #[serde(flatten)]
    fields: FlattenedSchemaFields,
    #[serde(flatten)]
    extensions: BTreeMap<String, RecursiveSchemaNode>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedHashMapEnvelope {
    #[serde(flatten)]
    extensions: HashMap<String, Option<FlattenedSchemaNode>>,
    // Ordinary fields are claimed before flattened maps even when declared later.
    label: String,
}

fn flattened_typed_map_payload() -> serde_json::Value {
    json!({
        "request_id":"typed-map", "userName":"Ada", "retryCount":2,
        "x-tree":{"value":1,"children":[{"value":2,"children":[]}]},
    })
}

#[test]
fn json_schema_flattened_typed_maps_validate_only_unclaimed_members() {
    let schema = fastmcp_rust::schema::admit_final_schema(
        FlattenedTypedMapEnvelope::try_json_schema().unwrap(),
    )
    .unwrap();
    // Strings and integers are valid named fields even though every catch-all
    // value must be a closed recursive object. An allOf of whole-map schemas
    // would incorrectly reject this real Serde representation.
    let valid = flattened_typed_map_payload();
    assert_flatten_round_trip::<FlattenedTypedMapEnvelope>(&schema, valid.clone());
    assert_flatten_round_trip::<FlattenedTypedMapEnvelope>(
        &schema,
        json!({"request_id":"empty-map", "userName":"Grace"}),
    );
    for replacement in [
        json!(false),
        json!({"value":"one","children":[]}),
        json!({"value":1,"children":[{"value":2,"children":[],"extra":true}]}),
    ] {
        let mut invalid = valid.clone();
        invalid["x-tree"] = replacement;
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<FlattenedTypedMapEnvelope>(invalid).is_err());
    }

    let hash_schema = fastmcp_rust::schema::admit_final_schema(
        FlattenedHashMapEnvelope::try_json_schema().unwrap(),
    )
    .unwrap();
    let hash_value = json!({"label":"index", "absent":null, "node":{"depth":3,"next":{"depth":4}}});
    assert_flatten_round_trip::<FlattenedHashMapEnvelope>(&hash_schema, hash_value.clone());
    let mut invalid = hash_value;
    invalid["node"]["next"]["depth"] = json!(256);
    assert!(hash_schema.validate(&invalid).is_err());
    assert!(serde_json::from_value::<FlattenedHashMapEnvelope>(invalid).is_err());
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedResourceFields {
    choice: IdentifiedChoice,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct FlattenedResourceEnvelope {
    label: String,
    #[serde(flatten)]
    fields: FlattenedResourceFields,
}

#[test]
fn json_schema_flatten_preserves_nested_handwritten_resource_scope() {
    let generated = FlattenedResourceEnvelope::try_json_schema()
        .expect("moving an ordinary property preserves its identified schema resource");
    assert_eq!(
        generated["properties"]["choice"]["$id"],
        "https://schemas.example.test/nullable-choice"
    );
    assert_eq!(generated["properties"]["choice"]["$ref"], "#/$defs/choice");
    let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
    assert_flatten_round_trip::<FlattenedResourceEnvelope>(
        &schema,
        json!({"label":"scoped", "choice":"Allowed"}),
    );
    let invalid = json!({"label":"scoped", "choice":"Denied"});
    assert!(schema.validate(&invalid).is_err());
    assert!(serde_json::from_value::<FlattenedResourceEnvelope>(invalid).is_err());
}

#[derive(JsonSchema)]
struct ConflictingFlattenedSchema {
    #[serde(rename = "userName")]
    own_name: String,
    #[serde(flatten)]
    fields: FlattenedSchemaFields,
}

#[derive(JsonSchema)]
struct RepeatedConflictingFlattenedSchema {
    #[serde(flatten)]
    first: FlattenedSchemaFields,
    #[serde(flatten)]
    second: FlattenedSchemaFields,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ClosedFlattenedSchemaFields {
    count: u8,
}

#[derive(JsonSchema)]
struct ClosedFlattenedSchemaEnvelope {
    #[serde(flatten)]
    fields: ClosedFlattenedSchemaFields,
}

#[derive(JsonSchema)]
struct RecursiveFlattenedSchema {
    #[serde(flatten)]
    next: Box<Self>,
}

#[derive(JsonSchema)]
struct NestedMapFlattenedSchema {
    #[serde(flatten)]
    fields: FlattenedHashMapEnvelope,
}

#[derive(JsonSchema)]
struct MapAfterNestedFlattenedSchema {
    #[serde(flatten)]
    fields: NestedFlattenedSchemaEnvelope,
    #[serde(flatten)]
    extras: BTreeMap<String, bool>,
}

#[test]
fn json_schema_flatten_refuses_ambiguous_or_unbounded_composition_without_partial_output() {
    for (result, reason) in [
        (
            ConflictingFlattenedSchema::try_json_schema(),
            "property names must be distinct",
        ),
        (
            RepeatedConflictingFlattenedSchema::try_json_schema(),
            "property names must be distinct",
        ),
        (
            ClosedFlattenedSchemaEnvelope::try_json_schema(),
            "deny_unknown_fields",
        ),
        (
            RecursiveFlattenedSchema::try_json_schema(),
            "recursive flatten expansion",
        ),
        (
            NestedMapFlattenedSchema::try_json_schema(),
            "nested catch-all maps",
        ),
        (
            MapAfterNestedFlattenedSchema::try_json_schema(),
            "catch-all map after a nested flattened object",
        ),
    ] {
        let error = result.expect_err("unsupported flattening must not publish a weaker schema");
        assert!(error.to_string().contains(reason), "{error}");
    }
    let mut generator = fastmcp_rust::schema::SchemaGenerator::with_limits(
        fastmcp_rust::schema::SchemaGenerationLimits {
            max_types: 1,
            ..fastmcp_rust::schema::SchemaGenerationLimits::default()
        },
    );
    let root = generator.subschema_for::<FlattenedSchemaEnvelope>();
    assert!(matches!(
        generator.finish(root),
        Err(fastmcp_rust::schema::SchemaGenerationError::TypeLimit)
    ));
    assert!(
        FlattenedSchemaEnvelope::try_json_schema().is_ok(),
        "a refused context cannot poison a later generation"
    );
}

static FLATTENED_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn flattened_schema_error(_kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    Some(json!({"request_id":"error", "userName":"unavailable"}))
}

#[tool(output_schema = FlattenedTypedMapEnvelope, error_mapper = flattened_schema_error)]
async fn echo_flattened_schema(
    ctx: &McpContext,
    value: FlattenedTypedMapEnvelope,
) -> McpResult<FlattenedTypedMapEnvelope> {
    ctx.checkpoint()?;
    FLATTENED_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(value)
}

#[test]
fn json_schema_flattened_input_and_output_reach_registered_modern_dispatch() {
    on_caller_runtime(async {
        let server = Server::new("flattened-schema", "1.0.0")
            .tool(EchoFlattenedSchema)
            .try_build()
            .expect("flattened input, typed map output, and mapped errors all admit");
        let connection = ModernConnection::new();
        let valid = flattened_typed_map_payload();
        let expected = serde_json::to_value(
            serde_json::from_value::<FlattenedTypedMapEnvelope>(valid.clone()).unwrap(),
        )
        .unwrap();
        let before = FLATTENED_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        let accepted = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "echo_flattened_schema",
                json!({"value":valid.clone()}),
            )
            .await,
        );
        assert_schema_bound_success(&accepted, &expected);
        for (field, wrong) in [
            ("userName", json!(false)),
            ("retryCount", json!(256)),
            ("x-tree", json!("not a tree")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = wrong;
            let rejected = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_flattened_schema",
                    json!({"value":invalid}),
                )
                .await,
            );
            assert_eq!(rejected["isError"], true);
            assert_eq!(
                rejected["structuredContent"],
                json!({"request_id":"error", "userName":"unavailable"})
            );
        }
        assert_eq!(
            FLATTENED_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
            "invalid flattened fields cannot enter the registered handler",
        );
    });
}

mod internally_tagged_newtypes {
    use super::*;
    use fastmcp_rust::schema::{
        JsonSchemaType, SchemaGenerationError, SchemaGenerationLimits, SchemaGenerator,
    };

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(rename_all = "camelCase")]
    struct CommandFields {
        /// Required payload metadata remains beside the discriminator.
        request_id: String,
        #[serde(default)]
        attempt_count: u8,
        optional_limit: Option<u16>,
    }

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Command {
        Start(CommandFields),
        #[serde(rename = "resume-job")]
        Resume(Box<CommandFields>),
        Counters(BTreeMap<String, u8>),
        Labels(BTreeMap<String, String>),
        Finished,
    }

    type TextKey = ::std::string::String;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct AliasedFlattenedKeys {
        #[serde(flatten)]
        values: HashMap<TextKey, bool>,
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind")]
    enum GenericMapKeys<String: Ord + 'static> {
        Generic(BTreeMap<String, bool>),
        Qualified(HashMap<::std::string::String, bool>),
        Aliased(BTreeMap<TextKey, bool>),
    }

    mod numeric_keys {
        pub type String = u32;
    }

    #[derive(serde::Deserialize, JsonSchema)]
    struct ShadowedFlattenedKeys {
        #[serde(flatten)]
        _values: BTreeMap<numeric_keys::String, bool>,
    }

    #[test]
    fn json_schema_map_keys_follow_rust_type_identity_for_flatten_and_internal_tags() {
        let flattened = fastmcp_rust::schema::admit_final_schema(
            AliasedFlattenedKeys::try_json_schema().unwrap(),
        )
        .unwrap();
        assert_round_trip::<AliasedFlattenedKeys>(&flattened, json!({"abc":true}));

        let tagged = fastmcp_rust::schema::admit_final_schema(
            GenericMapKeys::<TextKey>::try_json_schema().unwrap(),
        )
        .unwrap();
        for variant in ["Generic", "Qualified", "Aliased"] {
            assert_round_trip::<GenericMapKeys<TextKey>>(
                &tagged,
                json!({"kind":variant,"abc":true}),
            );
        }

        for error in [
            GenericMapKeys::<u32>::try_json_schema().unwrap_err(),
            ShadowedFlattenedKeys::try_json_schema().unwrap_err(),
        ] {
            assert!(error.to_string().contains("require String keys"), "{error}");
        }
        assert!(
            serde_json::from_value::<GenericMapKeys<u32>>(json!({"kind":"Generic","abc":true}))
                .is_err()
        );
        assert!(serde_json::from_value::<ShadowedFlattenedKeys>(json!({"abc":true})).is_err());
    }

    fn assert_round_trip<T>(schema: &fastmcp_rust::schema::AdmittedSchema, value: serde_json::Value)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        schema
            .validate(&value)
            .expect("the tagged payload validates");
        let decoded: T =
            serde_json::from_value(value).expect("Serde accepts the same tagged payload");
        let serialized = serde_json::to_value(&decoded).unwrap();
        schema
            .validate(&serialized)
            .expect("serialized output obeys the generated schema");
        assert_eq!(serde_json::from_value::<T>(serialized).unwrap(), decoded);
    }

    #[test]
    fn json_schema_internal_newtypes_preserve_payload_names_defaults_and_variant_tags() {
        let generated = Command::try_json_schema().unwrap();
        assert_eq!(generated, Command::json_schema());
        let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
        for valid in [
            json!({"kind":"start", "requestId":"a"}),
            json!({"kind":"resume-job", "requestId":"b", "attemptCount":255, "optionalLimit":65535}),
            json!({"kind":"start", "requestId":"c", "optionalLimit":null, "ignored":true}),
            json!({"kind":"finished"}),
        ] {
            assert_round_trip::<Command>(&schema, valid);
        }
        for invalid in [
            json!({"requestId":"a"}),
            json!({"kind":"start"}),
            json!({"kind":"resume", "requestId":"b"}),
            json!({"kind":1, "requestId":"a"}),
            json!({"kind":"start", "requestId":1}),
            json!({"kind":"start", "requestId":"a", "attemptCount":256}),
            json!({"kind":"start", "requestId":"a", "optionalLimit":"none"}),
            json!({"Start":{"requestId":"a"}}),
        ] {
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(serde_json::from_value::<Command>(invalid).is_err());
        }
        // Reusing one payload for two variants must not add either variant's
        // discriminator to the shared cached definition.
        let payload = schema.schema()["$defs"]
            .as_object()
            .unwrap()
            .values()
            .find(|body| body["properties"].get("requestId").is_some())
            .unwrap();
        assert!(payload["properties"].get("kind").is_none());
        assert!(payload["properties"]["requestId"]["description"].is_string());
    }

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct RecursiveFields {
        depth: u8,
        next: Option<Box<RecursiveCommand>>,
    }

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum RecursiveCommand {
        Node(Box<RecursiveFields>),
        End,
    }

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct GenericFields<T: JsonSchemaType> {
        payload: T,
    }

    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind")]
    enum GenericCommand<T: JsonSchemaType> {
        Value(GenericFields<T>),
    }

    #[test]
    fn json_schema_internal_newtypes_preserve_recursive_and_generic_property_references() {
        let schema =
            fastmcp_rust::schema::admit_final_schema(RecursiveCommand::try_json_schema().unwrap())
                .unwrap();
        assert!(schema.schema()["$defs"].is_object());
        let valid = json!({"kind":"node", "depth":1, "next":{"kind":"node", "depth":2, "next":{"kind":"end"}}});
        assert_round_trip::<RecursiveCommand>(&schema, valid.clone());
        for (path, value) in [
            ("/next/depth", json!(256)),
            ("/next/kind", json!("unknown")),
            ("/next/next", json!({"kind":"node"})),
        ] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(serde_json::from_value::<RecursiveCommand>(invalid).is_err());
        }
        let generic = fastmcp_rust::schema::admit_final_schema(
            GenericCommand::<RecursiveCommand>::try_json_schema().unwrap(),
        )
        .unwrap();
        assert_round_trip::<GenericCommand<RecursiveCommand>>(
            &generic,
            json!({"kind":"Value", "payload":valid}),
        );
        let invalid = json!({"kind":"Value", "payload":{"kind":"node", "depth":"bad"}});
        assert!(generic.validate(&invalid).is_err());
        assert!(serde_json::from_value::<GenericCommand<RecursiveCommand>>(invalid).is_err());
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind")]
    enum NestedObjectCommand {
        Flattened(NestedFlattenedSchemaEnvelope),
        Resource(FlattenedResourceFields),
    }

    #[test]
    fn json_schema_internal_newtypes_keep_nested_flattening_and_property_resource_scopes() {
        let schema = fastmcp_rust::schema::admit_final_schema(
            NestedObjectCommand::try_json_schema().unwrap(),
        )
        .unwrap();
        assert_round_trip::<NestedObjectCommand>(
            &schema,
            json!({
                "kind":"Flattened", "tenant":"t", "version":1, "userName":"Alice",
            }),
        );
        let resource = json!({"kind":"Resource", "choice":"Allowed"});
        assert_round_trip::<NestedObjectCommand>(&schema, resource.clone());
        let mut invalid = resource;
        invalid["choice"] = json!("not-a-choice");
        assert!(schema.validate(&invalid).is_err());
        assert!(serde_json::from_value::<NestedObjectCommand>(invalid).is_err());
    }

    #[derive(JsonSchema)]
    struct ConflictingFields {
        #[serde(rename = "kind")]
        discriminator: String,
    }

    #[derive(JsonSchema)]
    #[serde(tag = "kind")]
    enum ConflictingCommand {
        Value(ConflictingFields),
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind")]
    enum CommandData {
        Strict(ClosedFlattenedSchemaFields),
        Extensions(FlattenedTypedMapEnvelope),
        Values(HashMap<String, Option<RecursiveSchemaNode>>),
    }

    #[test]
    fn json_schema_internal_newtype_extra_keys_obey_the_original_payload_policy() {
        let schema =
            fastmcp_rust::schema::admit_final_schema(CommandData::try_json_schema().unwrap())
                .unwrap();
        let mut extensions = flattened_typed_map_payload();
        extensions["kind"] = json!("Extensions");
        for valid in [
            json!({"kind":"Strict", "count":255}),
            extensions.clone(),
            json!({"kind":"Values"}),
            json!({"kind":"Values", "x":null, "y":{"value":1,"children":[]}}),
        ] {
            assert_round_trip::<CommandData>(&schema, valid);
        }
        extensions["unclaimed"] = json!({"value":"bad","children":[]});
        for invalid in [
            json!({"kind":"Strict", "count":1, "other":true}),
            json!({"kind":"Strict"}),
            json!({"kind":"Strict", "count":256}),
            extensions,
            json!({"kind":"Values", "x":{"value":0,"children":[{}]}}),
            json!({"kind":"Values", "x":false}),
            json!({"x":null}),
        ] {
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(serde_json::from_value::<CommandData>(invalid).is_err());
        }
    }

    #[test]
    fn json_schema_internal_newtypes_refuse_collisions_and_budget_exhaustion() {
        let error = ConflictingCommand::try_json_schema()
            .expect_err("a payload field cannot overwrite the discriminator");
        assert!(
            error
                .to_string()
                .contains("conflicts with the serde tag key"),
            "{error}"
        );
        for (limits, expected) in [
            (
                SchemaGenerationLimits {
                    max_types: 1,
                    ..SchemaGenerationLimits::default()
                },
                SchemaGenerationError::TypeLimit,
            ),
            (
                SchemaGenerationLimits {
                    max_bytes: 0,
                    ..SchemaGenerationLimits::default()
                },
                SchemaGenerationError::ByteLimit,
            ),
        ] {
            let mut generator = SchemaGenerator::with_limits(limits);
            let root = generator.subschema_for::<RecursiveCommand>();
            assert_eq!(generator.finish(root).unwrap_err(), expected);
        }
        assert!(
            RecursiveCommand::try_json_schema().is_ok(),
            "failed generations cannot poison later callers"
        );
    }

    static COMMAND_TOOL_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    fn command_error(_kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
        Some(json!({"kind":"finished"}))
    }

    #[tool(output_schema = Command, error_mapper = command_error)]
    async fn echo_internal_newtype(ctx: &McpContext, value: Command) -> McpResult<Command> {
        ctx.checkpoint()?;
        COMMAND_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(value)
    }

    #[tool(output_schema = Command, error_mapper = command_error)]
    async fn command_labels(ctx: &McpContext, collide: bool) -> McpResult<Command> {
        ctx.checkpoint()?;
        let name = if collide { "kind" } else { "label" };
        Ok(Command::Labels(BTreeMap::from([(
            name.to_owned(),
            "finished".to_owned(),
        )])))
    }

    #[test]
    fn tagged_tool_output_refuses_a_map_member_that_would_change_its_variant() {
        on_caller_runtime(async {
            let server = Server::new("tagged-map-output", "1.0")
                .tool(CommandLabels)
                .try_build()
                .unwrap();
            let connection = ModernConnection::new();
            let valid = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "command_labels",
                    json!({"collide": false}),
                )
                .await,
            );
            assert_schema_bound_success(&valid, &json!({"kind":"labels", "label":"finished"}));
            let refused = schema_bound_wire_call(
                &server,
                &connection,
                "command_labels",
                json!({"collide": true}),
            )
            .await;
            assert!(
                refused.result.is_none(),
                "a different valid variant must never be published"
            );
            assert_eq!(refused.error.unwrap().code.as_i32(), Some(-32603));
        });
    }

    #[test]
    fn json_schema_internal_newtype_input_and_output_reach_registered_modern_dispatch() {
        on_caller_runtime(async {
            let server = Server::new("internal-newtype-schema", "1.0.0")
                .tool(EchoInternalNewtype)
                .try_build()
                .unwrap();
            let connection = ModernConnection::new();
            let valid = json!({"kind":"resume-job", "requestId":"job-1", "attemptCount":2});
            let expected =
                serde_json::to_value(serde_json::from_value::<Command>(valid.clone()).unwrap())
                    .unwrap();
            let before = COMMAND_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_internal_newtype",
                    json!({"value":valid.clone()}),
                )
                .await,
            );
            assert_schema_bound_success(&result, &expected);
            let counters = json!({"kind":"counters", "accepted":255});
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_internal_newtype",
                    json!({"value":counters.clone()}),
                )
                .await,
            );
            assert_schema_bound_success(&result, &counters);
            for (base, property, value) in [
                (&valid, "kind", json!("unknown")),
                (&valid, "requestId", json!(false)),
                (&valid, "attemptCount", json!(256)),
                (&counters, "accepted", json!(256)),
            ] {
                let mut invalid = (*base).clone();
                invalid[property] = value;
                let result = schema_bound_complete(
                    schema_bound_wire_call(
                        &server,
                        &connection,
                        "echo_internal_newtype",
                        json!({"value":invalid}),
                    )
                    .await,
                );
                assert_eq!(result["isError"], true);
                assert_eq!(result["structuredContent"], json!({"kind":"finished"}));
                assert_eq!(
                    COMMAND_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                    before + 2,
                    "invalid tagged payloads must not invoke the application handler"
                );
            }
        });
    }
}

mod generic_builtin_schemas {
    use super::*;
    use fastmcp_rust::schema::{JsonSchemaType, admit_final_schema};

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct Envelope<T: JsonSchemaType> {
        value: T,
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct Node<T: JsonSchemaType> {
        value: T,
        children: Vec<Self>,
    }

    type Request = Envelope<BTreeMap<String, Vec<Node<Option<u8>>>>>;

    fn valid_request() -> serde_json::Value {
        json!({
            "value": {
                "root": [{
                    "value": 255,
                    "children": [{"value": null, "children": []}],
                }],
                "empty": [],
            },
        })
    }

    fn invalid_requests() -> Vec<serde_json::Value> {
        [
            ("/value", json!([])),
            ("/value/root", json!({})),
            ("/value/root/0/value", json!(256)),
            ("/value/root/0/children/0/value", json!("bad")),
        ]
        .into_iter()
        .map(|(path, replacement)| {
            let mut invalid = valid_request();
            *invalid.pointer_mut(path).expect("the fixture path exists") = replacement;
            invalid
        })
        .collect()
    }

    #[test]
    fn json_schema_generic_builtin_payloads_preserve_scalar_and_recursive_constraints() {
        let text = admit_final_schema(Envelope::<String>::try_json_schema().unwrap()).unwrap();
        text.validate(&json!({"value": "text"})).unwrap();
        assert!(text.validate(&json!({"value": 0})).is_err());

        let integer = admit_final_schema(Envelope::<u64>::try_json_schema().unwrap()).unwrap();
        let endpoint = json!({"value": u64::MAX});
        integer.validate(&endpoint).unwrap();
        assert!(serde_json::from_value::<Envelope<u64>>(endpoint).is_ok());
        let negative = json!({"value": -1});
        assert!(integer.validate(&negative).is_err());
        assert!(serde_json::from_value::<Envelope<u64>>(negative).is_err());
        // Wide native maxima are omitted from the interoperable schema, but
        // instantiating a generic payload must retain Serde's native range.
        let above = json!({"value": u128::from(u64::MAX) + 1});
        integer.validate(&above).unwrap();
        assert!(serde_json::from_value::<Envelope<u64>>(above).is_err());

        let schema = admit_final_schema(Request::try_json_schema().unwrap()).unwrap();
        assert!(schema.schema()["$defs"].is_object());
        let valid = valid_request();
        schema.validate(&valid).unwrap();
        let decoded: Request = serde_json::from_value(valid).unwrap();
        schema
            .validate(&serde_json::to_value(decoded).unwrap())
            .unwrap();
        for invalid in invalid_requests() {
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(serde_json::from_value::<Request>(invalid).is_err());
        }
    }

    #[test]
    fn json_schema_generic_builtin_integers_match_concrete_interoperable_schemas() {
        let concrete = NativeIntegerSchemas::json_schema();
        macro_rules! check {
            ($ty:ty, $field:literal) => {{
                let generic = Envelope::<$ty>::try_json_schema().unwrap();
                assert_eq!(
                    generic["properties"]["value"],
                    concrete["properties"][$field]
                );
                assert!(has_safe_integer_bounds(&generic));
                assert_eq!(round_trip_binary64_numbers(&generic), generic);
            }};
        }
        check!(i8, "i8_value");
        check!(i16, "i16_value");
        check!(i32, "i32_value");
        check!(i64, "i64_value");
        check!(i128, "i128_value");
        check!(isize, "isize_value");
        check!(u8, "u8_value");
        check!(u16, "u16_value");
        check!(u32, "u32_value");
        check!(u64, "u64_value");
        check!(u128, "u128_value");
        check!(usize, "usize_value");
    }

    static TOOL_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    #[tool]
    fn echo_generic_builtin_schema(value: Request) -> McpResult<String> {
        TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        serde_json::to_string(&value).map_err(McpError::from)
    }

    #[test]
    fn json_schema_generic_builtin_inputs_reach_registered_modern_dispatch() {
        on_caller_runtime(async {
            let server = Server::new("generic-builtin-schema", "1.0.0")
                .tool(EchoGenericBuiltinSchema)
                .try_build()
                .expect("generic collection and recursive input schemas admit");
            let connection = ModernConnection::new();
            let valid = valid_request();
            let expected: Request = serde_json::from_value(valid.clone()).unwrap();
            let before = TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_generic_builtin_schema",
                    json!({"value": valid}),
                )
                .await,
            );
            assert_ne!(result["isError"], json!(true));
            let actual: Request =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1
            );

            for invalid in invalid_requests() {
                let response = schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_generic_builtin_schema",
                    json!({"value": invalid}),
                )
                .await;
                assert!(
                    response.error.is_some()
                        || response
                            .result
                            .as_ref()
                            .is_some_and(|result| result["isError"] == json!(true))
                );
                assert_eq!(
                    TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                    before + 1,
                    "invalid generic payloads cannot enter the registered handler",
                );
            }
        });
    }
}

mod missing_value_schema_presence {
    use super::*;
    use fastmcp_rust::schema::{
        AdmittedSchema, JsonSchemaType, SchemaGenerationError, SchemaGenerationLimits,
        SchemaGenerator, admit_final_schema,
    };

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct Envelope<T: JsonSchemaType> {
        value: T,
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(transparent)]
    struct Transparent<T: JsonSchemaType>(T);

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct Newtype(Option<u8>);

    type MaybeCount = Option<u8>;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct AliasFields {
        alias: MaybeCount,
        boxed: Box<MaybeCount>,
        transparent: Transparent<MaybeCount>,
        manual: Option<ConstChoice>,
    }

    fn schema_for<T: JsonSchemaType>() -> AdmittedSchema {
        let mut generator = SchemaGenerator::new();
        let root = generator.subschema_for::<T>();
        admit_final_schema(generator.finish(root).unwrap()).unwrap()
    }

    fn assert_wire_case<T>(valid: serde_json::Value, invalid: serde_json::Value)
    where
        T: JsonSchemaType + serde::Serialize + serde::de::DeserializeOwned,
    {
        let schema = schema_for::<T>();
        schema.validate(&valid).unwrap();
        let decoded: T = serde_json::from_value(valid).unwrap();
        schema
            .validate(&serde_json::to_value(decoded).unwrap())
            .unwrap();
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<T>(invalid).is_err());
    }

    #[test]
    fn json_schema_missing_generic_alias_and_transparent_fields_match_serde() {
        assert_wire_case::<Envelope<MaybeCount>>(json!({}), json!({"value": 256}));
        assert_wire_case::<Envelope<Box<MaybeCount>>>(json!({}), json!({"value": 256}));
        assert_wire_case::<Envelope<std::borrow::Cow<'static, MaybeCount>>>(
            json!({}),
            json!({"value": 256}),
        );
        assert_wire_case::<Envelope<Transparent<MaybeCount>>>(json!({}), json!({"value": 256}));
        assert_eq!(schema_for::<AliasFields>().schema()["required"], json!([]));
        for (name, invalid) in [
            ("alias", json!(256)),
            ("boxed", json!(256)),
            ("transparent", json!(256)),
            ("manual", json!("Denied")),
        ] {
            let mut wrong = json!({});
            wrong[name] = invalid;
            assert_wire_case::<AliasFields>(json!({}), wrong);
        }
        assert_wire_case::<AliasFields>(
            json!({"alias": 255, "boxed": null, "transparent": 0, "manual": "Allowed"}),
            json!({"alias": null, "boxed": 256}),
        );

        // These pointer schemas do not require enabling Serde's optional rc
        // feature merely to describe their wire representation.
        for schema in [
            schema_for::<Envelope<std::rc::Rc<MaybeCount>>>(),
            schema_for::<Envelope<std::sync::Arc<MaybeCount>>>(),
        ] {
            schema.validate(&json!({})).unwrap();
            schema.validate(&json!({"value": null})).unwrap();
            assert!(schema.validate(&json!({"value": 256})).is_err());
        }
    }

    mod named_like_pointer {
        use super::*;

        #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
        pub struct Box<T: JsonSchemaType>(pub T);
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct CustomBoxField {
        value: named_like_pointer::Box<MaybeCount>,
    }

    #[test]
    fn json_schema_custom_pointer_names_do_not_make_fields_optional() {
        assert_wire_case::<Envelope<named_like_pointer::Box<MaybeCount>>>(
            json!({"value": null}),
            json!({}),
        );
        assert_wire_case::<CustomBoxField>(json!({"value": 255}), json!({}));
        assert_wire_case::<CustomBoxField>(json!({"value": null}), json!({"value": 256}));
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(transparent)]
    struct BorrowedOptional(Option<u8>);

    // Deliberately neither Clone nor JsonSchemaType: custom ToOwned may
    // deserialize a required ordinary newtype even when the borrowed form
    // accepts a missing field.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct RequiredOwned(BorrowedOptional);

    impl std::borrow::ToOwned for BorrowedOptional {
        type Owned = RequiredOwned;

        fn to_owned(&self) -> Self::Owned {
            RequiredOwned(BorrowedOptional(self.0))
        }
    }

    impl std::borrow::Borrow<BorrowedOptional> for RequiredOwned {
        fn borrow(&self) -> &BorrowedOptional {
            &self.0
        }
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct ConcreteCow {
        value: std::borrow::Cow<'static, BorrowedOptional>,
    }

    #[test]
    fn json_schema_cow_missing_fields_follow_the_owned_wire_type() {
        assert_wire_case::<Envelope<std::borrow::Cow<'static, BorrowedOptional>>>(
            json!({"value": null}),
            json!({}),
        );
        assert_wire_case::<ConcreteCow>(json!({"value": 255}), json!({}));
        assert_wire_case::<ConcreteCow>(json!({"value": null}), json!({"value": 256}));
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    struct TraitNull;

    impl JsonSchemaType for TraitNull {
        fn schema_body(_context: &mut SchemaGenerator) -> serde_json::Value {
            json!({"type": "null"})
        }
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    struct InherentNull;

    impl InherentNull {
        fn json_schema() -> serde_json::Value {
            json!({"type": "null"})
        }
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct InherentNullField {
        value: InherentNull,
    }

    #[test]
    fn json_schema_null_admission_never_substitutes_for_missing_value_semantics() {
        assert_wire_case::<Envelope<u8>>(json!({"value": 0}), json!({}));
        assert_wire_case::<Envelope<serde_json::Value>>(json!({"value": null}), json!({}));
        assert_wire_case::<Envelope<()>>(json!({"value": null}), json!({}));
        assert_wire_case::<Envelope<Newtype>>(json!({"value": null}), json!({}));
        assert_wire_case::<Envelope<TraitNull>>(json!({"value": null}), json!({}));
        assert_wire_case::<InherentNullField>(json!({"value": null}), json!({}));
        assert_eq!(
            schema_for::<InherentNullField>().schema()["required"],
            json!(["value"]),
        );
    }

    fn optional_count_schema() -> serde_json::Value {
        json!({"type": ["integer", "null"], "minimum": 0, "maximum": 255})
    }

    fn decode_count<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<MaybeCount, D::Error> {
        serde::Deserialize::deserialize(deserializer)
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct CustomDeserializer {
        #[serde(deserialize_with = "decode_count")]
        #[json_schema(schema = optional_count_schema())]
        value: MaybeCount,
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct DefaultedCustomDeserializer {
        #[serde(default, deserialize_with = "decode_count")]
        #[json_schema(schema = optional_count_schema())]
        value: MaybeCount,
    }

    #[derive(Default, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(default)]
    struct ContainerDefaultedCustomDeserializer {
        #[serde(deserialize_with = "decode_count")]
        #[json_schema(schema = optional_count_schema())]
        value: MaybeCount,
    }

    #[derive(serde::Serialize, serde::Deserialize, JsonSchema)]
    struct SerializeOnly {
        #[serde(serialize_with = "serde::Serialize::serialize")]
        #[json_schema(schema = optional_count_schema())]
        value: MaybeCount,
    }

    #[test]
    fn json_schema_missing_aliases_preserve_converter_and_default_precedence() {
        assert_wire_case::<CustomDeserializer>(json!({"value": null}), json!({}));
        assert_wire_case::<CustomDeserializer>(json!({"value": 255}), json!({"value": 256}));
        assert_wire_case::<DefaultedCustomDeserializer>(json!({}), json!({"value": 256}));
        assert_wire_case::<ContainerDefaultedCustomDeserializer>(json!({}), json!({"value": 256}));
        assert_wire_case::<SerializeOnly>(json!({}), json!({"value": 256}));
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(tag = "kind", content = "payload")]
    enum Adjacent<T: JsonSchemaType> {
        Value(T),
        Unit,
    }

    #[test]
    fn json_schema_adjacent_content_uses_actual_generic_payload_presence() {
        assert_wire_case::<Adjacent<MaybeCount>>(
            json!({"kind": "Value"}),
            json!({"kind": "Value", "payload": 256}),
        );
        assert_wire_case::<Adjacent<Box<MaybeCount>>>(
            json!({"kind": "Value"}),
            json!({"kind": "Value", "payload": 256}),
        );
        assert_wire_case::<Adjacent<Transparent<MaybeCount>>>(
            json!({"kind": "Value"}),
            json!({"kind": "Value", "payload": 256}),
        );
        assert_wire_case::<Adjacent<u8>>(
            json!({"kind": "Value", "payload": 0}),
            json!({"kind": "Value"}),
        );
        assert_wire_case::<Adjacent<serde_json::Value>>(
            json!({"kind": "Value", "payload": null}),
            json!({"kind": "Value"}),
        );
        assert_wire_case::<Adjacent<Newtype>>(
            json!({"kind": "Value", "payload": null}),
            json!({"kind": "Value"}),
        );
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    enum Choice {
        Allowed,
    }

    // Intentionally tests `JsonSchema` derive expansion on nested `Option<Option<T>>`.
    #[allow(clippy::option_option)]
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct ShadowedNames<String: JsonSchemaType, Value: JsonSchemaType, Vec: JsonSchemaType> {
        first: Option<String>,
        repeated: Option<String>,
        other: Option<Value>,
        nested: Option<Option<Vec>>,
    }

    #[test]
    fn json_schema_nullable_shadowed_generics_keep_enum_and_reference_constraints() {
        type Subject = ShadowedNames<Choice, Choice, Choice>;
        assert!(schema_for::<Subject>().schema()["$defs"].is_object());
        let valid = json!({"first": null, "repeated": null, "other": null, "nested": null});
        for field in ["first", "repeated", "other", "nested"] {
            let mut invalid = valid.clone();
            invalid[field] = json!("Denied");
            assert_wire_case::<Subject>(valid.clone(), invalid);
        }
        assert_wire_case::<Subject>(
            json!({"first": "Allowed", "repeated": "Allowed", "other": "Allowed", "nested": "Allowed"}),
            json!({"repeated": 0}),
        );
        assert_wire_case::<Subject>(json!({}), json!({"nested": false}));
    }

    #[derive(JsonSchema)]
    #[serde(transparent)]
    struct RecursiveTransparent(Box<Self>);

    #[test]
    fn json_schema_missing_value_wrapper_analysis_obeys_generation_depth_limit() {
        let mut generator = SchemaGenerator::new();
        assert!(!generator.accepts_missing_for::<RecursiveTransparent>());
        assert_eq!(
            generator.finish(json!({})).unwrap_err(),
            SchemaGenerationError::DepthLimit,
        );

        let mut limited = SchemaGenerator::with_limits(SchemaGenerationLimits {
            max_depth: 2,
            ..SchemaGenerationLimits::default()
        });
        assert!(!limited.accepts_missing_for::<Box<Box<MaybeCount>>>());
        assert_eq!(
            limited.finish(json!({})).unwrap_err(),
            SchemaGenerationError::DepthLimit,
        );

        let mut fresh = SchemaGenerator::new();
        assert!(fresh.accepts_missing_for::<MaybeCount>());
        fresh.finish(json!({})).unwrap();
    }

    type Request = Envelope<MaybeCount>;
    static TOOL_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    #[tool]
    fn echo_missing_generic(request: Request) -> McpResult<String> {
        TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        serde_json::to_string(&request).map_err(McpError::from)
    }

    #[test]
    fn json_schema_missing_generic_fields_reach_registered_modern_tool() {
        on_caller_runtime(async {
            let server = Server::new("missing-generic-field", "1.0.0")
                .tool(EchoMissingGeneric)
                .try_build()
                .unwrap();
            let connection = ModernConnection::new();
            let before = TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_missing_generic",
                    json!({"request": {}}),
                )
                .await,
            );
            assert_ne!(result["isError"], json!(true));
            let actual: serde_json::Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(actual, json!({"value": null}));
            assert_eq!(
                TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
            );
            for invalid in [
                json!({"request": {"value": 256}}),
                json!({"request": {"value": "bad"}}),
                json!({}),
            ] {
                let response =
                    schema_bound_wire_call(&server, &connection, "echo_missing_generic", invalid)
                        .await;
                assert!(
                    response.error.is_some()
                        || response
                            .result
                            .as_ref()
                            .is_some_and(|result| result["isError"] == json!(true)),
                );
                assert_eq!(
                    TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                    before + 1,
                    "invalid inputs must not enter the application handler",
                );
            }
        });
    }
}

mod alias_schema_providers {
    use super::*;
    use fastmcp_rust::schema::{JsonSchemaType, SchemaGenerator, admit_final_schema};

    type Count = u8;
    type Bytes = Vec<u8>;
    type Children = Vec<AliasNode>;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct AliasNode {
        value: u8,
        children: Children,
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TraitOnlyNode {
        value: u8,
        children: Vec<Self>,
    }

    impl JsonSchemaType for TraitOnlyNode {
        fn schema_body(context: &mut SchemaGenerator) -> serde_json::Value {
            json!({
                "type": "object",
                "properties": {
                    "value": context.subschema_for::<u8>(),
                    "children": context.subschema_for::<Vec<Self>>(),
                },
                "required": ["value", "children"],
                "additionalProperties": false,
            })
        }
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct InherentOnly(bool);

    impl InherentOnly {
        fn json_schema() -> serde_json::Value {
            json!({"type": "boolean"})
        }
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct BothProviders(u8);

    impl BothProviders {
        fn json_schema() -> serde_json::Value {
            panic!("context-aware dispatch must not invoke the inherent fallback")
        }
    }

    impl JsonSchemaType for BothProviders {
        fn schema_body(context: &mut SchemaGenerator) -> serde_json::Value {
            context.subschema_for::<u8>()
        }
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct Arguments {
        count: Count,
        bytes: Bytes,
        node: TraitOnlyNode,
        alias_tree: AliasNode,
        manual: InherentOnly,
        both: BothProviders,
    }

    fn valid_arguments() -> serde_json::Value {
        json!({
            "count": 255,
            "bytes": [0, 255],
            "node": {"value": 1, "children": [{"value": 2, "children": []}]},
            "alias_tree": {"value": 3, "children": [{"value": 4, "children": []}]},
            "manual": true,
            "both": 255,
        })
    }

    fn invalid_arguments() -> Vec<serde_json::Value> {
        [
            ("/count", json!(256)),
            ("/bytes/1", json!(256)),
            ("/node/children/0/value", json!(false)),
            ("/alias_tree/children/0/value", json!(256)),
            ("/manual", json!(1)),
            ("/both", json!(256)),
        ]
        .into_iter()
        .map(|(path, wrong)| {
            let mut invalid = valid_arguments();
            *invalid.pointer_mut(path).unwrap() = wrong;
            invalid
        })
        .collect()
    }

    #[test]
    fn json_schema_alias_and_trait_only_fields_preserve_recursive_constraints() {
        let schema = admit_final_schema(Arguments::try_json_schema().unwrap()).unwrap();
        assert!(schema.schema()["$defs"].is_object());
        let valid = valid_arguments();
        schema.validate(&valid).unwrap();
        let decoded: Arguments = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), valid);
        for invalid in invalid_arguments() {
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(serde_json::from_value::<Arguments>(invalid).is_err());
        }
    }

    static TOOL_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    #[tool]
    fn echo_alias_schema_providers(
        count: Count,
        bytes: Bytes,
        node: TraitOnlyNode,
        alias_tree: AliasNode,
        manual: InherentOnly,
        both: BothProviders,
    ) -> McpResult<String> {
        TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        serde_json::to_string(&Arguments {
            count,
            bytes,
            node,
            alias_tree,
            manual,
            both,
        })
        .map_err(McpError::from)
    }

    #[test]
    fn tool_alias_and_trait_only_arguments_reject_invalid_values_before_handler_entry() {
        let handler = EchoAliasSchemaProviders;
        let schema = admit_final_schema(handler.definition().input_schema).unwrap();
        assert!(schema.schema()["$defs"].is_object());
        let context = test_ctx();
        let valid = valid_arguments();
        schema.validate(&valid).unwrap();
        let before = TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        let content = handler.call(&context, valid.clone()).unwrap();
        let actual: serde_json::Value = serde_json::from_str(expect_text(&content[0])).unwrap();
        assert_eq!(actual, valid);
        assert_eq!(
            TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1
        );

        for invalid in invalid_arguments() {
            assert!(schema.validate(&invalid).is_err(), "{invalid}");
            assert!(handler.call(&context, invalid).is_err());
            assert_eq!(
                TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid alias or trait-only payloads cannot invoke the handler",
            );
        }
    }
}

// Qualified domain names are never evidence of a standard Rust wire shape.
mod qualified_schema_types {
    use super::*;
    use fastmcp_rust::schema::{JsonSchemaType, admit_final_schema};
    use std::sync::atomic::{AtomicUsize, Ordering};

    mod domain {
        use fastmcp_rust::JsonSchema;

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
        pub enum String {
            Allowed,
        }

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Value {
            pub count: u8,
            pub next: ::std::option::Option<::std::boxed::Box<Self>>,
        }

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Vec<T: fastmcp_rust::schema::JsonSchemaType> {
            pub item: T,
        }

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Option<T: fastmcp_rust::schema::JsonSchemaType> {
            pub item: T,
        }

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
        pub struct Box {
            pub code: u8,
        }

        // Inherent-only providers also remain usable inside standard containers.
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        pub struct HashMap(pub bool);

        impl HashMap {
            pub fn json_schema() -> serde_json::Value {
                serde_json::json!({"type": "boolean"})
            }
        }
    }

    trait Payload {
        type Value: JsonSchemaType;
    }
    struct Associated;
    impl Payload for Associated {
        type Value = domain::Value;
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct Arguments {
        choice: domain::String,
        recursive: domain::Value,
        vector: domain::Vec<u8>,
        required: domain::Option<u8>,
        nullable: ::std::prelude::rust_2024::Option<domain::String>,
        nullable_value: ::core::prelude::v1::Option<domain::Value>,
        manual: domain::HashMap,
        manual_items: ::std::prelude::v1::Vec<domain::HashMap>,
        associated: <Associated as Payload>::Value,
    }

    fn valid_arguments() -> serde_json::Value {
        json!({
            "choice": "Allowed",
            "recursive": {"count": 1, "next": {"count": 2, "next": null}},
            "vector": {"item": 255},
            "required": {"item": 7},
            "nullable": null,
            "nullable_value": null,
            "manual": true,
            "manual_items": [true, false],
            "associated": {"count": 3, "next": null},
        })
    }

    #[test]
    fn qualified_builtin_names_keep_actual_schema_presence_and_recursive_constraints() {
        let schema = admit_final_schema(Arguments::try_json_schema().unwrap()).unwrap();
        let valid = valid_arguments();
        schema.validate(&valid).unwrap();
        let decoded: Arguments = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), valid);

        let mut present = valid.clone();
        present["nullable"] = json!("Allowed");
        present["nullable_value"] = json!({"count": 255, "next": null});
        schema.validate(&present).unwrap();
        serde_json::from_value::<Arguments>(present).unwrap();

        let mut omitted = valid.clone();
        omitted.as_object_mut().unwrap().remove("nullable");
        omitted.as_object_mut().unwrap().remove("nullable_value");
        schema.validate(&omitted).unwrap();
        serde_json::from_value::<Arguments>(omitted).unwrap();

        // A 1-element JSON array is rejected by the object schema of `domain::Vec<u8>`,
        // even though Serde's derived struct `Deserialize` accepts a 1-element sequence
        // positionally.
        let mut single_element_array = valid.clone();
        *single_element_array.pointer_mut("/vector").unwrap() = json!([255]);
        assert!(
            schema.validate(&single_element_array).is_err(),
            "/vector single-element array: {single_element_array}"
        );

        for (path, wrong) in [
            ("/choice", json!("Denied")),
            ("/recursive/next/count", json!(256)),
            ("/vector", json!([255, 1])),
            ("/vector/item", json!(256)),
            ("/required", json!(7)),
            ("/nullable", json!("Denied")),
            ("/nullable_value", json!("not an object")),
            ("/manual", json!({})),
            ("/manual_items/0", json!(1)),
            ("/associated/count", json!(256)),
        ] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(path).unwrap() = wrong;
            assert!(schema.validate(&invalid).is_err(), "{path}: {invalid}");
            assert!(
                serde_json::from_value::<Arguments>(invalid).is_err(),
                "{path}"
            );
        }
        let mut missing = valid;
        missing.as_object_mut().unwrap().remove("required");
        assert!(schema.validate(&missing).is_err());
        assert!(serde_json::from_value::<Arguments>(missing).is_err());
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
    struct Flattened {
        name: ::std::string::String,
        #[serde(flatten)]
        fields: domain::Box,
    }

    #[test]
    fn qualified_container_named_objects_use_their_actual_flattened_fields() {
        let schema = admit_final_schema(Flattened::try_json_schema().unwrap()).unwrap();
        let valid = json!({"name": "request", "code": 255});
        schema.validate(&valid).unwrap();
        let decoded: Flattened = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), valid);
        for invalid in [
            json!({"name": "request"}),
            json!({"name": "request", "code": 256}),
        ] {
            assert!(schema.validate(&invalid).is_err());
            assert!(serde_json::from_value::<Flattened>(invalid).is_err());
        }
    }

    static TOOL_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[tool]
    fn echo_qualified_schema_types(
        choice: domain::String,
        required: domain::Option<u8>,
        manual: ::std::vec::Vec<domain::HashMap>,
        nullable: ::std::prelude::rust_2024::Option<domain::String>,
    ) -> McpResult<::std::string::String> {
        TOOL_CALLS.fetch_add(1, Ordering::SeqCst);
        serde_json::to_string(&json!({
            "choice": choice,
            "required": required,
            "manual": manual,
            "nullable": nullable,
        }))
        .map_err(McpError::from)
    }

    #[test]
    fn qualified_option_tool_parameters_remain_required_on_public_dispatch() {
        let handler = EchoQualifiedSchemaTypes;
        let schema = admit_final_schema(handler.definition().input_schema).unwrap();
        let valid = json!({
            "choice": "Allowed", "required": {"item": 255},
            "manual": [true, false], "nullable": null,
        });
        schema.validate(&valid).unwrap();
        let before = TOOL_CALLS.load(Ordering::SeqCst);
        let mut without_optional = valid.clone();
        without_optional.as_object_mut().unwrap().remove("nullable");
        schema.validate(&without_optional).unwrap();
        let result = handler.call(&test_ctx(), without_optional).unwrap();
        let actual: serde_json::Value = serde_json::from_str(expect_text(&result[0])).unwrap();
        assert_eq!(actual, valid);

        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("required");
        let mut wrong_choice = valid.clone();
        wrong_choice["choice"] = json!("Denied");
        let mut wrong_option = valid.clone();
        wrong_option["required"] = json!(255);
        for invalid in [missing, wrong_choice, wrong_option] {
            assert!(schema.validate(&invalid).is_err());
            assert!(handler.call(&test_ctx(), invalid).is_err());
            assert_eq!(TOOL_CALLS.load(Ordering::SeqCst), before + 1);
        }

        on_caller_runtime(async {
            let connection = ModernConnection::new();
            let server = Server::new("qualified-schema-types", "1.0")
                .tool(EchoQualifiedSchemaTypes)
                .try_build()
                .expect("the real domain schema registers");
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_qualified_schema_types",
                    valid.clone(),
                )
                .await,
            );
            let actual: serde_json::Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(actual, valid);
            let mut invalid = valid;
            invalid.as_object_mut().unwrap().remove("required");
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_qualified_schema_types",
                    invalid,
                )
                .await,
            );
            assert_eq!(result["isError"], true);
        });
        assert_eq!(TOOL_CALLS.load(Ordering::SeqCst), before + 2);
    }
}

fn serde_schema_default_retry_limit() -> u32 {
    3
}

#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SerdeWireArguments {
    user_name: String,
    #[serde(rename = "account-id")]
    account_id: u32,
    #[serde(default = "serde_schema_default_retry_limit")]
    retry_limit: u32,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip)]
    local_only: SerdeSchemaLocalState,
    r#type: String,
}

fn serde_schema_valid_arguments() -> serde_json::Value {
    json!({"userName": "Ada", "account-id": 7, "type": "job"})
}

fn serde_schema_argument_pairs() -> Vec<(serde_json::Value, serde_json::Value)> {
    let valid = serde_schema_valid_arguments();
    vec![
        (
            valid.clone(),
            json!({"user_name": "Ada", "account-id": 7, "type": "job"}),
        ),
        (
            valid.clone(),
            json!({"userName": "Ada", "accountId": 7, "type": "job"}),
        ),
        (valid.clone(), json!({"account-id": 7, "type": "job"})),
        (
            valid.clone(),
            json!({"userName": "Ada", "account-id": "seven", "type": "job"}),
        ),
        (
            valid.clone(),
            json!({"userName": "Ada", "account-id": 7, "type": "job", "retryLimit": null}),
        ),
        (
            valid,
            json!({"userName": "Ada", "account-id": 7, "type": "job", "localOnly": {}}),
        ),
    ]
}

#[test]
fn json_schema_serde_names_defaults_and_skips_match_wire_values() {
    let schema = fastmcp_rust::schema::admit_final_schema(SerdeWireArguments::json_schema())
        .expect("Serde field attributes produce an admissible schema");
    for value in [
        serde_schema_valid_arguments(),
        json!({"userName": "Ada", "account-id": 7, "type": "job", "retryLimit": 9,
            "labels": ["urgent"], "displayName": "Ada L."}),
    ] {
        let decoded: SerdeWireArguments = serde_json::from_value(value.clone()).unwrap();
        schema.validate(&value).unwrap();
        let encoded = serde_json::to_value(&decoded).unwrap();
        schema.validate(&encoded).unwrap();
        assert!(encoded.get("localOnly").is_none());
        assert!(encoded.get("local_only").is_none());
    }
    let defaults: SerdeWireArguments =
        serde_json::from_value(serde_schema_valid_arguments()).unwrap();
    assert_eq!(defaults.retry_limit, 3);
    assert!(defaults.labels.is_empty());
    assert_eq!(defaults.local_only, SerdeSchemaLocalState);
    assert_eq!(
        schema.schema()["required"],
        json!(["userName", "account-id", "type"])
    );
    assert_eq!(schema.schema()["additionalProperties"], false);
    assert!(schema.schema()["properties"].get("retryLimit").is_some());
    assert!(schema.schema()["properties"].get("r#type").is_none());
}

#[test]
fn json_schema_serde_names_reject_wrong_fields_and_missing_required() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(SerdeWireArguments::json_schema()).unwrap();
    for (valid, invalid) in serde_schema_argument_pairs() {
        schema.validate(&valid).unwrap();
        serde_json::from_value::<SerdeWireArguments>(valid).unwrap();
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<SerdeWireArguments>(invalid).is_err());
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(default = "serde_schema_container_default", rename_all = "kebab-case")]
struct SerdeDefaultedContainer {
    retry_limit: u32,
    queue_name: String,
}

static SERDE_SCHEMA_DEFAULT_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn serde_schema_container_default() -> SerdeDefaultedContainer {
    SERDE_SCHEMA_DEFAULT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    SerdeDefaultedContainer {
        retry_limit: 5,
        queue_name: "general".to_owned(),
    }
}

#[test]
fn json_schema_serde_container_defaults_do_not_run_during_generation() {
    let before = SERDE_SCHEMA_DEFAULT_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let schema = fastmcp_rust::schema::admit_final_schema(SerdeDefaultedContainer::json_schema())
        .expect("container default only changes omission constraints");
    assert_eq!(
        SERDE_SCHEMA_DEFAULT_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        before
    );
    for value in [
        json!({}),
        json!({"retry-limit": 9}),
        json!({"queue-name": "urgent"}),
    ] {
        schema.validate(&value).unwrap();
        let decoded: SerdeDefaultedContainer = serde_json::from_value(value).unwrap();
        schema
            .validate(&serde_json::to_value(decoded).unwrap())
            .unwrap();
    }
    for value in [json!({"retry-limit": null}), json!({"queue-name": false})] {
        assert!(schema.validate(&value).is_err());
        assert!(serde_json::from_value::<SerdeDefaultedContainer>(value).is_err());
    }
    assert_eq!(schema.schema()["required"], json!([]));
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum SerdeWireEnum {
    HTTP2Ready,
    #[serde(rename = "manual-tag")]
    ManuallyNamed {
        job_count: u32,
        #[serde(default)]
        optional_note: String,
        #[serde(skip)]
        local_only: SerdeSchemaLocalState,
    },
    #[serde(rename_all = "kebab-case")]
    FieldOverride {
        job_count: u32,
        #[serde(rename = "exactName")]
        item_id: String,
    },
    #[serde(skip)]
    Hidden,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all(
    serialize = "SCREAMING-KEBAB-CASE",
    deserialize = "SCREAMING-KEBAB-CASE"
))]
enum SerdeWireUnitEnum {
    HTTP2Ready,
    #[serde(rename(serialize = "ready-now", deserialize = "ready-now"))]
    ReadyNow,
    #[serde(skip)]
    Hidden,
}

#[test]
fn json_schema_serde_enum_names_and_field_rules_match_wire_values() {
    let schema = fastmcp_rust::schema::admit_final_schema(SerdeWireEnum::json_schema()).unwrap();
    for value in [
        json!("h_t_t_p2_ready"),
        json!({"manual-tag": {"jobCount": 2}}),
        json!({"field_override": {"job-count": 2, "exactName": "A"}}),
    ] {
        schema.validate(&value).unwrap();
        let decoded: SerdeWireEnum = serde_json::from_value(value).unwrap();
        schema
            .validate(&serde_json::to_value(decoded).unwrap())
            .unwrap();
    }
    for value in [
        json!("http2_ready"),
        json!("hidden"),
        json!({"manually_named": {"jobCount": 2}}),
        json!({"manual-tag": {"job_count": 2}}),
        json!({"field_override": {"jobCount": 2, "exactName": "A"}}),
        json!({"field_override": {"job-count": 2, "item-id": "A"}}),
        json!({"manual-tag": {"jobCount": 2, "localOnly": {}}}),
    ] {
        assert!(schema.validate(&value).is_err(), "{value}");
        assert!(serde_json::from_value::<SerdeWireEnum>(value).is_err());
    }
    let units = fastmcp_rust::schema::admit_final_schema(SerdeWireUnitEnum::json_schema()).unwrap();
    assert_eq!(
        units.schema()["enum"],
        json!(["H-T-T-P2-READY", "ready-now"])
    );
    for value in [SerdeWireUnitEnum::HTTP2Ready, SerdeWireUnitEnum::ReadyNow] {
        let encoded = serde_json::to_value(&value).unwrap();
        units.validate(&encoded).unwrap();
        assert_eq!(
            serde_json::from_value::<SerdeWireUnitEnum>(encoded).unwrap(),
            value
        );
    }
    assert!(units.validate(&json!("HIDDEN")).is_err());
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct SerdeTupleWire(
    String,
    #[serde(skip)] SerdeSchemaLocalState,
    #[serde(default)] u32,
);

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct SerdeOneRetainedTuple(#[serde(skip)] SerdeSchemaLocalState, String);

#[test]
fn json_schema_serde_tuple_skips_preserve_array_positions() {
    let schema = fastmcp_rust::schema::admit_final_schema(SerdeTupleWire::json_schema()).unwrap();
    for value in [json!(["work"]), json!(["work", 3])] {
        let decoded: SerdeTupleWire = serde_json::from_value(value.clone()).unwrap();
        schema.validate(&value).unwrap();
        schema
            .validate(&serde_json::to_value(decoded).unwrap())
            .unwrap();
    }
    for value in [json!([]), json!(["work", null]), json!(["work", {}, 3])] {
        assert!(schema.validate(&value).is_err());
        assert!(serde_json::from_value::<SerdeTupleWire>(value).is_err());
    }
    let one =
        fastmcp_rust::schema::admit_final_schema(SerdeOneRetainedTuple::json_schema()).unwrap();
    let value = SerdeOneRetainedTuple(SerdeSchemaLocalState, "work".to_owned());
    let encoded = serde_json::to_value(&value).unwrap();
    assert_eq!(encoded, json!(["work"]));
    one.validate(&encoded).unwrap();
    assert_eq!(
        serde_json::from_value::<SerdeOneRetainedTuple>(encoded).unwrap(),
        value
    );
    assert!(one.validate(&json!("work")).is_err());
}

#[derive(serde::Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SerdeSchemaOverride {
    #[serde(rename = "serde-name")]
    #[json_schema(rename = "schema-name")]
    field_name: String,
}

#[test]
fn json_schema_serde_schema_override_precedence_is_explicit() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(SerdeSchemaOverride::json_schema()).unwrap();
    assert_eq!(schema.schema()["required"], json!(["schema-name"]));
    assert!(schema.schema()["properties"].get("schema-name").is_some());
    assert!(schema.schema()["properties"].get("serde-name").is_none());
    let encoded = serde_json::to_value(SerdeSchemaOverride {
        field_name: "work".to_owned(),
    })
    .unwrap();
    assert_eq!(encoded, json!({"serde-name": "work"}));
    assert!(
        schema.validate(&encoded).is_err(),
        "explicit schema override retains responsibility for wire parity"
    );
    schema.validate(&json!({"schema-name": "work"})).unwrap();
}

static SERDE_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn describe_serde_schema(value: SerdeWireArguments) -> McpResult<String> {
    SERDE_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    serde_json::to_string(&value).map_err(McpError::from)
}

#[test]
fn json_schema_serde_names_and_defaults_reach_registered_modern_tool() {
    on_caller_runtime(async {
        let server = Server::new("serde-schema", "1.0.0")
            .tool(DescribeSerdeSchema)
            .build();
        let connection = ModernConnection::new();
        let request = |value| {
            JsonRpcRequest::new(
                "tools/call",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "describe_serde_schema",
                    "arguments": {"value": value},
                })),
                64_i64,
            )
        };
        for (valid, invalid) in serde_schema_argument_pairs() {
            let expected: SerdeWireArguments = serde_json::from_value(valid.clone()).unwrap();
            let before = SERDE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(valid))
                .await
                .unwrap();
            assert!(response.error.is_none(), "{:?}", response.error);
            let result = response.result.unwrap();
            assert_eq!(result["resultType"], "complete");
            assert_ne!(result["isError"], json!(true));
            let actual: SerdeWireArguments =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                SERDE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1
            );
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(invalid))
                .await
                .unwrap();
            assert!(
                response.error.is_some()
                    || response
                        .result
                        .as_ref()
                        .is_some_and(|result| result["isError"] == json!(true))
            );
            assert_eq!(
                SERDE_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid neighboring arguments do not invoke the handler"
            );
        }
    });
}

mod schema_override_fields {
    use fastmcp_rust::{JsonSchema, schema};
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    fn decimal_schema() -> Value {
        json!({"type": "string", "pattern": "^[0-9]+$"})
    }

    fn optional_decimal_schema() -> Value {
        json!({"anyOf": [decimal_schema(), {"type": "null"}]})
    }

    mod decimal {
        pub(super) fn parse<E: serde::de::Error>(text: &str) -> Result<u64, E> {
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(E::custom("expected decimal digits"));
            }
            text.parse().map_err(E::custom)
        }

        pub fn serialize<S: serde::Serializer>(
            value: &u64,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&value.to_string())
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<u64, D::Error> {
            let text = <String as serde::Deserialize>::deserialize(deserializer)?;
            parse(&text)
        }
    }

    mod optional_decimal {
        pub fn serialize<S: serde::Serializer>(
            value: &Option<u64>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(value) => serializer.serialize_some(&value.to_string()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<u64>, D::Error> {
            <Option<String> as serde::Deserialize>::deserialize(deserializer)?
                .map(|text| super::decimal::parse(&text))
                .transpose()
        }
    }

    fn admitted<T: schema::JsonSchemaType>() -> schema::AdmittedSchema {
        let mut generator = schema::SchemaGenerator::new();
        let root = generator.subschema_for::<T>();
        schema::admit_final_schema(generator.finish(root).unwrap()).unwrap()
    }

    fn assert_wire_case<T>(valid: Value, invalid: Value)
    where
        T: schema::JsonSchemaType
            + Serialize
            + serde::de::DeserializeOwned
            + PartialEq
            + std::fmt::Debug,
    {
        let schema = admitted::<T>();
        schema.validate(&valid).unwrap();
        let decoded: T = serde_json::from_value(valid).unwrap();
        let serialized = serde_json::to_value(&decoded).unwrap();
        schema.validate(&serialized).unwrap();
        assert_eq!(serde_json::from_value::<T>(serialized).unwrap(), decoded);
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<T>(invalid).is_err());
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct DecimalRecord {
        /// Exact decimal amount.
        #[serde(rename = "amount", with = "decimal")]
        #[json_schema(rename = "amount", schema = self::decimal_schema())]
        rust_amount: u64,
        enabled: bool,
    }

    #[test]
    fn field_overrides_match_custom_serde_and_keep_native_ranges() {
        let generated = DecimalRecord::try_json_schema().unwrap();
        assert_eq!(generated["properties"]["amount"]["type"], "string");
        assert_eq!(
            generated["properties"]["amount"]["description"],
            "Exact decimal amount."
        );
        assert_eq!(
            generated["properties"]["enabled"],
            json!({"type": "boolean"})
        );
        for amount in [0, u64::MAX] {
            assert_wire_case::<DecimalRecord>(
                json!({"amount": amount.to_string(), "enabled": true}),
                json!({"amount": amount, "enabled": true}),
            );
        }
        assert_wire_case::<DecimalRecord>(
            json!({"amount": "7", "enabled": false}),
            json!({"amount": "+7", "enabled": false}),
        );
        let overflow = json!({"amount": "18446744073709551616", "enabled": true});
        admitted::<DecimalRecord>().validate(&overflow).unwrap();
        assert!(serde_json::from_value::<DecimalRecord>(overflow).is_err());
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct RequiredOptional {
        #[serde(
            serialize_with = "optional_decimal::serialize",
            deserialize_with = "optional_decimal::deserialize"
        )]
        #[json_schema(schema = optional_decimal_schema())]
        amount: Option<u64>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct DefaultOptional {
        #[serde(default, with = "optional_decimal")]
        #[json_schema(schema = optional_decimal_schema())]
        amount: Option<u64>,
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(default)]
    struct ContainerDefaultOptional {
        #[serde(with = "optional_decimal")]
        #[json_schema(schema = optional_decimal_schema())]
        amount: Option<u64>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct SerializeOptional {
        #[serde(serialize_with = "serde::Serialize::serialize")]
        #[json_schema(schema = json!({"type": ["integer", "null"], "minimum": 0}))]
        amount: Option<u64>,
    }

    #[test]
    fn field_overrides_preserve_custom_option_presence_and_defaults() {
        assert_eq!(
            RequiredOptional::json_schema()["required"],
            json!(["amount"])
        );
        assert_wire_case::<RequiredOptional>(json!({"amount": null}), json!({}));
        assert_wire_case::<RequiredOptional>(json!({"amount": "7"}), json!({"amount": 7}));
        assert_wire_case::<DefaultOptional>(json!({}), json!({"amount": 7}));
        assert_wire_case::<ContainerDefaultOptional>(json!({}), json!({"amount": 7}));
        assert_wire_case::<SerializeOptional>(json!({}), json!({"amount": false}));
        assert_wire_case::<SerializeOptional>(json!({"amount": 7}), json!({"amount": "7"}));
        assert_eq!(DefaultOptional::json_schema()["required"], json!([]));
        assert_eq!(
            ContainerDefaultOptional::json_schema()["required"],
            json!([])
        );
        assert_eq!(SerializeOptional::json_schema()["required"], json!([]));
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct DecimalNewtype(
        #[serde(with = "decimal")]
        #[json_schema(schema = decimal_schema())]
        u64,
    );

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct DecimalTuple(
        #[serde(with = "decimal")]
        #[json_schema(schema = decimal_schema())]
        u64,
        bool,
    );

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(transparent)]
    struct TransparentDecimal {
        #[serde(with = "decimal")]
        #[json_schema(schema = decimal_schema())]
        value: u64,
        #[serde(skip)]
        local: (),
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(tag = "kind", content = "payload")]
    enum TaggedDecimal {
        Value(
            #[serde(with = "decimal")]
            #[json_schema(schema = decimal_schema())]
            u64,
        ),
        Pair(
            #[serde(with = "decimal")]
            #[json_schema(schema = decimal_schema())]
            u64,
            bool,
        ),
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(tag = "kind")]
    enum InternalDecimal {
        Value {
            #[serde(with = "decimal")]
            #[json_schema(schema = decimal_schema())]
            value: u64,
        },
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    enum ExternalDecimal {
        Value(
            #[serde(with = "decimal")]
            #[json_schema(schema = decimal_schema())]
            u64,
        ),
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(untagged)]
    enum UntaggedDecimal {
        Value(
            #[serde(with = "decimal")]
            #[json_schema(schema = decimal_schema())]
            u64,
        ),
    }

    #[test]
    fn field_overrides_cover_tuple_transparent_and_tagged_payloads() {
        assert_wire_case::<DecimalNewtype>(json!("7"), json!(7));
        assert_wire_case::<DecimalTuple>(json!(["7", true]), json!([7, true]));
        assert_wire_case::<TransparentDecimal>(json!("7"), json!({"value": "7"}));
        assert_wire_case::<TaggedDecimal>(
            json!({"kind": "Value", "payload": "7"}),
            json!({"kind": "Value", "payload": 7}),
        );
        assert_wire_case::<TaggedDecimal>(
            json!({"kind": "Pair", "payload": ["7", true]}),
            json!({"kind": "Pair", "payload": ["7"]}),
        );
        assert_wire_case::<InternalDecimal>(
            json!({"kind": "Value", "value": "7"}),
            json!({"kind": "Value", "value": 7}),
        );
        assert_wire_case::<ExternalDecimal>(json!({"Value": "7"}), json!({"Value": 7}));
        assert_wire_case::<UntaggedDecimal>(json!("7"), json!(7));
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    #[serde(tag = "kind", content = "payload")]
    enum AdjacentOptional {
        Value(
            #[serde(with = "optional_decimal")]
            #[json_schema(schema = optional_decimal_schema())]
            Option<u64>,
        ),
    }

    #[test]
    fn field_overrides_preserve_adjacent_optional_content_omission() {
        // Serde's missing-content path uses the Option payload itself, not
        // the field converter used when the content member is present.
        assert_wire_case::<AdjacentOptional>(
            json!({"kind": "Value"}),
            json!({"kind": "Value", "payload": 7}),
        );
        assert_wire_case::<AdjacentOptional>(
            json!({"kind": "Value", "payload": "7"}),
            json!({"kind": "Value", "payload": "bad"}),
        );
        assert_eq!(
            serde_json::from_value::<AdjacentOptional>(json!({"kind": "Value"})).unwrap(),
            AdjacentOptional::Value(None),
        );
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct ConcreteAddress {
        #[json_schema(schema = json!({"type": "string"}))]
        address: std::net::IpAddr,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct GenericAddress<T, const MIN: usize> {
        #[json_schema(schema = Self::wire_schema())]
        address: T,
    }

    impl<T, const MIN: usize> GenericAddress<T, MIN> {
        fn wire_schema() -> Value {
            let _ = std::mem::size_of::<T>();
            json!({"type": "string", "minLength": MIN})
        }
    }

    #[derive(JsonSchema)]
    struct BorrowedSchemaPayload<'a>(&'a str);

    #[derive(JsonSchema)]
    struct BorrowedOverride<'a> {
        #[json_schema(schema = BorrowedSchemaPayload::<'a>::json_schema())]
        value: &'a str,
    }

    fn parent_schema() -> Value {
        json!({"type": "integer", "const": 7})
    }

    mod relative_scope {
        use fastmcp_rust::JsonSchema;
        use serde::{Deserialize, Serialize};
        use serde_json::{Value, json};

        fn local_schema() -> Value {
            json!({"type": "string"})
        }

        fn parent_schema() -> Value {
            json!(false)
        }

        #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
        pub(super) struct RelativeFields {
            #[json_schema(schema = self::local_schema())]
            local: String,
            #[json_schema(schema = super::parent_schema())]
            parent: u8,
        }
    }

    #[test]
    fn field_overrides_bypass_schema_traits_and_keep_caller_scope() {
        assert_wire_case::<ConcreteAddress>(json!({"address": "127.0.0.1"}), json!({"address": 7}));
        assert_wire_case::<GenericAddress<std::net::IpAddr, 3>>(
            json!({"address": "::1"}),
            json!({"address": 7}),
        );
        let generic = GenericAddress::<std::net::IpAddr, 3>::json_schema();
        assert_eq!(generic["properties"]["address"]["minLength"], 3);
        assert_wire_case::<relative_scope::RelativeFields>(
            json!({"local": "work", "parent": 7}),
            json!({"local": 7, "parent": 7}),
        );
        assert!(
            admitted::<relative_scope::RelativeFields>()
                .validate(&json!({"local": "work", "parent": 8}))
                .is_err()
        );
        let borrowed =
            schema::admit_final_schema(BorrowedOverride::<'static>::try_json_schema().unwrap())
                .unwrap();
        borrowed.validate(&json!({"value": "borrowed"})).unwrap();
        assert!(borrowed.validate(&json!({"value": 7})).is_err());
    }

    fn scoped_label_schema() -> Value {
        json!({
            "$id": "urn:fastmcp:test:field-override-label",
            "$defs": {"label": {"type": "string", "pattern": "^label:"}},
            "$ref": "#/$defs/label",
        })
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct Link {
        value: u8,
        next: Option<Box<Link>>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
    struct ScopedRecord {
        /// Label within its own schema resource.
        #[json_schema(schema = scoped_label_schema())]
        label: String,
        link: Link,
    }

    #[derive(JsonSchema)]
    struct UnscopedRecord {
        #[json_schema(schema = json!({
            "$defs": {"label": {"type": "string"}},
            "$ref": "#/$defs/label",
        }))]
        label: String,
    }

    #[test]
    fn field_overrides_preserve_scoped_refs_beside_generated_recursion() {
        let generated = ScopedRecord::try_json_schema().unwrap();
        assert!(generated["$defs"].is_object());
        assert_eq!(generated["properties"]["label"]["$ref"], "#/$defs/label");
        assert_eq!(
            generated["properties"]["label"]["$id"],
            "urn:fastmcp:test:field-override-label",
        );
        assert_wire_case::<ScopedRecord>(
            json!({"label": "label:work", "link": {"value": 7, "next": {"value": 8}}}),
            json!({"label": 7, "link": {"value": 7}}),
        );
        assert!(
            admitted::<ScopedRecord>()
                .validate(&json!({"label": "work", "link": {"value": 7}}))
                .is_err()
        );
        assert!(
            admitted::<ScopedRecord>()
                .validate(&json!({"label": "label:work", "link": {"value": 256}}))
                .is_err()
        );
        assert!(matches!(
            UnscopedRecord::try_json_schema(),
            Err(schema::SchemaGenerationError::ReferenceResourceBoundary),
        ));
    }

    fn invalid_schema() -> Value {
        json!({"type": "string", "minLength": "one"})
    }

    #[derive(JsonSchema)]
    struct InvalidOverride {
        #[json_schema(schema = invalid_schema())]
        value: String,
    }

    #[derive(JsonSchema)]
    struct BooleanOverrides {
        #[json_schema(schema = json!(true))]
        accept: Value,
        #[json_schema(schema = json!(false))]
        reject: Value,
    }

    #[test]
    fn field_overrides_use_existing_admission_and_generation_limits() {
        assert!(matches!(
            InvalidOverride::try_json_schema(),
            Err(schema::SchemaGenerationError::InvalidSchema(_)),
        ));
        let boolean = BooleanOverrides::try_json_schema().unwrap();
        assert_eq!(boolean["properties"]["accept"], true);
        assert_eq!(boolean["properties"]["reject"], false);
        assert!(
            schema::admit_final_schema(boolean)
                .unwrap()
                .validate(&json!({"accept": 7, "reject": 7}))
                .is_err()
        );

        let mut generator = schema::SchemaGenerator::with_limits(schema::SchemaGenerationLimits {
            max_nodes: 4,
            ..schema::SchemaGenerationLimits::default()
        });
        let root = generator.subschema_for::<ScopedRecord>();
        assert!(matches!(
            generator.finish(root),
            Err(schema::SchemaGenerationError::NodeLimit)
        ));
        assert!(
            ScopedRecord::try_json_schema().is_ok(),
            "failure stays local to its generator"
        );
    }
}

fn schema_override_tool_input_schema() -> serde_json::Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "$defs": {"address": {"type": "string", "minLength": 1}},
        "properties": {
            "address": {"$ref": "#/$defs/address"},
            "count": {"type": "integer", "minimum": 0},
            "attempts": {"type": "integer", "default": 7},
        },
        "required": ["address", "count"],
        "additionalProperties": false,
    })
}

mod schema_override_tools {
    use super::*;

    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    // This shadow makes a wrongly relocated super:: expression observable.
    fn schema_override_tool_input_schema() -> serde_json::Value {
        json!(false)
    }

    #[tool(
        input_schema = super::schema_override_tool_input_schema(),
        defaults(attempts = 7)
    )]
    async fn explicit_foreign_input(
        ctx: &McpContext,
        address: std::net::IpAddr,
        count: u64,
        attempts: u8,
    ) -> McpResult<String> {
        ctx.checkpoint()?;
        CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(format!("{address}|{count}|{attempts}"))
    }

    fn local_input_schema() -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {"value": {"type": "integer", "minimum": 1}},
            "required": ["value"],
            "additionalProperties": false,
        })
    }

    #[tool(input_schema = self::local_input_schema())]
    fn explicit_local_input(value: u8) -> McpResult<String> {
        Ok(value.to_string())
    }

    #[test]
    fn tool_input_overrides_keep_foreign_types_scope_defaults_and_strict_deserialization() {
        assert_eq!(
            ExplicitForeignInput.definition().input_schema,
            super::schema_override_tool_input_schema(),
        );
        assert_eq!(
            ExplicitLocalInput.definition().input_schema,
            local_input_schema()
        );
        on_caller_runtime(async {
            let server = Server::new("explicit-input-schema", "1.0.0")
                .tool(ExplicitForeignInput)
                .tool(ExplicitLocalInput)
                .try_build()
                .expect("explicit input schemas admit without schema traits on IpAddr");
            let connection = ModernConnection::new();
            let valid = json!({"address": "::1", "count": u64::MAX});
            let before = CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let result = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "explicit_foreign_input",
                    valid.clone(),
                )
                .await,
            );
            assert_ne!(result["isError"], json!(true));
            assert_eq!(result["content"][0]["text"], format!("::1|{}|7", u64::MAX));
            assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), before + 1);

            let schema = fastmcp_rust::schema::admit_final_schema(
                super::schema_override_tool_input_schema(),
            )
            .unwrap();
            for (field, value, schema_accepts) in [
                ("address", json!("not-an-address"), true),
                ("count", json!(u128::from(u64::MAX) + 1), true),
                ("attempts", json!(256), true),
                ("address", json!(7), false),
            ] {
                let mut invalid = valid.clone();
                invalid[field] = value;
                assert_eq!(schema.validate(&invalid).is_ok(), schema_accepts);
                let response =
                    schema_bound_wire_call(&server, &connection, "explicit_foreign_input", invalid)
                        .await;
                assert!(
                    response.error.is_some()
                        || response
                            .result
                            .as_ref()
                            .is_some_and(|result| result["isError"] == json!(true))
                );
                assert_eq!(
                    CALLS.load(std::sync::atomic::Ordering::SeqCst),
                    before + 1,
                    "an explicit schema never bypasses Rust argument deserialization",
                );
            }
            let local = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "explicit_local_input",
                    json!({"value": 1}),
                )
                .await,
            );
            assert_eq!(local["content"][0]["text"], "1");
        });
    }

    fn invalid_input_schema(kind: &str) -> serde_json::Value {
        match kind {
            "boolean" => json!(true),
            "root" => json!({"type": "array"}),
            "reference" => json!({
                "type": "object",
                "properties": {"address": {"$ref": "#/$defs/missing"}},
            }),
            "keyword" => json!({
                "type": "object",
                "properties": {"address": {"type": "string", "minLength": "one"}},
            }),
            "dialect" => json!({"type": "object", "$schema": "https://example.invalid/schema"}),
            "header" => json!({
                "type": "object",
                "properties": {"address": {"type": "string", "x-mcp-header": "Address"}},
            }),
            "bytes" => {
                let maximum = fastmcp_rust::schema::MAX_SCHEMA_DOCUMENT_BYTES;
                json!({"type": "object", "description": "x".repeat(maximum + 1)})
            }
            _ => unreachable!("known invalid input schema fixture"),
        }
    }

    #[tool(input_schema = invalid_input_schema("boolean"))]
    fn invalid_override_boolean(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("root"))]
    fn invalid_override_root(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("reference"))]
    fn invalid_override_reference(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("keyword"))]
    fn invalid_override_keyword(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("dialect"))]
    fn invalid_override_dialect(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("header"))]
    fn invalid_override_header(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[tool(input_schema = invalid_input_schema("bytes"))]
    fn invalid_override_bytes(address: std::net::IpAddr) -> McpResult<String> {
        Ok(address.to_string())
    }

    #[test]
    fn tool_input_overrides_keep_registration_admission_and_catalog_atomicity() {
        let mut router = fastmcp_rust::Router::new();
        router.add_tool(ExplicitForeignInput).unwrap();
        let before = serde_json::to_value(router.tools()).unwrap();
        assert_eq!(InvalidOverrideBoolean.definition().input_schema, true);
        macro_rules! reject {
            ($handler:ident) => {{
                let name = $handler.definition().name;
                let error = router
                    .add_tool($handler)
                    .expect_err("a computed override still needs registration admission");
                assert_eq!(error.code, fastmcp_rust::McpErrorCode::InternalError);
                assert_eq!(serde_json::to_value(router.tools()).unwrap(), before);
                assert!(router.get_tool(&name).is_none());
                error
            }};
        }
        reject!(InvalidOverrideBoolean);
        reject!(InvalidOverrideRoot);
        reject!(InvalidOverrideReference);
        reject!(InvalidOverrideKeyword);
        reject!(InvalidOverrideDialect);
        let header = reject!(InvalidOverrideHeader);
        assert!(header.message.contains("NonSensitiveHeaderExposure"));
        reject!(InvalidOverrideBytes);
        assert!(router.get_tool("explicit_foreign_input").is_some());
    }
}

const SHAPED_SCHEMA_ARRAY_WIDTH: usize = 2;

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct ShapedSchemaInferredArray([u8; !0 >> (usize::BITS - 1)]);

#[allow(non_upper_case_globals)]
const __fastmcp_array_length: usize = 2;

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct ShapedSchemaHygienicArray([[u8; __fastmcp_array_length]; 1]);

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct ShapedSchemaArguments {
    pair: (String, u16),
    singleton: (bool,),
    fixed: [i16; SHAPED_SCHEMA_ARRAY_WIDTH + 1],
    empty: [bool; 0],
    nested: Vec<(u8, [String; 2])>,
    glyph: char,
    optional_glyph: Option<char>,
    unit: (),
    tiny: i8,
}

fn shaped_schema_valid_arguments() -> serde_json::Value {
    json!({
        "pair": ["work", 65535],
        "singleton": [true],
        "fixed": [-32768, 0, 32767],
        "empty": [],
        "nested": [[255, ["A", "B"]]],
        "glyph": "🦀",
        "unit": null,
        "tiny": 127,
    })
}

fn shaped_schema_argument_pairs() -> Vec<(serde_json::Value, serde_json::Value)> {
    let valid = shaped_schema_valid_arguments();
    [
        ("pair", json!(["work"])),
        ("pair", json!(["work", 65535, true])),
        ("pair", json!(["work", 65536])),
        ("pair", json!(["work", -1])),
        ("singleton", json!(true)),
        ("fixed", json!([-32768, 0])),
        ("fixed", json!([-32768, 0, 32767, 1])),
        ("fixed", json!([-32769, 0, 32767])),
        ("empty", json!([true])),
        ("nested", json!([[256, ["A", "B"]]])),
        ("nested", json!([[255, ["A"]]])),
        ("glyph", json!("")),
        ("glyph", json!("🦀🦀")),
        ("optional_glyph", json!("AB")),
        ("unit", json!([])),
        ("tiny", json!(128)),
    ]
    .into_iter()
    .map(|(field, value)| {
        let mut invalid = valid.clone();
        invalid[field] = value;
        (valid.clone(), invalid)
    })
    .collect()
}

#[test]
fn json_schema_tuple_and_array_shapes_match_serde() {
    let schema = fastmcp_rust::schema::admit_final_schema(ShapedSchemaArguments::json_schema())
        .expect("tuples, arrays, unit, and char produce an admissible schema");
    let mut alternate = shaped_schema_valid_arguments();
    alternate["nested"] = json!([]);
    alternate["glyph"] = json!("é");
    alternate["optional_glyph"] = json!("A");
    alternate["tiny"] = json!(-128);
    for value in [shaped_schema_valid_arguments(), alternate] {
        let decoded: ShapedSchemaArguments = serde_json::from_value(value.clone()).unwrap();
        schema.validate(&value).unwrap();
        let encoded = serde_json::to_value(&decoded).unwrap();
        schema.validate(&encoded).unwrap();
        assert_eq!(
            serde_json::from_value::<ShapedSchemaArguments>(encoded).unwrap(),
            decoded
        );
    }
    let properties = &schema.schema()["properties"];
    assert_eq!(properties["pair"]["minItems"], 2);
    assert_eq!(properties["pair"]["maxItems"], 2);
    assert_eq!(properties["singleton"]["type"], "array");
    assert_eq!(properties["singleton"]["minItems"], 1);
    assert_eq!(properties["fixed"]["minItems"], 3);
    assert_eq!(properties["fixed"]["maxItems"], 3);
    assert_eq!(properties["empty"]["maxItems"], 0);
    assert!(properties["empty"].get("prefixItems").is_none());
    assert_eq!(properties["unit"]["type"], "null");
    assert!(properties["unit"].get("prefixItems").is_none());
    assert_eq!(
        properties["optional_glyph"]["type"],
        json!(["string", "null"])
    );
    {
        // The array type gives these unsuffixed literals a usize context.
        // Losing that context produces a negative bound or overflows an i32 shift.
        let inferred =
            fastmcp_rust::schema::admit_final_schema(ShapedSchemaInferredArray::json_schema())
                .unwrap();
        let value = ShapedSchemaInferredArray([7]);
        let encoded = serde_json::to_value(&value).unwrap();
        inferred.validate(&encoded).unwrap();
        assert_eq!(
            serde_json::from_value::<ShapedSchemaInferredArray>(encoded).unwrap(),
            value
        );
        assert_eq!(inferred.schema()["minItems"], 1);
        assert_eq!(inferred.schema()["maxItems"], 1);
        assert!(inferred.validate(&json!([7, 8])).is_err());
    }
    let hygienic =
        fastmcp_rust::schema::admit_final_schema(ShapedSchemaHygienicArray::json_schema()).unwrap();
    let value = ShapedSchemaHygienicArray([[7, 8]]);
    let encoded = serde_json::to_value(&value).unwrap();
    hygienic.validate(&encoded).unwrap();
    assert_eq!(
        serde_json::from_value::<ShapedSchemaHygienicArray>(encoded).unwrap(),
        value
    );
    assert_eq!(hygienic.schema()["items"]["minItems"], 2);
    assert_eq!(hygienic.schema()["maxItems"], 1);
    assert!(hygienic.validate(&json!([[7]])).is_err());
}

#[test]
fn json_schema_tuple_and_array_shapes_reject_near_neighbors() {
    let schema =
        fastmcp_rust::schema::admit_final_schema(ShapedSchemaArguments::json_schema()).unwrap();
    for (valid, invalid) in shaped_schema_argument_pairs() {
        schema.validate(&valid).unwrap();
        serde_json::from_value::<ShapedSchemaArguments>(valid).unwrap();
        assert!(schema.validate(&invalid).is_err(), "{invalid}");
        assert!(serde_json::from_value::<ShapedSchemaArguments>(invalid).is_err());
    }
}

#[derive(JsonSchema)]
struct NativeIntegerSchemas {
    i8_value: i8,
    i16_value: i16,
    i32_value: i32,
    i64_value: i64,
    i128_value: i128,
    isize_value: isize,
    u8_value: u8,
    u16_value: u16,
    u32_value: u32,
    u64_value: u64,
    u128_value: u128,
    usize_value: usize,
}

struct NativeIntegerSchemaCase {
    name: &'static str,
    minimum: serde_json::Value,
    maximum: serde_json::Value,
    below: serde_json::Value,
    above: serde_json::Value,
    accepts: fn(serde_json::Value) -> bool,
}

fn native_integer_schema_cases() -> Vec<NativeIntegerSchemaCase> {
    macro_rules! case {
        ($name:literal, $ty:ty, $below:expr, $above:expr) => {
            NativeIntegerSchemaCase {
                name: $name,
                minimum: json!(<$ty>::MIN),
                maximum: json!(<$ty>::MAX),
                below: serde_json::from_str($below).unwrap(),
                above: serde_json::from_str($above).unwrap(),
                accepts: |value| serde_json::from_value::<$ty>(value).is_ok(),
            }
        };
    }
    vec![
        case!("i8_value", i8, "-129", "128"),
        case!("i16_value", i16, "-32769", "32768"),
        case!("i32_value", i32, "-2147483649", "2147483648"),
        case!(
            "i64_value",
            i64,
            "-9223372036854775809",
            "9223372036854775808"
        ),
        case!(
            "i128_value",
            i128,
            "-170141183460469231731687303715884105729",
            "170141183460469231731687303715884105728"
        ),
        case!(
            "isize_value",
            isize,
            &(isize::MIN as i128 - 1).to_string(),
            &(isize::MAX as i128 + 1).to_string()
        ),
        case!("u8_value", u8, "-1", "256"),
        case!("u16_value", u16, "-1", "65536"),
        case!("u32_value", u32, "-1", "4294967296"),
        case!("u64_value", u64, "-1", "18446744073709551616"),
        case!(
            "u128_value",
            u128,
            "-1",
            "340282366920938463463374607431768211456"
        ),
        case!(
            "usize_value",
            usize,
            "-1",
            &(usize::MAX as u128 + 1).to_string()
        ),
    ]
}

#[test]
fn json_schema_native_integer_bounds_are_interoperable() {
    let schema = NativeIntegerSchemas::json_schema();
    for case in native_integer_schema_cases() {
        let admitted =
            fastmcp_rust::schema::admit_final_schema(schema["properties"][case.name].clone())
                .unwrap();
        let expected = match case.name {
            "i64_value" | "i128_value" => json!({"type": "integer"}),
            "u64_value" | "u128_value" => json!({"type": "integer", "minimum": 0}),
            "isize_value" if isize::BITS > 32 => json!({"type": "integer"}),
            "usize_value" if usize::BITS > 32 => json!({"type": "integer", "minimum": 0}),
            _ => json!({
                "type": "integer", "minimum": case.minimum, "maximum": case.maximum,
            }),
        };
        assert_eq!(*admitted.schema(), expected, "{}", case.name);
        // Removing an unsafe schema bound must not clamp valid native inputs
        // to JavaScript's safe-integer range.
        for value in [case.minimum, case.maximum] {
            admitted.validate(&value).unwrap();
            assert!((case.accepts)(value));
        }
    }
}

#[test]
fn json_schema_native_integer_ranges_remain_enforced_by_serde() {
    let schema = NativeIntegerSchemas::json_schema();
    for case in native_integer_schema_cases() {
        let admitted =
            fastmcp_rust::schema::admit_final_schema(schema["properties"][case.name].clone())
                .unwrap();
        admitted.validate(&case.minimum).unwrap();
        admitted.validate(&case.maximum).unwrap();
        for (keyword, value) in [("minimum", case.below), ("maximum", case.above)] {
            assert_eq!(
                admitted.validate(&value).is_err(),
                admitted.schema().get(keyword).is_some(),
                "{}: only published {keyword} constraints reject {value}",
                case.name,
            );
            assert!(
                !(case.accepts)(value),
                "{}: Rust still checks {keyword}",
                case.name,
            );
        }
    }
}

#[derive(JsonSchema)]
struct NestedIntegerSchemas {
    signed: Vec<Option<i64>>,
    unsigned: HashMap<String, Vec<u128>>,
    tuples: [(i128, u32); 2],
    pointers: BTreeMap<String, (isize, usize)>,
    wrapped: Box<u64>,
}

#[test]
fn json_schema_nested_integer_bounds_follow_the_element_type() {
    let schema = NestedIntegerSchemas::json_schema();
    let props = &schema["properties"];
    assert_eq!(
        props["signed"]["items"],
        json!({"type": ["integer", "null"]}),
    );
    assert_eq!(
        props["unsigned"]["additionalProperties"]["items"],
        json!({"type": "integer", "minimum": 0}),
    );
    assert_eq!(props["tuples"]["minItems"], 2);
    assert_eq!(props["tuples"]["maxItems"], 2);
    assert_eq!(
        props["tuples"]["items"]["prefixItems"],
        json!([
            {"type": "integer"},
            {"type": "integer", "minimum": 0, "maximum": u32::MAX},
        ]),
    );
    let native = NativeIntegerSchemas::json_schema();
    let pointers = &props["pointers"]["additionalProperties"]["prefixItems"];
    assert_eq!(pointers[0], native["properties"]["isize_value"]);
    assert_eq!(pointers[1], native["properties"]["usize_value"]);
    assert_eq!(props["wrapped"], json!({"type": "integer", "minimum": 0}));
}

const MAX_SAFE_JSON_INTEGER: i64 = 9_007_199_254_740_991;

fn has_safe_integer_bounds(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(properties) => properties.iter().all(|(key, value)| {
            (!matches!(key.as_str(), "minimum" | "maximum")
                || value.as_i64().is_some_and(|bound| {
                    (-MAX_SAFE_JSON_INTEGER..=MAX_SAFE_JSON_INTEGER).contains(&bound)
                }))
                && has_safe_integer_bounds(value)
        }),
        serde_json::Value::Array(values) => values.iter().all(has_safe_integer_bounds),
        _ => true,
    }
}

fn round_trip_binary64_numbers(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Number(number) => {
            // JavaScript parses JSON numbers as binary64. Converting back to
            // an integer is exact only after checking the safe-integer range.
            let parsed: f64 = number.to_string().parse().unwrap();
            assert!(parsed.is_finite() && parsed.fract() == 0.0);
            assert!(
                (-MAX_SAFE_JSON_INTEGER as f64..=MAX_SAFE_JSON_INTEGER as f64).contains(&parsed)
            );
            json!(parsed as i64)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.iter().map(round_trip_binary64_numbers).collect())
        }
        serde_json::Value::Object(properties) => serde_json::Value::Object(
            properties
                .iter()
                .map(|(key, value)| (key.clone(), round_trip_binary64_numbers(value)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn integer_schemas_for_interoperability() -> serde_json::Value {
    json!([
        NativeIntegerSchemas::json_schema(),
        NestedIntegerSchemas::json_schema(),
        EchoNativeIntegerArguments.definition().input_schema,
        GenericSchemaEnvelope::<(
            i8,
            i16,
            i32,
            i64,
            i128,
            isize,
            u8,
            u16,
            u32,
            u64,
            u128,
            usize,
        )>::json_schema(),
        GenericSchemaEnvelope::<Vec<BTreeMap<String, Option<u64>>>>::json_schema(),
    ])
}

#[test]
fn json_schema_integer_bounds_survive_binary64_json_round_trip() {
    let generated = integer_schemas_for_interoperability();
    assert!(has_safe_integer_bounds(&generated));
    let binary64 = round_trip_binary64_numbers(&generated);
    let serialized = serde_json::to_string(&binary64).unwrap();
    let reparsed: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(reparsed, generated);
    assert!(has_safe_integer_bounds(&reparsed));

    // These are the original defect, including the exactly representable
    // i64::MIN whose decimal spelling can still change in JSON.stringify.
    for unsafe_bound in [
        json!(i64::MIN),
        json!(i64::MAX),
        json!(u64::MAX),
        json!(i128::MIN),
        json!(i128::MAX),
        json!(u128::MAX),
    ] {
        let mut unsafe_schema = generated.clone();
        unsafe_schema[0]["properties"]["i64_value"]["minimum"] = unsafe_bound;
        assert!(!has_safe_integer_bounds(&unsafe_schema));
    }
}

#[test]
#[ignore = "requires Node.js; run explicitly with --ignored --exact"]
fn json_schema_integer_bounds_survive_javascript_json_round_trip() {
    let generated = integer_schemas_for_interoperability();
    assert!(has_safe_integer_bounds(&generated));
    let output = std::process::Command::new("node")
        .args([
            "-e",
            "process.stdout.write(JSON.stringify(JSON.parse(process.argv[1])))",
        ])
        .arg(generated.to_string())
        .output()
        .expect("Node.js is required for this explicit interoperability test");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr),
    );
    let reparsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reparsed, generated);
    assert!(has_safe_integer_bounds(&reparsed));
}

static NATIVE_INTEGER_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn echo_native_integer_arguments(
    i8_value: i8,
    i16_value: i16,
    i32_value: i32,
    i64_value: i64,
    i128_value: i128,
    isize_value: isize,
    u8_value: u8,
    u16_value: u16,
    u32_value: u32,
    u64_value: u64,
    u128_value: u128,
    usize_value: usize,
) -> String {
    NATIVE_INTEGER_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    json!({
        "i8_value": i8_value, "i16_value": i16_value, "i32_value": i32_value,
        "i64_value": i64_value, "i128_value": i128_value, "isize_value": isize_value,
        "u8_value": u8_value, "u16_value": u16_value, "u32_value": u32_value,
        "u64_value": u64_value, "u128_value": u128_value, "usize_value": usize_value,
    })
    .to_string()
}

#[test]
fn tool_native_integer_deserialization_rejects_out_of_range_before_handler_entry() {
    let handler = EchoNativeIntegerArguments;
    let ctx = test_ctx();
    assert_eq!(
        handler.definition().input_schema["properties"],
        NativeIntegerSchemas::json_schema()["properties"],
    );
    let mut arguments = json!({});
    for case in native_integer_schema_cases() {
        arguments[case.name] = json!(0);
    }
    for case in native_integer_schema_cases() {
        for value in [case.minimum, case.maximum] {
            let mut valid = arguments.clone();
            valid[case.name] = value;
            let content = handler.call(&ctx, valid.clone()).unwrap();
            let actual: serde_json::Value = serde_json::from_str(expect_text(&content[0])).unwrap();
            assert_eq!(actual, valid);
        }
        let before = NATIVE_INTEGER_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        for value in [case.below, case.above] {
            let mut invalid = arguments.clone();
            invalid[case.name] = value;
            assert!(handler.call(&ctx, invalid).is_err(), "{}", case.name);
            assert_eq!(
                NATIVE_INTEGER_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before,
                "{}: rejected input must not enter the handler",
                case.name,
            );
        }
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GenericSchemaEnvelope<T: fastmcp_rust::schema::JsonSchemaType> {
    payload: T,
}

fn assert_generic_schema_round_trip<T>(
    schema: &fastmcp_rust::schema::AdmittedSchema,
    value: serde_json::Value,
) where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    schema
        .validate(&value)
        .expect("the generic wire value validates");
    let decoded: T = serde_json::from_value(value).expect("Serde admits the generic wire value");
    let serialized = serde_json::to_value(&decoded).unwrap();
    schema
        .validate(&serialized)
        .expect("generic Serde output validates");
    assert_eq!(serde_json::from_value::<T>(serialized).unwrap(), decoded);
}

fn assert_generic_schema_payload<T>(valid: serde_json::Value, invalid: serde_json::Value)
where
    T: fastmcp_rust::schema::JsonSchemaType
        + serde::Serialize
        + serde::de::DeserializeOwned
        + PartialEq
        + std::fmt::Debug,
{
    let schema = fastmcp_rust::schema::admit_final_schema(
        GenericSchemaEnvelope::<T>::try_json_schema().unwrap(),
    )
    .unwrap();
    assert_generic_schema_round_trip::<GenericSchemaEnvelope<T>>(
        &schema,
        json!({"payload": valid}),
    );
    let invalid = json!({"payload": invalid});
    assert!(schema.validate(&invalid).is_err(), "{invalid}");
    assert!(serde_json::from_value::<GenericSchemaEnvelope<T>>(invalid).is_err());
}

#[test]
fn json_schema_generic_tuples_preserve_positions_and_lengths() {
    assert_generic_schema_payload::<(u8,)>(json!([255]), json!([]));
    assert_generic_schema_payload::<(u8, String)>(json!([7, "seven"]), json!(["7", "seven"]));
    assert_generic_schema_payload::<([u8; 2], Option<u8>)>(
        json!([[1, 2], null]),
        json!([[1, 2, 3], null]),
    );
    assert_generic_schema_payload::<([u8; 2], Option<u8>)>(
        json!([[1, 2], 255]),
        json!([[1, 2], 256]),
    );
    assert_generic_schema_payload::<([u8; 2], Option<Option<u8>>)>(
        json!([[1, 2], null]),
        json!([[1, 2], 256]),
    );
    type SixteenItems = (
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
        u8,
    );
    let tuple = fastmcp_rust::schema::admit_final_schema(
        GenericSchemaEnvelope::<SixteenItems>::json_schema(),
    )
    .unwrap();
    let valid = json!({"payload": vec![7; 16]});
    tuple.validate(&valid).unwrap();
    let decoded: GenericSchemaEnvelope<SixteenItems> =
        serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), valid);
    let invalid = json!({"payload": vec![7; 15]});
    assert!(tuple.validate(&invalid).is_err());
    assert!(serde_json::from_value::<GenericSchemaEnvelope<SixteenItems>>(invalid).is_err());
}

#[test]
fn json_schema_generic_pointer_wrappers_preserve_unsized_payloads() {
    let string = GenericSchemaEnvelope::<String>::json_schema();
    for generated in [
        GenericSchemaEnvelope::<Box<str>>::json_schema(),
        GenericSchemaEnvelope::<std::rc::Rc<str>>::json_schema(),
        GenericSchemaEnvelope::<std::sync::Arc<str>>::json_schema(),
        GenericSchemaEnvelope::<std::borrow::Cow<'static, str>>::json_schema(),
        GenericSchemaEnvelope::<&'static str>::json_schema(),
        GenericSchemaEnvelope::<&'static mut str>::json_schema(),
    ] {
        assert_eq!(generated, string);
    }
    let vector = GenericSchemaEnvelope::<Vec<u8>>::json_schema();
    for generated in [
        GenericSchemaEnvelope::<Box<[u8]>>::json_schema(),
        GenericSchemaEnvelope::<std::rc::Rc<[u8]>>::json_schema(),
        GenericSchemaEnvelope::<std::sync::Arc<[u8]>>::json_schema(),
        GenericSchemaEnvelope::<std::borrow::Cow<'static, [u8]>>::json_schema(),
        GenericSchemaEnvelope::<&'static [u8]>::json_schema(),
        GenericSchemaEnvelope::<&'static mut [u8]>::json_schema(),
    ] {
        assert_eq!(generated, vector);
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GenericSchemaNode<T: fastmcp_rust::schema::JsonSchemaType> {
    value: T,
    next: Option<Box<Self>>,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct RepeatedGenericSchemaValues<T: fastmcp_rust::schema::JsonSchemaType> {
    left: T,
    right: T,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct DistinctGenericSchemaValues {
    bytes: GenericSchemaNode<u8>,
    text: GenericSchemaNode<String>,
    repeated: RepeatedGenericSchemaValues<(GenericSchemaNode<u8>, String)>,
}

#[test]
fn json_schema_generic_recursion_and_repeated_types_keep_distinct_constraints() {
    let generated = DistinctGenericSchemaValues::try_json_schema().unwrap();
    assert!(generated["$defs"].is_object());
    let schema = fastmcp_rust::schema::admit_final_schema(generated).unwrap();
    let valid = json!({
        "bytes": {"value": 1, "next": {"value": 2}},
        "text": {"value": "one", "next": {"value": "two"}},
        "repeated": {
            "left": [{"value": 1}, "one"],
            "right": [{"value": 2}, "two"],
        },
    });
    assert_generic_schema_round_trip::<DistinctGenericSchemaValues>(&schema, valid.clone());
    for (pointer, wrong) in [
        ("/bytes/next/value", json!(256)),
        ("/text/next/value", json!(2)),
        ("/repeated/right/0/value", json!(256)),
        ("/repeated/right/1", json!(2)),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).unwrap() = wrong;
        assert!(schema.validate(&invalid).is_err(), "{pointer}");
        assert!(serde_json::from_value::<DistinctGenericSchemaValues>(invalid).is_err());
    }

    // Reach a recursive derived type through the generic tuple and wrapper
    // implementations, with a borrowed string schema in the other position.
    type RecursivePayload = GenericSchemaEnvelope<(
        Box<GenericSchemaNode<u8>>,
        Option<std::borrow::Cow<'static, str>>,
    )>;
    let recursive =
        fastmcp_rust::schema::admit_final_schema(RecursivePayload::try_json_schema().unwrap())
            .unwrap();
    let mut value = json!({"payload": [{"value": 1, "next": {"value": 2}}, "label"]});
    assert_generic_schema_round_trip::<RecursivePayload>(&recursive, value.clone());
    value["payload"][0]["next"]["value"] = json!(256);
    assert!(recursive.validate(&value).is_err());
    assert!(serde_json::from_value::<RecursivePayload>(value).is_err());
}

#[test]
fn json_schema_generic_containers_share_generation_limits() {
    type Payload = GenericSchemaEnvelope<(Box<str>, std::borrow::Cow<'static, [u8]>)>;
    let mut generator = fastmcp_rust::schema::SchemaGenerator::with_limits(
        fastmcp_rust::schema::SchemaGenerationLimits {
            max_types: 2,
            ..fastmcp_rust::schema::SchemaGenerationLimits::default()
        },
    );
    let root = generator.subschema_for::<Payload>();
    assert!(matches!(
        generator.finish(root),
        Err(fastmcp_rust::schema::SchemaGenerationError::TypeLimit),
    ));
    assert!(
        Payload::try_json_schema().is_ok(),
        "generation failure stays local"
    );
}

type GenericSchemaToolResponse = GenericSchemaEnvelope<(u8, Vec<u8>)>;

static GENERIC_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn generic_schema_tool_error(_kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    Some(json!({"payload": [0, []]}))
}

#[tool(output_schema = GenericSchemaToolResponse, error_mapper = generic_schema_tool_error)]
async fn echo_generic_schema(
    ctx: &McpContext,
    value: GenericSchemaToolResponse,
) -> McpResult<GenericSchemaToolResponse> {
    ctx.checkpoint()?;
    GENERIC_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(value)
}

#[test]
fn json_schema_generic_tool_input_and_output_reach_registered_dispatch() {
    on_caller_runtime(async {
        let server = Server::new("generic-schema", "1.0.0")
            .tool(EchoGenericSchema)
            .try_build()
            .expect("generic input, output, and mapped errors admit");
        let connection = ModernConnection::new();
        let valid = json!({"payload": [7, [0, 255]]});
        let before = GENERIC_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
        let result = schema_bound_complete(
            schema_bound_wire_call(
                &server,
                &connection,
                "echo_generic_schema",
                json!({"value": valid.clone()}),
            )
            .await,
        );
        assert_schema_bound_success(&result, &valid);
        assert_eq!(
            GENERIC_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
        );
        for invalid in [
            json!({"payload": [256, [0, 255]]}),
            json!({"payload": [7, [0, 256]]}),
            json!({"payload": [7]}),
            json!({}),
        ] {
            let rejected = schema_bound_complete(
                schema_bound_wire_call(
                    &server,
                    &connection,
                    "echo_generic_schema",
                    json!({"value": invalid}),
                )
                .await,
            );
            assert_eq!(rejected["isError"], true);
            assert_eq!(rejected["structuredContent"], json!({"payload": [0, []]}));
            assert_eq!(
                GENERIC_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid generic input must not reach the handler",
            );
        }
    });
}

static SHAPED_SCHEMA_TOOL_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[tool]
fn describe_shaped_schema(value: ShapedSchemaArguments) -> McpResult<String> {
    SHAPED_SCHEMA_TOOL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    serde_json::to_string(&value).map_err(McpError::from)
}

#[test]
fn json_schema_shaped_arguments_reach_registered_modern_tool() {
    on_caller_runtime(async {
        let server = Server::new("shaped-schema", "1.0.0")
            .tool(DescribeShapedSchema)
            .build();
        let connection = ModernConnection::new();
        let request = |value| {
            JsonRpcRequest::new(
                "tools/call",
                Some(json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "describe_shaped_schema",
                    "arguments": {"value": value},
                })),
                64_i64,
            )
        };
        for (valid, invalid) in shaped_schema_argument_pairs() {
            let expected: ShapedSchemaArguments = serde_json::from_value(valid.clone()).unwrap();
            let before = SHAPED_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst);
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(valid))
                .await
                .unwrap();
            assert!(response.error.is_none(), "{:?}", response.error);
            let result = response.result.unwrap();
            assert_eq!(result["resultType"], "complete");
            assert_ne!(result["isError"], json!(true));
            let actual: ShapedSchemaArguments =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(
                SHAPED_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1
            );
            let response = server
                .dispatch_stateless(&facade_final_inbound(&connection), &request(invalid))
                .await
                .unwrap();
            assert!(
                response.error.is_some()
                    || response
                        .result
                        .as_ref()
                        .is_some_and(|result| result["isError"] == json!(true))
            );
            assert_eq!(
                SHAPED_SCHEMA_TOOL_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                before + 1,
                "invalid shape or out-of-range integer must not reach the handler"
            );
        }
    });
}

// --- Struct with only description, no fields ---

/// A marker struct.
#[derive(JsonSchema)]
struct EmptyMarker;

#[test]
fn json_schema_empty_marker_is_null() {
    let schema = EmptyMarker::json_schema();
    assert_eq!(schema["type"], "null");
}

// --- Struct with renamed and skipped fields mixed ---

#[derive(JsonSchema)]
struct MixedAttributes {
    normal: String,
    #[json_schema(rename = "renamedField")]
    to_rename: i32,
    #[json_schema(skip)]
    to_skip: bool,
    #[json_schema(rename = "anotherName")]
    also_renamed: String,
}

#[test]
fn json_schema_mixed_attributes() {
    let schema = MixedAttributes::json_schema();
    let props = schema["properties"].as_object().unwrap();
    // Should have 3 fields (normal, renamedField, anotherName)
    assert_eq!(props.len(), 3);
    assert!(props.contains_key("normal"));
    assert!(props.contains_key("renamedField"));
    assert!(props.contains_key("anotherName"));
    // Skipped field should not be present
    assert!(!props.contains_key("to_skip"));
    // Original names should not be present
    assert!(!props.contains_key("to_rename"));
    assert!(!props.contains_key("also_renamed"));
}

// ============================================================================
// Resource macro: Vec<ResourceContent> return type support (bd-24s9)
// ============================================================================

/// Resource returning Vec<ResourceContent> directly for multi-part content.
#[resource(uri = "data://multi-part", description = "Multi-part resource")]
fn multi_part_vec(_ctx: &McpContext) -> Vec<ResourceContent> {
    vec![
        ResourceContent {
            uri: "data://multi-part/a".to_string(),
            mime_type: Some("text/plain".to_string()),
            text: Some("Part A".to_string()),
            blob: None,
        },
        ResourceContent {
            uri: "data://multi-part/b".to_string(),
            mime_type: Some("application/json".to_string()),
            text: Some(r#"{"key":"value"}"#.to_string()),
            blob: None,
        },
    ]
}

#[test]
fn resource_vec_resource_content_return() {
    let handler = MultiPartVecResource;
    let def = handler.definition();
    assert_eq!(def.uri, "data://multi-part");
    assert_eq!(def.description.as_deref(), Some("Multi-part resource"));

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let contents = handler.read(&ctx).unwrap();
    assert_eq!(contents.len(), 2);
    assert_eq!(contents[0].uri, "data://multi-part/a");
    assert_eq!(contents[0].text.as_deref(), Some("Part A"));
    assert_eq!(contents[1].uri, "data://multi-part/b");
    assert_eq!(contents[1].mime_type.as_deref(), Some("application/json"));
}

/// Resource returning McpResult<Vec<ResourceContent>> for error handling.
#[resource(
    uri = "data://fallible-multi",
    description = "Fallible multi-part resource"
)]
fn fallible_multi(_ctx: &McpContext) -> McpResult<Vec<ResourceContent>> {
    Ok(vec![ResourceContent {
        uri: "data://fallible-multi".to_string(),
        mime_type: Some("text/plain".to_string()),
        text: Some("OK".to_string()),
        blob: None,
    }])
}

#[test]
fn resource_mcp_result_vec_resource_content_return() {
    let handler = FallibleMultiResource;
    let def = handler.definition();
    assert_eq!(def.uri, "data://fallible-multi");

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let contents = handler.read(&ctx).unwrap();
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0].text.as_deref(), Some("OK"));
}

/// Resource returning McpResult<Vec<ResourceContent>> that errors.
#[resource(uri = "data://error-rc", description = "Always-error resource")]
fn error_rc(_ctx: &McpContext) -> McpResult<Vec<ResourceContent>> {
    Err(fastmcp_rust::McpError::resource_not_found("not available"))
}

#[test]
fn resource_mcp_result_vec_resource_content_error() {
    let handler = ErrorRcResource;
    let def = handler.definition();
    assert_eq!(def.uri, "data://error-rc");

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let result = handler.read(&ctx);
    assert!(result.is_err());
}

/// Resource returning binary content via Vec<ResourceContent>.
#[resource(uri = "binary://test", description = "Binary resource")]
fn binary_blob(_ctx: &McpContext) -> Vec<ResourceContent> {
    vec![ResourceContent {
        uri: "binary://test".to_string(),
        mime_type: Some("application/octet-stream".to_string()),
        text: None,
        blob: Some("AQID".to_string()), // base64 for [1, 2, 3]
    }]
}

#[test]
fn resource_vec_resource_content_binary() {
    let handler = BinaryBlobResource;
    let def = handler.definition();
    assert_eq!(def.uri, "binary://test");

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let contents = handler.read(&ctx).unwrap();
    assert_eq!(contents.len(), 1);
    assert!(contents[0].text.is_none());
    assert_eq!(contents[0].blob.as_deref(), Some("AQID"));
}

// ============================================================================
// Raw identifier support across #[tool], #[resource], and #[prompt]
// ============================================================================

#[tool(defaults(type = "json", r#match = "exact"))]
fn r#type(r#type: String, r#match: Option<String>, r#in: i32) -> String {
    format!("{}:{}:{}", r#type, r#match.unwrap_or_default(), r#in)
}

#[resource(uri = "items://{type}/{match}")]
fn r#match(r#type: String, r#match: String) -> String {
    format!("{}/{}", r#type, r#match)
}

#[prompt(defaults(type = "brief"))]
fn r#in(r#type: String, r#ref: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: Role::User,
        content: Content::Text {
            text: format!("{}:{}", r#type, r#ref),
        },
    }]
}

#[test]
fn raw_identifier_tool_resource_and_prompt_use_unraw_wire_names() {
    // Tool: function name `r#type` -> handler `Type`, tool name `"type"`,
    // schema properties `"type"`, `"match"`, `"in"`, required `["in"]`.
    let tool = Type;
    let tool_def = tool.definition();
    assert_eq!(tool_def.name, "type");
    let props = tool_def.input_schema["properties"]
        .as_object()
        .expect("tool input schema has properties");
    assert!(props.contains_key("type"));
    assert!(props.contains_key("match"));
    assert!(props.contains_key("in"));
    assert!(!props.contains_key("r#type"));
    assert!(!props.contains_key("r#match"));
    assert!(!props.contains_key("r#in"));
    assert_eq!(tool_def.input_schema["required"], json!(["in"]));

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let defaulted = tool.call(&ctx, json!({ "in": 7 })).unwrap();
    assert!(
        matches!(defaulted.as_slice(), [Content::Text { text }] if text == "json:exact:7"),
        "unexpected defaulted tool content: {defaulted:?}"
    );
    let explicit = tool
        .call(&ctx, json!({ "type": "yaml", "match": "prefix", "in": 9 }))
        .unwrap();
    assert!(
        matches!(explicit.as_slice(), [Content::Text { text }] if text == "yaml:prefix:9"),
        "unexpected explicit tool content: {explicit:?}"
    );
    let missing = tool
        .call(&ctx, json!({ "type": "yaml" }))
        .expect_err("missing required raw-ident parameter must fail");
    assert!(
        missing.message.contains("missing required parameter: in"),
        "{}",
        missing.message
    );
    assert!(!missing.message.contains("r#in"), "{}", missing.message);

    // Resource: `fn r#match` -> `MatchResource`, name `"match"`, template binds `{type}` and `{match}`.
    let resource = MatchResource;
    let resource_def = resource.definition();
    assert_eq!(resource_def.name, "match");
    assert_eq!(
        resource.template().expect("template resource").uri_template,
        "items://{type}/{match}"
    );
    let mut uri_params = std::collections::HashMap::new();
    uri_params.insert("type".to_string(), "book".to_string());
    uri_params.insert("match".to_string(), "42".to_string());
    let contents = resource
        .read_with_uri(&ctx, "items://book/42", &uri_params)
        .unwrap();
    assert_eq!(contents[0].text.as_deref(), Some("book/42"));
    let missing_uri = resource
        .read_with_uri(&ctx, "items://book/42", &std::collections::HashMap::new())
        .expect_err("missing raw-ident uri param must fail");
    assert!(
        missing_uri.message.contains("missing uri parameter: type"),
        "{}",
        missing_uri.message
    );
    assert!(
        !missing_uri.message.contains("r#type"),
        "{}",
        missing_uri.message
    );

    // Prompt: `fn r#in` -> `InPrompt`, name `"in"`, args `"type"` (defaulted) and `"ref"` (required).
    let prompt = InPrompt;
    let prompt_def = prompt.definition();
    assert_eq!(prompt_def.name, "in");
    assert_eq!(prompt_def.arguments.len(), 2);
    assert_eq!(prompt_def.arguments[0].name, "type");
    assert!(!prompt_def.arguments[0].required);
    assert_eq!(prompt_def.arguments[1].name, "ref");
    assert!(prompt_def.arguments[1].required);

    let mut prompt_args = std::collections::HashMap::new();
    prompt_args.insert("ref".to_string(), "main".to_string());
    let messages = prompt.get(&ctx, prompt_args).unwrap();
    assert!(
        matches!(&messages[0].content, Content::Text { text } if text == "brief:main"),
        "unexpected prompt content: {:?}",
        messages[0].content
    );
    let missing_prompt = prompt
        .get(&ctx, std::collections::HashMap::new())
        .expect_err("missing required raw-ident prompt arg must fail");
    assert!(
        missing_prompt
            .message
            .contains("missing required argument: ref"),
        "{}",
        missing_prompt.message
    );
    assert!(
        !missing_prompt.message.contains("r#ref"),
        "{}",
        missing_prompt.message
    );
}

// ============================================================================
// Relative self:: / super:: paths in #[tool(output_schema = ...)]
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, JsonSchema)]
struct RelativeParentOutput {
    parent_value: String,
}

fn relative_parent_error_mapper(_kind: fastmcp_rust::ToolErrorKind) -> Option<serde_json::Value> {
    Some(json!({ "parent_value": "mapped-error" }))
}

mod relative_output_schema_nested {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, JsonSchema)]
    pub struct LocalNestedOutput {
        pub local_count: u32,
    }

    pub fn local_inline_output_schema() -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "inline_ok": { "type": "boolean" }
            },
            "required": ["inline_ok"]
        })
    }

    #[tool(
        output_schema = super::RelativeParentOutput,
        error_mapper = super::relative_parent_error_mapper
    )]
    pub fn with_parent_output() -> McpResult<super::RelativeParentOutput> {
        Ok(super::RelativeParentOutput {
            parent_value: "from-parent".to_string(),
        })
    }

    #[tool(output_schema = self::LocalNestedOutput)]
    pub fn with_self_output() -> McpResult<self::LocalNestedOutput> {
        Ok(self::LocalNestedOutput { local_count: 3 })
    }

    #[tool(output_schema = self::local_inline_output_schema())]
    pub fn with_self_inline_output() -> serde_json::Value {
        json!({ "inline_ok": true })
    }
}

#[test]
fn tool_output_schema_resolves_self_and_super_paths_at_declaration_site() {
    let parent_handler = relative_output_schema_nested::WithParentOutput;
    let parent_schema = parent_handler
        .output_schema()
        .expect("super:: typed output schema resolves");
    assert_eq!(
        parent_handler.definition().output_schema,
        Some(parent_schema.clone())
    );
    assert!(parent_schema["properties"].get("parent_value").is_some());
    assert_eq!(
        parent_handler.final_tool_error_structured_content(fastmcp_rust::ToolErrorKind::Handler),
        Some(json!({ "parent_value": "mapped-error" }))
    );

    let self_handler = relative_output_schema_nested::WithSelfOutput;
    let self_schema = self_handler
        .output_schema()
        .expect("self:: typed output schema resolves");
    assert_eq!(
        self_handler.definition().output_schema,
        Some(self_schema.clone())
    );
    assert!(self_schema["properties"].get("local_count").is_some());

    let inline_handler = relative_output_schema_nested::WithSelfInlineOutput;
    let inline_schema = inline_handler
        .output_schema()
        .expect("self:: inline output schema resolves");
    assert_eq!(
        inline_handler.definition().output_schema,
        Some(inline_schema.clone())
    );
    assert!(inline_schema["properties"].get("inline_ok").is_some());

    let ctx = McpContext::new(Cx::for_testing(), 1);
    let content = parent_handler.call(&ctx, json!({})).unwrap();
    assert!(
        matches!(
            content.as_slice(),
            [Content::Text { text }] if text == r#"{"parent_value":"from-parent"}"#
        ),
        "unexpected relative parent output content: {content:?}"
    );
}
