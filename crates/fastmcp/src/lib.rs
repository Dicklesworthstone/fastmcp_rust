//! FastMCP: cancel-aware MCP framework for Rust.
//!
//! FastMCP is a Rust implementation of the Model Context Protocol (MCP),
//! providing explicit cancellation, budget, server, and client surfaces.
//!
//! # Features
//!
//! - **Cancellation-aware**: Built on asupersync contexts and checkpoints
//! - **Simple**: Familiar API inspired by FastMCP (Python)
//! - **MCP tools/resources/prompts**: ergonomic macros and handler APIs
//!
//! # Protocol status (FND-01)
//!
//! **MCP 2026-07-28 support is under implementation and remains unverified.**
//!
//! **Aggregate MCP 2026-07-28 support is not claimed by FND-01.**
//! The primary public surface is [`modern`], which names the exact
//! `2026-07-28` vocabulary. Exact `2024-11-05` access is explicit through
//! `legacy_2024`. The root-level `PROTOCOL_VERSION` remains available for
//! existing exact-2024 consumers while they move to that module; it is not the
//! default selected by `auto::client_builder`.
//! Toolchain: pinned `nightly-2026-12-02` / rustc 1.102.0-nightly
//! (`rust-version = "1.100"`). Do not assume JWT/OIDC production readiness,
//! Redis Tasks, Apps media rendering, or aggregate release-gate evidence from
//! this façade alone.
//! Release publication remains quarantined; these crate docs do not supply
//! publication authority or provider-side release-safety evidence.
//!
//! # Quick Start
//!
//! `auto::ServerBuilder` serves MCP 2026-07-28 clients and the exact
//! 2024-11-05 `initialize` handshake today's hosts open with;
//! `modern::ServerBuilder` pins the 2026-07-28 era alone.
//!
//! ```ignore
//! use asupersync::runtime::{RuntimeBuilder, reactor::create_reactor};
//! use fastmcp_rust::{auto::ServerBuilder, prelude::*};
//!
//! #[tool]
//! async fn greet(ctx: &McpContext, name: String) -> McpResult<String> {
//!     ctx.checkpoint()?;
//!     Ok(format!("Hello, {name}!"))
//! }
//!
//! fn main() {
//!     let runtime = RuntimeBuilder::current_thread()
//!         .with_reactor(create_reactor().expect("create I/O reactor"))
//!         .blocking_threads(0, 16)
//!         .build()
//!         .expect("create application runtime");
//!     runtime.block_on(async {
//!         let cx = Cx::current().expect("application context");
//!         ServerBuilder::new("my-server", "1.0.0")
//!             .tool(Greet)
//!             .build()
//!             .run_stdio_with_cx(&cx)
//!             .await
//!     });
//! }
//! ```
//!
//! # Architecture
//!
//! FastMCP is organized into focused crates:
//!
//! - `fastmcp-core`: Core types and asupersync integration
//! - `fastmcp-protocol`: MCP protocol types and JSON-RPC
//! - `fastmcp-transport`: Transport implementations (stdio, SSE)
//! - `fastmcp-server`: Server implementation
//! - `fastmcp-client`: Client implementation
//! - `fastmcp-derive`: Procedural macros (#[tool], #[resource], #[prompt])
//!
//! # Role in the System
//!
//! This crate is the **public façade** of the workspace. It is published as
//! `fastmcp-rust` on crates.io and imported as `fastmcp_rust`. It re-exports the
//! pieces you need for day-to-day server and client development so that most
//! applications can depend on a single crate and write
//! `use fastmcp_rust::prelude::*;`. New code should name its policy explicitly
//! through `modern`, `auto`, or `legacy_2024` rather than inferring an
//! era from the historical root re-exports.
//!
//! Concretely, `fastmcp_rust` glues together:
//! - **Core runtime + context** from `fastmcp-core`
//! - **Protocol models** from `fastmcp-protocol`
//! - **Transports** from `fastmcp-transport`
//! - **Server/client** APIs from `fastmcp-server` and `fastmcp-client`
//! - **Macros** from `fastmcp-derive`
//!
//! # When to Use `fastmcp_rust`
//!
//! - **You are building an MCP server or client** and want the canonical,
//!   batteries-included API surface.
//! - **You want a single dependency** rather than wiring the sub-crates
//!   yourself.
//!
//! Use the sub-crates directly only when you need a narrower dependency surface
//! (for example, a custom transport that depends on `fastmcp-transport` but not
//! the full server stack).
//!
//! # Asupersync Integration
//!
//! FastMCP uses [asupersync](https://github.com/Dicklesworthstone/asupersync) for:
//!
//! - **Context propagation**: Requests carry an asupersync capability context
//! - **Cooperative cancellation**: Explicit checkpoints surface cancellation
//! - **Request budgets**: Deadline, poll, and cost limits travel with the context
//! - **Deterministic test support**: Asupersync's lab runtime is available to tests
//!
//! Applications own their top-level runtime. The facade deliberately does not
//! export a `block_on` convenience at either the crate root or through the
//! prelude:
//!
//! ```compile_fail
//! use fastmcp_rust::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! ```compile_fail
//! use fastmcp_rust::prelude::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! The curated `core` namespace likewise omits both the helper and its
//! implementation module:
//!
//! ```compile_fail
//! use fastmcp_rust::core::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! ```compile_fail
//! use fastmcp_rust::core::runtime::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! The crate ROOT omits the implementation module too. This spelling is listed
//! because the four above did not cover it and it is the one that regressed:
//! `f6a57876` forwarded `fastmcp_core::runtime` at the root to make
//! `CredentialIoLane::new` callable, which published the bridge through a path
//! no case here denied. The identity types that forward needed are now named
//! individually at the root, so the module itself is gone again:
//!
//! ```compile_fail
//! use fastmcp_rust::runtime::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! ```compile_fail
//! use fastmcp_rust::runtime::poll_on_cx;
//! # let _ = poll_on_cx;
//! ```
//!
//! The doc-hidden macro support route is also deliberately curated. It is not
//! a runtime construction API for downstream consumers:
//!
//! ```compile_fail
//! use fastmcp_rust::__private::core::block_on;
//! # let _ = block_on(async {});
//! ```
//!
//! ```compile_fail
//! use fastmcp_rust::__private::core::runtime::block_on;
//! # let _ = block_on(async {});
//! ```

#![forbid(unsafe_code)]
// Native transport and caller-owned test pump futures require deeper Send proofs.
#![recursion_limit = "256"]

// `proc-macro-crate` reports `FoundCrate::Itself` for every target belonging
// to this package, including examples and integration tests. Keep one
// canonical absolute self-name so macro expansion is correct in all of them.
extern crate self as fastmcp_rust;

/// Implementation paths used by FastMCP's procedural macros.
///
/// This is public because macro expansions live in downstream crates. It is
/// deliberately hidden from the supported application API: users should use
/// the facade re-exports above rather than couple themselves to these names.
#[doc(hidden)]
pub mod __private {
    /// Narrow vocabulary emitted by the external extension attribute.
    #[cfg(feature = "extension-authoring")]
    pub mod extensions {
        pub use fastmcp_core::McpResult;
        pub use fastmcp_server::BoxFuture;
        pub use fastmcp_server::extensions::authoring::{
            ExtensionBuilder, ExtensionContext, ExtensionDescriptor, ExtensionHandler,
            ExtensionNotification, ExtensionNotificationContext, ExtensionNotificationHandler,
            ExtensionRegistration, ExtensionRequestNotification,
        };
    }

    /// The exact core vocabulary emitted by the handler macros.
    ///
    /// Keep this list explicit. This namespace is reachable from downstream
    /// macro expansions, but it must not turn into a public alias for the
    /// whole core crate (which would expose its runtime adapter and
    /// `block_on` helper).
    pub mod core {
        pub use fastmcp_core::{
            Cx, McpContext, McpError, McpOutcome, McpResult, Outcome, cancelled,
        };
    }
    pub use serde_json;

    /// Macro-expansion server vocabulary.
    ///
    /// Proc macros only need handler traits and their result vocabulary. Do not
    /// expose the lower crate wholesale here: that would provide an unpinned
    /// `Server`/`ServerBuilder` construction route around the facade policy
    /// surfaces.
    pub mod server {
        pub use fastmcp_server::bidirectional;
        // All three `promote_legacy_*` helpers belong here because all three
        // handler macros expand to one. Only the tool helper was listed, and
        // the omission could not surface inside this workspace: Cargo gives an
        // integration target the package's own `[dependencies]`, and
        // `fastmcp-server` is one, so a facade test resolves the missing names
        // through the dependency and compiles. A consumer whose only
        // dependency is `fastmcp-rust` has no `fastmcp_server` in its extern
        // prelude, so `#[prompt]` and `#[resource]` failed to expand for the
        // one audience this module exists to serve. Same structural blind spot
        // that `tests/public_reexport_closure.rs` was written for.
        pub use fastmcp_server::{
            BoxFuture, FinalMethodOutcome, FinalResourceReadCacheHintProvenance, FinalToolOutcome,
            PromptHandler, ResourceHandler, ToolErrorKind, ToolExecutionMode, ToolHandler,
            promote_legacy_prompt_messages, promote_legacy_resource_contents,
            promote_legacy_tool_content,
        };
    }

    /// Macro-expansion protocol vocabulary.
    ///
    /// Proc macros need this stable path downstream, but it must not become an
    /// Apps-off bypass around the facade's public feature boundary.
    pub mod protocol {
        #[cfg(feature = "apps")]
        pub use fastmcp_protocol::common_types::{AbsoluteUri, OpenMetadata};
        // `#[tool]` and `#[derive(JsonSchema)]` expand to
        // `__private::protocol::schema::…`; the module is already public at the
        // facade root, so this widens nothing.
        pub use fastmcp_protocol::schema;
        pub use fastmcp_protocol::{
            CallToolResult, CompleteResult, Content, FinalCallToolResult, FinalGetPromptResult,
            FinalReadResourceResult, Icon, Prompt, PromptArgument, PromptMessage, Resource,
            ResourceContent, ResourceTemplate, ResultMeta, Tool, ToolAnnotations, UriTemplate,
            UriTemplatePart, common_types,
        };
        #[cfg(feature = "apps")]
        pub use fastmcp_protocol::{
            MAX_MCP_APPS_BRIDGE_IN_FLIGHT, MAX_MCP_APPS_BRIDGE_TEXT_BYTES,
            MCP_APPS_HOST_VIEW_PROTOCOL_VERSION, McpAppsBridgeError, McpAppsBridgeImplementation,
            McpAppsBridgeRequestId, McpAppsCancelledNotification, McpAppsDisplayModeParams,
            McpAppsDownloadContent, McpAppsDownloadFileParams, McpAppsHostCapabilities,
            McpAppsHostContext, McpAppsHostNotification, McpAppsHostRequest, McpAppsHostResponse,
            McpAppsHostToView, McpAppsInitializeParams, McpAppsInitializeResult, McpAppsListParams,
            McpAppsLogMessageNotification, McpAppsMessageParams, McpAppsMessageRole,
            McpAppsOpenLinkParams, McpAppsOperationResult, McpAppsPingParams,
            McpAppsProgressNotification, McpAppsResourceReadParams, McpAppsResourceTeardownParams,
            McpAppsSandboxSignal, McpAppsToolCallParams, McpAppsToolMetadata,
            McpAppsToolVisibility, McpAppsUpdateModelContextParams, McpAppsViewCapabilities,
            McpAppsViewNotification, McpAppsViewRequest, McpAppsViewResponse, McpAppsViewToHost,
        };
    }
}

/// Curated TLS credential, error, and acceptor types demanded by the facade's
/// native HTTPS server (`bind_secured_https` / `serve_secured_https`) and
/// private-CA client (`http_resource_root_certificate`) entry points.
pub mod tls {
    pub use asupersync::tls::{
        Certificate, CertificateChain, ClientAuth, PrivateKey, RootCertStore, TlsAcceptor,
        TlsAcceptorBuilder, TlsError,
    };
}

/// Re-export the runtime package used by the facade's deterministic lab
/// helpers. Production callers receive `Cx` directly from this facade and do
/// not need a test-internals runtime dependency.
#[cfg(feature = "testing-lab")]
pub use asupersync;

/// Curated supported client namespace for advanced consumers.
///
/// The root, `modern`, and `legacy_2024` exports are the ergonomic API.
/// This namespace intentionally mirrors only the client surface selected by
/// the facade. It is not a crate alias: in particular, enabling a dependency's
/// `websocket-experimental` feature cannot expose that caller-upgraded
/// experimental transport through `fastmcp_rust::client`.
pub mod client {
    /// Tasks client APIs are available only with the official Tasks extension.
    #[cfg(feature = "tasks")]
    pub use crate::FinalTaskStreamWatch;
    #[cfg(all(feature = "apps", feature = "tasks"))]
    pub use crate::McpAppsServerTaskPolicy;
    /// MCP Apps client APIs are available only with the Apps extension.
    #[cfg(all(feature = "apps", feature = "websocket-experimental"))]
    pub use crate::McpAppsWebSocketClientWirePolicy;
    #[cfg(all(feature = "websocket-experimental", feature = "tasks"))]
    pub use crate::WebSocketTaskSubscriptionOwner;
    pub use crate::{
        AsyncStdioClient, AsyncStdioClientBuilder, AsyncStdioExtensionEvent,
        AsyncStdioExtensionExecution, AsyncStdioRequestEvent, AsyncStdioRequestExecution,
        AsyncStdioSubscriptionEvent, AsyncStdioSubscriptionExecution, BoundedListPage,
        CachePartitionKey, CancellationRequested, Client, ClientBuilder, ClientHttpConnection,
        ClientHttpConnectionError, ClientHttpNegotiation, ClientHttpNegotiationDecision,
        ClientHttpNegotiationError, ClientHttpNegotiationState, ClientHttpResponse,
        ClientProtocolPlan, ClientProtocolPlanError, ClientSession, CollectedCatalog,
        CompletionContext, CompletionParams, CompletionReference, DEFAULT_FINAL_CACHE_CAPACITY,
        DEFAULT_FINAL_CACHE_MAX_BYTES, ExecutionTerminalReason, ExecutionTerminalRecord,
        ExecutionTerminalState, FinalCacheGeneration, FinalCacheInsert, FinalCacheKey,
        FinalCacheLookup, FinalCacheMiss, FinalCacheResultSet, FinalCacheStats,
        FinalCacheTtlDiagnostic, FinalResultCache, HttpClient, HttpClientError,
        HttpSubscriptionListener, HttpSubscriptionRecoveryError, HttpSubscriptionRecoveryPolicy,
        HttpSubscriptionWatch, HttpSubscriptionWatchEvent, ListPageLimits,
        MAX_FINAL_CACHE_CAPACITY, MAX_FINAL_CACHE_MAX_BYTES, MAX_HTTP_EXECUTION_REQUEST_BYTES,
        MAX_HTTP_IN_FLIGHT_EXECUTIONS, MAX_HTTP_RETAINED_EXECUTION_BYTES, MemoryClient,
        MemoryClientBuilder, MemoryExtensionEvent, MemoryExtensionExecution, MemoryRequestEvent,
        MemoryRequestExecution, MemorySubscriptionEvent, MemorySubscriptionExecution,
        ModernElicitationRequestHandler, ModernRootsRequestHandler, ModernSamplingRequestHandler,
        OpaquePagination, PaginationBounds, PendingRequestRecord, ProgressCallback, Request,
        RequestExecution, RequestExecutor, RequestTimeoutPolicy, RequestTimeoutSource,
        ReverseRequest, ReverseRequestCancellation, ReverseRequestFuture, ReverseRequestHandlers,
        RootsRequestHandler, SamplingRequestHandler, StdioRequestExecution, StdioRequestExecutor,
        StdioSubscriptionEvent, SubscriptionFilter, SubscriptionListenCollector,
        SubscriptionTimeoutPolicy,
    };
    pub use crate::{
        BearerBindingError, BoundBearerCredential, ConfigError, ConfigLoader, GatewayToolHeaders,
        HttpEndpointConfig, HttpEndpointConfigError, MAX_MODERN_HTTP_PROBE_BODY_BYTES,
        MAX_TOOL_HEADER_REQUEST_BYTES, MODERN_MCP_ACCEPT, MODERN_MCP_ACCEPT_ENCODING,
        MODERN_MCP_CONTENT_TYPE, McpConfig, ModernHttpClient, ModernHttpClientError,
        ModernHttpConnectOutcome, ModernHttpExecutor, ModernHttpExecutorError,
        ModernHttpExtensionEvent, ModernHttpExtensionExecution, ModernHttpFinalCoreEvent,
        ModernHttpFinalCoreListenError, ModernHttpRequest, ModernHttpRequestControl,
        ModernHttpRequestExecution, ModernHttpResponseKind, ModernHttpResponseMetadata,
        ModernHttpResponseStream, ModernHttpSseResponseStream,
        ModernHttpSubscriptionListenCollector, ModernHttpSubscriptionListenError,
        ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionListener,
        ModernHttpSubscriptionTermination, ReviewedToolHeaders, ServerConfig, SseEndOfStream,
        SseLimits, SseParseError, ToolHeaderDispatchError, claude_desktop_config_path,
        default_config_paths, validate_response_head,
    };
    #[cfg(feature = "tasks")]
    pub use crate::{
        FinalTask, FinalTaskCancellationHandle, FinalTaskCancellationState, FinalTaskDrivePolicy,
        FinalTaskDriver, FinalTaskHandle, FinalTaskInputResponses, FinalTaskStatusNotification,
        FinalTaskSubmission, FinalTaskSubmissionError, FinalTaskSubmissionEvent,
        FinalTaskSubmissionState, FinalTaskWaitOutcome, FinalTaskWaitPolicy, FinalTaskWatch,
        FinalTaskWatchEvent, FinalToolCallOutcome, FinalUpdateTaskResult,
        StdioTaskSubscriptionEvent,
    };
    /// Exact-2024 client staging is present only with the legacy adapter.
    #[cfg(feature = "legacy-2024-11-05")]
    pub use crate::{
        LegacyHttpRequest, LegacyHttpRequestCommit, LegacySseHttpClient, LegacySseHttpClientError,
    };
    #[cfg(feature = "apps")]
    pub use crate::{
        MAX_MCP_APPS_VIEW_HTML_BYTES, MAX_MCP_APPS_VIEW_HTML_TOKENS, McpAppsBridgeTransport,
        McpAppsCatalogBinding, McpAppsClientWirePolicy, McpAppsHost, McpAppsHostConfiguration,
        McpAppsHostError, McpAppsHostPolicy, McpAppsHostRequestOutcome,
        McpAppsHttpClientWirePolicy, McpAppsInMemoryHostTransport, McpAppsInMemoryViewTransport,
        McpAppsInMemoryWireHostTransport, McpAppsInMemoryWireViewTransport,
        McpAppsMemoryClientWirePolicy, McpAppsViewCallToolResult, McpAppsViewHtmlError,
        McpAppsViewTool, McpAppsViewToolsPage, McpAppsWireBridgeTransport, McpAppsWireHost,
        McpAppsWireHostCleanup, McpAppsWireHostConfiguration, McpAppsWireHostEffects,
        McpAppsWireHostPolicy, McpAppsWireHostResponse, McpAppsWireHostWithEffects,
        admit_mcp_apps_view_html, mcp_apps_in_memory_pair, mcp_apps_in_memory_wire_pair,
        validate_mcp_apps_view_html,
    };
    pub use crate::{ResourceSubscriptionRelations, SubscriptionListenRequest};
    #[cfg(unix)]
    pub use crate::{
        StdioInterruptedRequest, StdioProcessExit, StdioRecovery, StdioRestartError,
        StdioRestartPolicy, StdioSubscriptionRecovery, SupervisedStdioClient,
    };
    #[cfg(feature = "websocket-experimental")]
    pub use crate::{WebSocketCatalogSubscriptionOwner, WebSocketResponse};
    #[cfg(feature = "apps")]
    pub use fastmcp_client::mcp_apps;
    pub use fastmcp_client::{http_auth, http_executor, mcp_config, sse};
}

/// Curated core namespace for advanced consumers.
///
/// This retains the core context, error, limit, crypto, URI, and combinator
/// vocabulary without exposing the workspace-private runtime adapter. Runtime
/// construction remains an application responsibility; procedural macros use
/// the separate doc-hidden [`__private::core`] expansion path.
pub mod core {
    pub use fastmcp_core::trace::{
        BaggageForwardingLimits, MAX_BAGGAGE_BYTES, MAX_BAGGAGE_MEMBERS, MAX_TRACE_ORIGIN_BYTES,
        MAX_TRACE_POLICY_KEY_BYTES, MAX_TRACE_POLICY_KEYS, MAX_TRACE_POLICY_RULES,
        MAX_TRACE_SCOPE_BYTES, MAX_TRACEPARENT_BYTES, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_MEMBERS,
        OutboundTraceDecision, OutboundTracePolicy, TraceContext, TraceContextError,
        TraceContextRecovery, TraceEndpoint, TracePolicyDiagnostic, TracePolicyError,
        TracePolicyOutcome, TracePropagationRule, TraceTransport,
    };
    pub use fastmcp_core::{
        ABSOLUTE_URI_HARD_MAX_BYTES, AbsoluteUri, AbsoluteUriComponent, AbsoluteUriError,
        AbsoluteUriScheme, AccessToken, AdmissionController, AdmissionError, AdmissionPartition,
        AdmissionReservation, AuthContext, AuthorityErrorKind, AuthorizationFlowQuotaKey, Budget,
        CANONICAL_HTTP_URL_POLICY, CANONICAL_URL_HARD_MAX_BYTES, CancelledError, CanonicalHttpUrl,
        CanonicalHttpUrlError, CanonicalResourceId, CanonicalResourceIdError,
        CanonicalResourceIdPolicy, CanonicalUrlPolicy, CatalogChangePublisher,
        ClientCapabilityInfo, ClientImplementationInfo, ClientRoot, CryptoInputTooLongError, Cx,
        DEFAULT_ABSOLUTE_URI_MAX_BYTES, DEFAULT_CANCELLATION_REASON_MAX_BYTES,
        DEFAULT_CANONICAL_URL_MAX_BYTES, DEFAULT_CURSOR_MAX_BYTES, DEFAULT_JSON_RPC_MAX_BODY_BYTES,
        DEFAULT_LOGICAL_EXCHANGE_MAX_INPUTS, DEFAULT_LOGICAL_EXCHANGE_MAX_INPUTS_PER_ROUND,
        DEFAULT_LOGICAL_EXCHANGE_MAX_ROUNDS, DEFAULT_LOGICAL_EXCHANGE_MAX_STATE_BYTES,
        DEFAULT_LOGICAL_EXCHANGE_MAX_WALL_CLOCK, DEFAULT_METADATA_MAX_BYTES,
        DEFAULT_METADATA_MAX_ENTRIES, DEFAULT_URI_MAX_BYTES, DISABLED_PROMPTS_KEY,
        DISABLED_RESOURCES_KEY, DISABLED_TOOLS_KEY, DefaultPortPolicy, DotSegmentPolicy,
        EPHEMERAL_KEY_MATERIAL_BYTES, ElicitationAction, ElicitationMode, ElicitationRequest,
        ElicitationResponse, ElicitationSender, EphemeralKeyMaterial, FragmentPolicy,
        HARD_CANCELLATION_REASON_MAX_BYTES, HARD_CURSOR_MAX_BYTES, HARD_JSON_RPC_MAX_BODY_BYTES,
        HARD_LOGICAL_EXCHANGE_MAX_INPUTS, HARD_LOGICAL_EXCHANGE_MAX_INPUTS_PER_ROUND,
        HARD_LOGICAL_EXCHANGE_MAX_ROUNDS, HARD_LOGICAL_EXCHANGE_MAX_STATE_BYTES,
        HARD_LOGICAL_EXCHANGE_MAX_WALL_CLOCK, HARD_METADATA_MAX_BYTES, HARD_METADATA_MAX_ENTRIES,
        HARD_URI_MAX_BYTES, HMAC_SHA256_KEY_BYTES, HMAC_SHA256_TAG_BYTES, HmacSha256Key,
        HmacSha256Tag, HmacVerificationError, IdnaPolicy, IntoOutcome, LogicalExchangeBudget,
        LogicalExchangeBudgetError, LogicalExchangeBudgetResource, MAX_ACCESS_SCHEME_BYTES,
        MAX_ACCESS_TOKEN_BYTES, MAX_OPERATOR_PROMETHEUS_BYTES, MAX_PROMPT_GET_DEPTH,
        MAX_RESOURCE_READ_DEPTH, MAX_TOOL_CALL_DEPTH, McpCatalogKind, McpContext,
        McpContextLeaseGuard, McpError, McpErrorCode, McpLogLevel, McpOutcome,
        McpRequestCancellation, McpResult, NONCE_DOMAIN_MATERIAL_BYTES, NoOpElicitationSender,
        NoOpNotificationSender, NoOpSamplingSender, NonceDomainMaterial, NotificationSender,
        OPERATOR_PROMETHEUS_CONTENT_TYPE, OPERATOR_PROMETHEUS_SCHEMA_VERSION,
        OperatorConnectionCapacity, OperatorConnectionCounters, OperatorCorrelationCapacity,
        OperatorExecutorCapacity, OperatorExecutorSnapshot, OperatorExecutorState,
        OperatorHttpConnections, OperatorLifecycle, OperatorMetricsError, OperatorOutputCapacity,
        OperatorOutputCounters, OperatorProfile, OperatorReadiness, OperatorReason,
        OperatorRequestCapacity, OperatorSnapshot, OperatorSnapshotError, OperatorSnapshotSource,
        OperatorStdioOutput, OperatorStdioSnapshot, OperatorTaskExecution, OperatorTaskRetention,
        OperatorTaskSnapshot, OperatorTaskStates, OperatorTaskStorage, OperatorTaskStore, Outcome,
        OutcomeExt, PROTOCOL_LIMITS_INITIAL_GENERATION, ParseDurationError, PercentEncodingPolicy,
        PreAuthSourceBucketKey, ProgressReporter, PromptCaller, PromptGetResult, PromptMessageItem,
        PromptMessageRole, ProtocolLimit, ProtocolLimits, ProtocolLimitsBuilder,
        ProtocolLimitsError, QueryPolicy, QuotaPartitionKey, RandomDrawError, RegionId,
        ResourceContentItem, ResourceEndpointPathPolicy, ResourceReadResult, ResourceReader,
        ResultExt, RootsProvider, SECURITY_IDENTIFIER_BYTES, SHA256_DIGEST_BYTES,
        SamplingIncludeContext, SamplingMessageContent, SamplingModelHint,
        SamplingModelPreferences, SamplingRequest, SamplingRequestMessage, SamplingResponse,
        SamplingRole, SamplingSender, SamplingStopReason, SchemeHostCasePolicy, Scope,
        SealedAdmissionKeyError, SecurityIdentifier, ServerCapabilityInfo, SessionState,
        Sha256Digest, SyntaxViolationPolicy, TaskId, ToolCallResult, ToolCaller, ToolContentItem,
        TrailingSlashPolicy, UriComponentState, UserinfoPolicy, WEBSOCKET_MASK_BYTES,
        WebSocketMask, cancelled, draw_ephemeral_key_material, draw_hmac_sha256_key,
        draw_nonce_domain_material, draw_security_identifier, draw_websocket_mask, err, ok,
        parse_duration, sha256_bounded,
    };
    pub use fastmcp_core::{combinator, crypto, limits, logging, persistent, restore, trace, uri};
}
pub use fastmcp_derive as derive;
/// Curated core protocol namespaces for advanced consumers.
///
/// This is intentionally not a crate alias. Optional extension vocabulary is
/// gated by the facade feature that exposes it, even when another dependency
/// enables that feature on `fastmcp-protocol` itself.
pub mod protocol {
    pub use fastmcp_protocol::{
        common_types, methods, protocol_policy, protocol_version, schema, uri_template,
    };

    /// Curated final server-discovery vocabulary.
    ///
    /// The component's implementation module remains private; this facade
    /// namespace exposes only its supported public protocol types.
    pub mod server_discovery {
        pub use fastmcp_protocol::{
            DiscoveryCacheHints, MAX_SERVER_INSTRUCTIONS_BYTES, SERVER_DISCOVER_METHOD,
            SERVER_DISCOVER_SERVER_INFO_META_KEY, SERVER_DISCOVER_SUPPORTED_VERSIONS,
            ServerBehavior, ServerBehaviorRegistry, ServerDiscoverCapabilities,
            ServerDiscoverRequest, ServerDiscoverResult, ServerDiscoveryError,
            ServerInstructionError, ServerInstructions,
        };
    }

    /// Curated extension negotiation vocabulary.
    ///
    /// Apps vocabulary is available only when the facade's `apps` feature is
    /// enabled; see [`crate::modern::extensions`] for the same modern surface.
    pub use crate::modern::extensions;
}
/// Curated server internals for advanced integrations.
///
/// This module intentionally omits the lower-crate `Server` and
/// `ServerBuilder` constructors. Construct a public server through
/// [`modern::server_builder`] or [`legacy_2024::server_builder`] instead, so
/// the protocol policy is fixed before application configuration begins.
pub mod server {
    #[cfg(all(feature = "proxy", feature = "websocket-experimental"))]
    pub use fastmcp_server::ProxyWebSocketClient;
    pub use fastmcp_server::ResourceSubscriptionMatcher;
    #[cfg(feature = "enterprise-auth")]
    pub use fastmcp_server::auth::enterprise::{
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseAuthProvider,
        EnterpriseResourceConfiguration, EnterpriseResourceError, EnterpriseResourcePolicy,
    };
    pub use fastmcp_server::bidirectional;
    pub use fastmcp_server::http_admission;
    pub use fastmcp_server::http_admission::HttpAdmissionLimits;
    pub use fastmcp_server::http_admission::security::endpoint::listener::{
        BoundSecuredHttpServer, SecuredHttpIoLimits,
    };
    pub use fastmcp_server::http_admission::security::endpoint::revalidation::{
        SseAuthorizationError, SseRevalidationPolicy,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::request::operation::{
        OperationScopePolicy, OperationScopePolicyError, OperationScopeRejection, ScopedOperation,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::request::{
        ScopeRequestPolicy, ScopeRequestPolicyError, ScopeRequestRejection,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::{
        RequiredScopes, ScopeImplicationPolicy, ScopePolicyAuthProvider, ScopePolicyError,
    };
    pub use fastmcp_server::http_admission::security::{HttpSecurityError, HttpSecurityPolicy};
    #[cfg(feature = "legacy-2024-11-05")]
    pub use fastmcp_server::legacy_2024;
    pub use fastmcp_server::{
        AllowAllAuthProvider, AuthFuture, AuthProvider, AuthRequest, BannerStyle,
        BidirectionalSenders, BoundHttpServer, BoundStdioServer, BoxFuture, CompletionHandler,
        ConsoleConfig, DuplicateBehavior, ExtensionHandler, ExtensionHandlerInvocationError,
        ExtensionHandlerKey, ExtensionHandlerLookupError, ExtensionHandlerRegistrationError,
        ExtensionHandlerRegistry, FinalElicitation, FinalElicitationContextExt, FinalMethodOutcome,
        FinalResourceReadCacheHintProvenance, FinalRoots, FinalRootsContextExt, FinalSampling,
        FinalSamplingContextExt, FinalSubscriptionPublisher, FinalToolOutcome,
        FinalToolSchemaAuthority, HttpConnectionAdmissionError, HttpConnectionAdmissionPermit,
        HttpConnectionAdmissionProbe, HttpMetricsConfig, HttpNonquiescentShutdown,
        HttpOperatorHandle, HttpServerConfig, HttpServerShutdown, HttpShutdownSettlement,
        InboundRequestContext, InboundRequestTransport, LifespanHooks, LoggingConfig,
        MAX_OPERATOR_PROMETHEUS_BYTES, Middleware, MiddlewareDecision, ModernConnection,
        MountResult, NotificationSender, OPERATOR_PROMETHEUS_CONTENT_TYPE,
        OPERATOR_PROMETHEUS_SCHEMA_VERSION, OperatorConnectionCapacity, OperatorConnectionCounters,
        OperatorLifecycle, OperatorMetricsError, OperatorOutputCapacity, OperatorOutputCounters,
        OperatorProfile, OperatorReadiness, OperatorReason, OperatorSnapshot,
        OperatorSnapshotError, OperatorSnapshotSource, OperatorStdioOutput, OperatorStdioSnapshot,
        PendingRequests, ProgressNotificationSender, PromptHandler, RequestSender, ResourceHandler,
        Router, ServerExtensionConfigurationError, ServerHttpEndpoint, ServerHttpEndpointError,
        ServerHttpEndpointResponse, ServerHttpRequestCancellation, ServerHttpSession,
        ServerHttpSseResponse, ServerLaunchPolicyError, ServerStats, Session, StaticTokenVerifier,
        StatsSnapshot, StdioOperatorHandle, SubscriptionListenHandle, TagFilters,
        TokenAuthProvider, TokenVerifier, ToolErrorKind, ToolExecutionMode, ToolHandler,
        TrafficVerbosity, TransportElicitationSender, TransportRootsProvider,
        TransportSamplingSender, UriParams, caching, create_context_with_progress,
        create_context_with_progress_and_senders, oauth, oidc, providers, rate_limiting, transform,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_server::{
        ApplicationTaskSupervisor, AuthorizedTaskServiceRunner, DEFAULT_IN_MEMORY_FINAL_TASKS,
        FileFinalTaskStore, FileFinalTaskStoreConfig, FileTaskReauthorizationPage,
        FinalTaskAcceptedInput, FinalTaskAccessMetadata, FinalTaskApplicationControlAdmission,
        FinalTaskCreationAdmission, FinalTaskExecutionBudget, FinalTaskExecutionLimits,
        FinalTaskInitialWork, FinalTaskNotificationEmitter, FinalTaskOperation,
        FinalTaskRequestControlAdmission, FinalTaskRetentionAdmission, FinalTaskRetentionAuthority,
        FinalTaskRetentionDeadline, FinalTaskRetirementAdmission, FinalTaskRuntime,
        FinalTaskRuntimeConfig, FinalTaskSnapshot, FinalTaskStore, FinalTaskStoreFuture,
        FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff, FinalTaskWorkDescriptor,
        FinalTaskWorkerAdmission, InMemoryFinalTaskStore, TaskAccessAction, TaskAccessAuthorizer,
        TaskExecutionAuthorizer, TaskOperatorHandle, TaskRetentionAdministrator,
        TaskRetentionAuditPage, TaskRetentionAuthorization, TaskRetentionPolicy,
        TaskRetentionReason, TaskRetentionReceipt, TaskRetentionReclamation, TaskRetentionTarget,
    };
    /// WebSocket server listener and lifecycle APIs.
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_server::{
        AsyncWsServerTransport, BoundWebSocketServer, WebSocketNonquiescentShutdown,
        WebSocketServerShutdown,
    };
    #[cfg(feature = "proxy")]
    pub use fastmcp_server::{
        FinalProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyCatalog,
        ProxyCatalogCacheHint, ProxyClient, ProxyFinalCatalog, ProxyHttpUpstreamConfig,
        ProxyMemoryClient, ProxyPromptCatalog, ProxyResourceCatalog, ProxyResourceTemplateCatalog,
        ProxyToolCatalog, ProxyTypedCatalog, ProxyUpstreamAdapter, ProxyUpstreamBinding,
        ProxyUpstreamBindingRegistry,
    };
    #[cfg(all(feature = "proxy", feature = "tasks"))]
    pub use fastmcp_server::{
        ProxyFinalTaskListener, ProxyFinalTaskListenerEvent, ProxyTaskCleanupOutcome,
        ProxyTaskLimits, ProxyTaskOrphanAudit, ProxyTaskOrphanReason, ProxyTaskRetentionPolicy,
    };
}

/// Serialization traits and derives for facade-only typed consumers.
/// Use `#[serde(crate = "fastmcp_rust::serde")]` with re-exported derives,
/// replacing `fastmcp_rust` with the dependency alias when it is renamed.
pub use serde;

/// JSON values and objects used by the protocol's schema-open and exact legacy
/// adapter surfaces. Re-exporting these keeps one-crate consumers from having
/// to name FastMCP's transitive serialization crate to implement an adapter.
pub use serde_json::{self, Map as JsonMap, Value as JsonValue, json};

#[cfg(feature = "testing-lab")]
pub use asupersync::{LabConfig, LabRuntime};

// Re-export core types
pub use fastmcp_core::{
    AccessToken, AuthContext, Budget, CancelledError, CatalogChangePublisher, ClientCapabilityInfo,
    ClientImplementationInfo, ClientRoot, Cx, ElicitationAction, ElicitationMode,
    ElicitationRequest, ElicitationResponse, ElicitationSender, IntoOutcome, MAX_PROMPT_GET_DEPTH,
    MAX_RESOURCE_READ_DEPTH, MAX_TOOL_CALL_DEPTH, McpCatalogKind, McpContext, McpContextLeaseGuard,
    McpError, McpErrorCode, McpLogLevel, McpOutcome, McpRequestCancellation, McpResult,
    NoOpElicitationSender, NoOpNotificationSender, NoOpSamplingSender, Outcome, OutcomeExt,
    ProgressReporter, PromptCaller, PromptGetResult, PromptMessageItem, PromptMessageRole,
    RegionId, ResourceContentItem, ResourceReadResult, ResourceReader, ResultExt, RootsProvider,
    SamplingIncludeContext, SamplingMessageContent, SamplingModelHint, SamplingModelPreferences,
    SamplingRequest, SamplingRequestMessage, SamplingResponse, SamplingRole, SamplingSender,
    SamplingStopReason, Scope, ServerCapabilityInfo, TaskId, ToolCallResult, ToolCaller,
    ToolContentItem, cancelled, err, ok,
};
pub use fastmcp_core::{
    AdmissionController, AdmissionError, AdmissionPartition, AdmissionReservation,
    AuthorizationFlowQuotaKey, DEFAULT_CANCELLATION_REASON_MAX_BYTES, DEFAULT_CURSOR_MAX_BYTES,
    DEFAULT_JSON_RPC_MAX_BODY_BYTES, DEFAULT_LOGICAL_EXCHANGE_MAX_INPUTS,
    DEFAULT_LOGICAL_EXCHANGE_MAX_INPUTS_PER_ROUND, DEFAULT_LOGICAL_EXCHANGE_MAX_ROUNDS,
    DEFAULT_LOGICAL_EXCHANGE_MAX_STATE_BYTES, DEFAULT_LOGICAL_EXCHANGE_MAX_WALL_CLOCK,
    DEFAULT_METADATA_MAX_BYTES, DEFAULT_METADATA_MAX_ENTRIES, DEFAULT_URI_MAX_BYTES,
    DISABLED_PROMPTS_KEY, DISABLED_RESOURCES_KEY, DISABLED_TOOLS_KEY,
    HARD_CANCELLATION_REASON_MAX_BYTES, HARD_CURSOR_MAX_BYTES, HARD_JSON_RPC_MAX_BODY_BYTES,
    HARD_LOGICAL_EXCHANGE_MAX_INPUTS, HARD_LOGICAL_EXCHANGE_MAX_INPUTS_PER_ROUND,
    HARD_LOGICAL_EXCHANGE_MAX_ROUNDS, HARD_LOGICAL_EXCHANGE_MAX_STATE_BYTES,
    HARD_LOGICAL_EXCHANGE_MAX_WALL_CLOCK, HARD_METADATA_MAX_BYTES, HARD_METADATA_MAX_ENTRIES,
    HARD_URI_MAX_BYTES, LogicalExchangeBudget, LogicalExchangeBudgetError,
    LogicalExchangeBudgetResource, MAX_ACCESS_SCHEME_BYTES, MAX_ACCESS_TOKEN_BYTES,
    PROTOCOL_LIMITS_INITIAL_GENERATION, ParseDurationError, PreAuthSourceBucketKey, ProtocolLimit,
    ProtocolLimits, ProtocolLimitsBuilder, ProtocolLimitsError, QuotaPartitionKey,
    SealedAdmissionKeyError, SessionState, parse_duration,
};
pub use fastmcp_core::{
    OperatorCorrelationCapacity, OperatorExecutorCapacity, OperatorExecutorSnapshot,
    OperatorExecutorState, OperatorHttpConnections, OperatorRequestCapacity, OperatorTaskExecution,
    OperatorTaskRetention, OperatorTaskSnapshot, OperatorTaskStates, OperatorTaskStorage,
    OperatorTaskStore,
};
// The established root `NotificationSender` is the server router callback;
// expose the McpContext progress capability without changing that legacy name.
pub use fastmcp_core::NotificationSender as ContextNotificationSender;

// FND-01: sealed crypto + URI primitives live in core (no ambient sha2/hmac/getrandom edges).
pub use fastmcp_core::{
    ABSOLUTE_URI_HARD_MAX_BYTES, AbsoluteUri, AbsoluteUriComponent, AbsoluteUriError,
    AbsoluteUriScheme, AuthorityErrorKind, CANONICAL_HTTP_URL_POLICY, CANONICAL_URL_HARD_MAX_BYTES,
    CanonicalHttpUrl, CanonicalHttpUrlError, CanonicalResourceId, CanonicalResourceIdError,
    CanonicalResourceIdPolicy, CanonicalUrlPolicy, CryptoInputTooLongError,
    DEFAULT_ABSOLUTE_URI_MAX_BYTES, DEFAULT_CANONICAL_URL_MAX_BYTES, DefaultPortPolicy,
    DotSegmentPolicy, EPHEMERAL_KEY_MATERIAL_BYTES, EphemeralKeyMaterial, FragmentPolicy,
    HMAC_SHA256_KEY_BYTES, HMAC_SHA256_TAG_BYTES, HmacSha256Key, HmacSha256Tag,
    HmacVerificationError, IdnaPolicy, NONCE_DOMAIN_MATERIAL_BYTES, NonceDomainMaterial,
    PercentEncodingPolicy, QueryPolicy, RandomDrawError, ResourceEndpointPathPolicy,
    SECURITY_IDENTIFIER_BYTES, SHA256_DIGEST_BYTES, SchemeHostCasePolicy, SecurityIdentifier,
    Sha256Digest, SyntaxViolationPolicy, TrailingSlashPolicy, UriComponentState, UserinfoPolicy,
    WEBSOCKET_MASK_BYTES, WebSocketMask, draw_ephemeral_key_material, draw_hmac_sha256_key,
    draw_nonce_domain_material, draw_security_identifier, draw_websocket_mask, sha256_bounded,
};

// Module re-exports for namespaced access (`fastmcp_rust::crypto`, `fastmcp_rust::uri`).
pub use fastmcp_core::{crypto, uri};

/// External protected-record transactions and restore recovery providers.
pub use fastmcp_core::{persistent, restore};

// Re-export logging module
pub use fastmcp_core::logging;

// `partition` and `runtime` are forwarded because this facade ALREADY forwards
// `fastmcp_client::http_auth`, and public signatures inside that tree demand
// types declared in these two modules:
//   `http_auth::oauth::persistence::OAuthRefreshStore::open` takes
//     `&CredentialStoreKey` (and `CredentialStoreKey::derive` in turn needs
//     `PartitionDescriptor` and returns `SealedAdmissionKeyError`),
//   `http_auth::managed::tasks::watch::checkpoint::resume` takes
//     `&DurableOwnerKey`, and
//   `http_auth::secure_file::slot::coordinator::asynchronous::CredentialIoLane::new`
//     takes `&ProcessGenerationGuard`.
// Every one of those is obtainable ONLY through an associated function
// (`derive`, `install`), never returned by a reachable method, so a caller has
// to be able to WRITE the name. Without this a consumer could reach those
// constructors through the facade but not call them without adding a direct
// dependency on `fastmcp-core` — the same defect `PartitionAuthorization`
// already had, fixed one parameter at a time until this closed the family.
//
// `partition` is forwarded as a module; the process-generation types are
// forwarded BY NAME. `f6a57876` forwarded `runtime` as a module too, by
// analogy with the `{combinator, crypto, limits, logging, uri}` forward above,
// and that analogy does not hold: FND-01's facade route pattern carries
// `forbid=runtime|block_on|...` as literal text, the sibling mutant test
// rejects `pub use fastmcp_core::runtime;` by name, and the verifier resolves
// every `fastmcp_core::runtime::X` to the member `runtime`, so no path through
// that module can satisfy the rule. Forwarding the module also published
// `block_on`, `poll_on_cx` and `enter_blocking_lane` — the blocking runtime
// bridge the curated `core` namespace above exists to withhold, in a project
// whose contract is that the consumer owns the runtime. These seven names are
// the identity half and carry no runtime authority.
pub use fastmcp_core::partition;
pub use fastmcp_core::{
    ExternalEpoch, ProcessBoundToken, ProcessGeneration, ProcessGenerationError,
    ProcessGenerationGuard, SNAPSHOT_CLONE_IS_DETECTABLE, SnapshotCloneStance,
};

// Re-export protocol types shared by both eras. Exact legacy initialization
// types live in `legacy_2024`; modern discovery types live in `modern`.
pub use fastmcp_protocol::{
    CallToolParams, CallToolResult, ClientCapabilities, ClientInfo, ClientIngressFailureScope,
    CompletionsCapability, Content, CorrelationKey, ElicitationCapability,
    FormElicitationCapability, GetPromptParams, GetPromptResult, JSONRPC_VERSION,
    JsonRpcAdmissionError, JsonRpcEndpointRole, JsonRpcError, JsonRpcMessage,
    JsonRpcMessageDirection, JsonRpcRequest, JsonRpcResponse, JsonRpcResponseAdmission,
    ListPromptsParams, ListPromptsResult, ListResourceTemplatesParams, ListResourceTemplatesResult,
    ListResourcesParams, ListResourcesResult, ListToolsParams, ListToolsResult, LogLevel,
    MAX_JSONRPC_STRING_ID_ENCODED_BYTES, MAX_RAW_JSON_AGGREGATE_NUMBER_BYTES,
    MAX_RAW_JSON_CONTAINER_ENTRIES, MAX_RAW_JSON_EXPONENT, MAX_RAW_JSON_NESTING_DEPTH,
    MAX_RAW_JSON_NUMBER_BYTES, ProgressMarker, Prompt, PromptArgument, PromptMessage,
    RawJsonAdmissionError, RawJsonRpcDisposition, ReadResourceParams, ReadResourceResult,
    RequestId, Resource, ResourceContent, ResourceTemplate, ResourcesCapability, Role, Root,
    RootsCapability, SamplingCapability, ServerCapabilities, ServerInfo, SubscribeResourceParams,
    Tool, ToolAnnotations, ToolsCapability, UncorrelatedJsonRpcErrorResponse,
    UnsubscribeResourceParams, UrlElicitationCapability, admit_raw_jsonrpc_document,
    decode_strict_jsonrpc_message, decode_strict_jsonrpc_response, dispose_raw_jsonrpc_failure,
};
#[cfg(feature = "apps")]
pub use fastmcp_protocol::{
    MAX_MCP_APPS_BRIDGE_IN_FLIGHT, MAX_MCP_APPS_BRIDGE_TEXT_BYTES,
    MCP_APPS_HOST_VIEW_PROTOCOL_VERSION, McpAppsBridgeError, McpAppsBridgeImplementation,
    McpAppsBridgeRequestId, McpAppsCancelledNotification, McpAppsDisplayModeParams,
    McpAppsDownloadContent, McpAppsDownloadFileParams, McpAppsHostCapabilities, McpAppsHostContext,
    McpAppsHostNotification, McpAppsHostRequest, McpAppsHostResponse, McpAppsHostToView,
    McpAppsInitializeParams, McpAppsInitializeResult, McpAppsListParams,
    McpAppsLogMessageNotification, McpAppsMessageParams, McpAppsMessageRole, McpAppsOpenLinkParams,
    McpAppsOperationResult, McpAppsPingParams, McpAppsProgressNotification,
    McpAppsResourceReadParams, McpAppsResourceTeardownParams, McpAppsRoutedMethod,
    McpAppsSamplingCapability, McpAppsSamplingParams, McpAppsSamplingResult, McpAppsSandboxSignal,
    McpAppsToolCallParams, McpAppsUpdateModelContextParams, McpAppsViewCapabilities,
    McpAppsViewNotification, McpAppsViewRequest, McpAppsViewResponse, McpAppsViewToHost,
};

pub use fastmcp_core::trace::{
    BaggageForwardingLimits, MAX_BAGGAGE_BYTES, MAX_BAGGAGE_MEMBERS, MAX_TRACE_ORIGIN_BYTES,
    MAX_TRACE_POLICY_KEY_BYTES, MAX_TRACE_POLICY_KEYS, MAX_TRACE_POLICY_RULES,
    MAX_TRACE_SCOPE_BYTES, MAX_TRACEPARENT_BYTES, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_MEMBERS,
    OutboundTraceDecision, OutboundTracePolicy, TraceContextError, TraceContextRecovery,
    TraceEndpoint, TracePolicyDiagnostic, TracePolicyError, TracePolicyOutcome,
    TracePropagationRule, TraceTransport,
};
/// Bounded public-JWKS and external-signer primitives for the opt-in OIDC
/// server profile. These APIs intentionally contain no private key material.
#[cfg(feature = "builtin-auth-server")]
pub use fastmcp_protocol::jose;
pub use fastmcp_protocol::{
    MAX_URI_TEMPLATE_BYTES, MAX_URI_TEMPLATE_COMPOSITE_ITEMS,
    MAX_URI_TEMPLATE_EXPANSION_OUTPUT_BYTES, MAX_URI_TEMPLATE_EXPRESSIONS, MAX_URI_TEMPLATE_PARTS,
    MAX_URI_TEMPLATE_PREFIX_LENGTH, MAX_URI_TEMPLATE_VALUE_BYTES,
    MAX_URI_TEMPLATE_VARIABLE_NAME_BYTES, MAX_URI_TEMPLATE_VARIABLES_PER_EXPRESSION,
    ReversibleResourceTemplate, TemplateValue, TemplateValues, UriTemplate, UriTemplateError,
    UriTemplateExpansionLimits, UriTemplateExpression, UriTemplateModifier, UriTemplateOperator,
    UriTemplatePart,
};
pub use fastmcp_protocol::{common_types, http_headers, methods, protocol_policy};
pub use modern::extensions;
// Final common wire vocabulary. `FinalAbsoluteUri` avoids colliding with the
// established core URI type; `modern::AbsoluteUri` retains the exact name.
pub use fastmcp_protocol::common_types::{
    AbsoluteUri as FinalAbsoluteUri, AnnotationAudience, Annotations, CancellationNotification,
    CancellationRequestId, CommonTypeError, CommonWireDirection, ContentBlock,
    EmbeddedResourceContents, ExactNonNegativeJsonNumber, FinalCommonTypesSchema, IconTheme,
    Implementation, JsonInteger, LoggingLevel, MAX_ABSOLUTE_URI_BYTES,
    MAX_CANCELLATION_REASON_BYTES as MAX_FINAL_CANCELLATION_REASON_BYTES,
    MAX_CONTENT_ENCODED_BYTES, MAX_CURSOR_BYTES, MAX_ICON_DATA_URI_DECODED_BYTES,
    MAX_ICON_DATA_URI_ENCODED_BYTES, MAX_ICON_DATA_URI_PREFIX_BYTES, MAX_ICON_SIZE_BYTES,
    MAX_ICON_SIZE_ENTRIES, MAX_METADATA_ENTRIES, MAX_METADATA_KEY_BYTES, MAX_METADATA_VALUE_BYTES,
    MAX_TRACE_FIELD_BYTES, OpaqueCursor, OpenMetadata, RawIcon, RawIconSourceUri, ResourceLink,
    SamplingContentBlock, TraceContext, UntrustedCancellationReason,
};

// Final typed core dispatch, result vocabulary, and bounded exact-JSON helpers.
pub use fastmcp_protocol::methods::Final2026Peer;
pub use fastmcp_protocol::{
    CacheScope, CacheTtl, CacheTtlConversionError, CacheableResult, CancellationSender,
    CancellationWireCodecError, CancellationWireMessage, ClientNotification, CompleteResult,
    CompleteResultPayload, CoreDispatchError, CoreRequest, CoreResult,
    CoreResultDiscriminatorPolicy, DecodedResult, ElicitAction, ElicitCompleteNotificationParams,
    ElicitContentValue, ElicitMode, ElicitRequestFormParams, ElicitRequestParams,
    ElicitRequestUrlParams, ElicitRequestedSchema, ElicitResult, ElicitationRequiredErrorData,
    ExactJsonMember, ExactJsonObject, ExactJsonValue, FINAL_CLIENT_CAPABILITIES_META_KEY,
    FINAL_CLIENT_INFO_META_KEY, FINAL_PROTOCOL_VERSION_META_KEY, FINAL_SERVER_INFO_META_KEY,
    FinalArguments, FinalCallToolParams, FinalCallToolResult, FinalCancelledNotificationParams,
    FinalCompletionArgument, FinalCompletionContext, FinalCompletionParams,
    FinalCompletionReference, FinalCompletionResult, FinalCompletionValues, FinalCoreRequest,
    FinalCoreResult, FinalCreateMessageInputRequiredResult, FinalCreateMessageParams,
    FinalCreateMessageResult, FinalEmbeddedCreateMessageParams, FinalEmbeddedElicitationParams,
    FinalEmbeddedElicitationResult, FinalEmbeddedFormElicitationParams, FinalEmbeddedInputKind,
    FinalEmbeddedInputRequest, FinalEmbeddedInputResponse, FinalEmbeddedRootsListParams,
    FinalEmbeddedRootsListResult, FinalEmbeddedUrlElicitationParams, FinalEmptyNotificationParams,
    FinalEmptyParams, FinalEmptyResult, FinalGetPromptParams, FinalGetPromptResult,
    FinalInputRequiredResultType, FinalInputResponseCorrelationError, FinalInputResponses,
    FinalListParams, FinalListPromptsResult, FinalListResourceTemplatesResult,
    FinalListResourcesResult, FinalListToolsResult, FinalLogMessageParams, FinalNotificationError,
    FinalProgressNotificationParams, FinalPromptMessage, FinalReadResourceParams,
    FinalReadResourceResult, FinalRequestMeta, FinalResourceUpdatedNotificationParams,
    FinalSubscriptionsAcknowledgedNotificationParams, FinalSubscriptionsListenParams,
    FinalSubscriptionsListenResult, IncludeContext, InputRequiredResult, LegacyCoreRequest,
    LegacyCoreResult, LegacyEmptyResult, MAX_RESULT_CONTAINER_MEMBERS, MAX_RESULT_DEPTH,
    MAX_RESULT_ENCODED_BYTES, MAX_RESULT_NUMBER_BYTES, MAX_RESULT_STRING_BYTES, MetadataView,
    PaginatedResult, RawResultEnvelope, ResultDecodeError, ResultDecodeErrorKind,
    ResultDiscriminatorDecision, ResultDiscriminatorPolicy, ResultMeta, ResultPeerDiagnostic,
    ResultPeerEra, ServerNotification, TypedCompleteMembers, UnknownResultMembers,
    decode_peer_result, decode_peer_result_for_era, decode_typed_complete, encode_complete_result,
    encode_result, exact_json_from_serde, exact_json_to_serde, parse_exact_json,
};

// Exact final component and sampling models. These are deliberately separate
// from their legacy equivalents because their wire members differ.
pub use fastmcp_protocol::{
    FinalBaseMetadata, FinalPrompt, FinalPromptArgument, FinalResource, FinalResourceTemplate,
    FinalSamplingMessage, FinalSamplingMessageContent, FinalSamplingMessageContentBlock, FinalTool,
    FinalToolAnnotations, FinalToolChoice, FinalToolChoiceMode, ModelHint, ModelPreferences,
    StopReason,
};

// Final MCP Apps metadata, lifecycle, and result-projection vocabulary.
#[cfg(feature = "apps")]
pub use fastmcp_protocol::{
    MAX_MCP_APPS_CSP_DOMAIN_BYTES, MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE,
    MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES, MAX_MCP_APPS_UI_METADATA_MEMBERS,
    MCP_APPS_DEPRECATED_RESOURCE_URI_METADATA_KEY, MCP_APPS_UI_METADATA_KEY, McpAppsCspDirective,
    McpAppsCspMode, McpAppsCspSource, McpAppsDisplayMode, McpAppsLifecycleError,
    McpAppsMetadataError, McpAppsResourceBinding, McpAppsResourceBindingError, McpAppsResourceCsp,
    McpAppsResourceMetadata, McpAppsResourcePermission, McpAppsResourcePermissions,
    McpAppsResourceRead, McpAppsResultProjectionError, McpAppsSandboxHostPolicy,
    McpAppsSandboxPermission, McpAppsSandboxPolicy, McpAppsSandboxPolicyError, McpAppsToolMetadata,
    McpAppsToolResult, McpAppsToolVisibility, McpAppsViewLifecycle,
    project_final_core_tools_call_result,
};

// Final extension vocabulary.
pub use fastmcp_protocol::extensions::{
    ClientExtensionDiscovery, EffectiveExtensionSettings, ExtensionDescriptor,
    ExtensionDescriptorRegistry, ExtensionDirection, ExtensionDiscovery, ExtensionDispatchError,
    ExtensionFallbackPolicy, ExtensionHttpEraDisposition, ExtensionId, ExtensionInactiveReason,
    ExtensionLocalEnablement, ExtensionMethodDescriptor, ExtensionNegotiationError,
    ExtensionNegotiationResolver, ExtensionNotificationDescriptor, ExtensionPeer,
    ExtensionRegistryError, ExtensionRegistryReceipt, ExtensionRoutingHeaderDescriptor,
    ExtensionSettings, ExtensionSettingsCompatibilityResolver, ExtensionSettingsResolution,
    ExtensionSettingsSchema, MAX_EXTENSION_DESCRIPTORS, MAX_EXTENSION_ID_BYTES,
    MAX_EXTENSION_MEMBER_NAME_BYTES, MAX_EXTENSION_REGISTRY_CANONICAL_BYTES,
    MAX_EXTENSION_ROUTING_HEADER_BYTES, MAX_EXTENSION_ROUTING_HEADERS,
    MAX_EXTENSION_SETTINGS_ENTRIES, MAX_EXTENSION_SETTINGS_KEY_BYTES,
    MAX_EXTENSION_SETTINGS_NESTING, MAX_EXTENSION_SETTINGS_VALUE_BYTES,
    MAX_STDIO_CORRELATION_METHODS, NegotiatedExtension, NegotiatedExtensionSet,
    NotificationActivationProofDescriptor, NotificationActivationProofLocation,
    RejectingExtensionNegotiationResolver, ServerExtensionDiscovery, StdioCorrelationCodec,
    StdioCorrelationDescriptor, StdioNotificationCorrelation,
};

#[cfg(feature = "apps")]
pub use fastmcp_protocol::extensions::{
    MAX_MCP_APPS_MIME_TYPE_BYTES, MAX_MCP_APPS_MIME_TYPES, MCP_APPS_ACTIVATION_PREDICATE_ID,
    MCP_APPS_CLIENT_SETTINGS_SCHEMA_ID, MCP_APPS_DOWNLOAD_FILE_METHOD,
    MCP_APPS_HOST_CONTEXT_CHANGED_NOTIFICATION, MCP_APPS_HTML_MIME_TYPE,
    MCP_APPS_INITIALIZE_METHOD, MCP_APPS_INITIALIZED_NOTIFICATION, MCP_APPS_MESSAGE_METHOD,
    MCP_APPS_NEGOTIATION_RESOLVER_ID, MCP_APPS_OPEN_LINK_METHOD,
    MCP_APPS_REQUEST_DISPLAY_MODE_METHOD, MCP_APPS_REQUEST_TEARDOWN_NOTIFICATION,
    MCP_APPS_RESOURCE_TEARDOWN_METHOD, MCP_APPS_SANDBOX_PROXY_READY_NOTIFICATION,
    MCP_APPS_SANDBOX_RESOURCE_READY_NOTIFICATION, MCP_APPS_SERVER_SETTINGS_SCHEMA_ID,
    MCP_APPS_SIZE_CHANGED_NOTIFICATION, MCP_APPS_TOOL_CANCELLED_NOTIFICATION,
    MCP_APPS_TOOL_INPUT_NOTIFICATION, MCP_APPS_TOOL_INPUT_PARTIAL_NOTIFICATION,
    MCP_APPS_TOOL_RESULT_NOTIFICATION, MCP_APPS_UPDATE_MODEL_CONTEXT_METHOD, McpAppsClientSettings,
    McpAppsNegotiationResolver, OFFICIAL_MCP_APPS_EXTENSION_ID, official_mcp_apps_descriptor,
    official_mcp_apps_empty_server_settings, official_mcp_apps_extension_id,
    official_mcp_apps_negotiation_resolver, register_official_mcp_apps_extension,
    resolve_official_mcp_apps_settings,
};

#[cfg(feature = "tasks")]
pub use fastmcp_protocol::extensions::{
    OFFICIAL_TASKS_EMPTY_SETTINGS_CODEC_ID, OFFICIAL_TASKS_EMPTY_SETTINGS_SCHEMA_ID,
    OFFICIAL_TASKS_EXTENSION_ID, OFFICIAL_TASKS_METHODS, OFFICIAL_TASKS_NOTIFICATION,
    OFFICIAL_TASKS_RESULT_DISCRIMINATOR, OfficialTasksNegotiationResolver,
    TasksNegotiationResolver, official_tasks_descriptor, official_tasks_empty_settings,
    official_tasks_extension_id, register_official_tasks_extension,
};

pub use fastmcp_protocol::schema;
pub use fastmcp_protocol::schema::FINAL_JSON_SCHEMA_DIALECT;
#[cfg(feature = "tasks")]
pub use fastmcp_protocol::tasks_extension;
#[cfg(feature = "tasks")]
pub use fastmcp_protocol::tasks_extension::TASK_UPDATE;
pub use fastmcp_protocol::{
    AdmittedFinalFormSchema, AdmittedSchema, FinalCoreResultType, SchemaAdmissionError,
    SchemaRegistryError, SchemaRegistryLimits, SchemaResourceRegistry, ValidationError,
    ValidationResult, admit_final_form_schema, admit_final_schema, validate,
    validate_final_core_result, validate_strict,
};
#[cfg(feature = "tasks")]
pub use fastmcp_protocol::{
    CompleteTaskResult, CreateTaskResult, EmptyTaskResult, FinalCancelTaskParams,
    FinalCancelTaskResult, FinalGetTaskParams, FinalGetTaskResult, FinalTaskCallToolResult,
    FinalTaskError, FinalTaskId, FinalTaskStatus, FinalTaskStatusNotificationParams,
    MAX_TASK_ID_BYTES, MAX_TASK_INPUT_MAP_ENTRIES, MAX_TASK_SUBSCRIPTION_IDS,
    RELATED_TASK_META_KEY, TASK_CANCEL, TASK_GET, TASK_STATUS_NOTIFICATION,
    TASK_SUBSCRIPTION_IDS_KEY, TASKS_EXTENSION, TaskBase as FinalTaskBase,
    TaskDuration as FinalTaskDuration, TaskInputLedger as FinalTaskInputLedger,
    TaskInputRequests as FinalTaskInputRequests, TaskMethodRequest as FinalTaskMethodRequest,
    TaskRequestMeta as FinalTaskRequestMeta, TaskTimestamp as FinalTaskTimestamp, TaskWireError,
    UpdateTaskParams as FinalUpdateTaskParams, set_task_subscription_ids, task_subscription_ids,
};

// Final `server/discover` vocabulary.
pub use fastmcp_protocol::{
    DiscoveryCacheHints, MAX_SERVER_INSTRUCTIONS_BYTES, SERVER_DISCOVER_METHOD,
    SERVER_DISCOVER_SUPPORTED_VERSIONS, ServerBehavior, ServerBehaviorRegistry,
    ServerDiscoverCapabilities, ServerDiscoverRequest, ServerDiscoverResult, ServerDiscoveryError,
    ServerInstructionError, ServerInstructions,
};

// Final protocol-version admission vocabulary.
pub use fastmcp_protocol::{
    FINAL_PROTOCOL_VERSION, FinalHttpRequestMetadata, FinalProtocolVersion, FinalRequestAdmission,
    HEADER_MISMATCH_ERROR_CODE, HeaderMismatchError, HeaderMismatchReason, MCP_METHOD_HEADER,
    MCP_NAME_HEADER, MCP_PROTOCOL_VERSION_HEADER, MISSING_REQUIRED_CLIENT_CAPABILITY_ERROR_CODE,
    MissingRequiredClientCapabilityError, ProtocolVersionError, RequestAdmissionError,
    RequestVersionMetadata, RequiredCapabilitiesError, SUPPORTED_FINAL_PROTOCOL_VERSIONS,
    UNSUPPORTED_PROTOCOL_VERSION_ERROR_CODE, UnsupportedProtocolVersionError,
    admit_final_http_request, admit_final_request, validate_final_protocol_version,
};

/// Historical exact-2024 protocol constant retained for existing consumers.
///
/// New exact-2024 code should import [`legacy_2024::PROTOCOL_VERSION`]; new
/// modern code should import [`modern::PROTOCOL_VERSION`]. This constant is
/// unavailable in the deliberately stripped ModernOnly profile.
#[cfg(feature = "legacy-2024-11-05")]
pub use fastmcp_protocol::PROTOCOL_VERSION;

/// Immutable protocol-policy primitives shared by the explicit era modules.
pub use fastmcp_protocol::protocol_policy::{
    HttpEndpointBundle, HttpEndpointBundleError, HttpEndpointBundleKey, HttpEraCache,
    HttpEraDecision, HttpModernProbe, HttpProbeBody, HttpRouteKind, LEGACY_PROTOCOL_VERSION,
    LegacyAdapterReceiptIssuer, LegacyClientAdapterInstalledReceipt, LegacyReceiptBinding,
    LegacyServerAdapterInstalledReceipt, MODERN_PROTOCOL_VERSION, ModernVersionSupport,
    ProtocolEra, ProtocolPolicy, ProtocolPolicyError, ProtocolPolicySelection, ProtocolRole,
    ProtocolVersion, ProtocolVersionError as ProtocolPolicyVersionError, StdioEraClassifier,
    StdioEraDecision, StdioEraRejection, StdioEraState, StdioOpeningFrame,
};

// Re-export transport types
#[cfg(feature = "legacy-2024-11-05")]
pub use fastmcp_transport::http::{
    DualEraHttpEndpoint, DualEraHttpEndpointConfig, DualEraHttpEndpointError,
    DualEraHttpEndpointResponse, DualEraHttpJsonResponse, DualEraHttpLegacySseResponse,
    DualEraHttpSession, DualEraHttpSseResponse,
};
pub use fastmcp_transport::http::{
    StreamableHttpRequestIngress, StreamableHttpRequestResponseMessage,
    StreamableHttpRequestResponseSender,
};
pub use fastmcp_transport::sse::SseEvent;
pub use fastmcp_transport::{
    AsyncLineReader, AsyncStdin, AsyncStdioTransport, AsyncStdout, ChannelFrame, ChannelReceiver,
    ChannelSender, ClientTransportRecvHalf, Codec, CodecError, HttpError, HttpHandlerConfig,
    HttpMethod, HttpRequest, HttpRequestHandler, HttpResponse, HttpResponseRepresentation,
    HttpStatus, InvalidMessageKind, MemoryRecvHalf, MemorySendHalf, ModernHttpRequestAdmission,
    ModernSseDecoder, ModernSseEndOfStream, ModernSseLimits, ModernSseParseError,
    ReceivedTransportFrame, SendPermit, StdioTransport, StreamableHttpRequestCancellation,
    StreamableHttpRequestResponseStream, StreamableHttpResponseStream, StreamableHttpTransport,
    Transport, TransportError, TransportRecvHalf, TransportSendError, TransportSendHalf,
    TwoPhaseTransport,
};

/// Direct transport APIs exposed by the facade.
///
/// WebSocket support is explicitly experimental and available only with
/// `websocket-experimental`, including URI connection, Upgrade primitives,
/// and the server listener bridge.
pub mod transport {
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_transport::websocket;
    pub use fastmcp_transport::{
        ChannelFrame, ChannelReceiver, ChannelSender, MemoryRecvHalf, MemorySendHalf,
        ModernSseDecoder, ModernSseEndOfStream, ModernSseLimits, ModernSseParseError,
        TransportError,
    };
    pub use fastmcp_transport::{http, memory, sse};
}

/// Experimental WebSocket transport APIs.
///
/// Low-level URI/Upgrade framing stays root- and transport-only. The socket
/// client is caller-driven and async; era namespaces expose only policy-fixed
/// client wrappers and server lifecycle APIs.
#[cfg(feature = "websocket-experimental")]
pub use fastmcp_transport::websocket::{
    AsyncWsClientTransport, AsyncWsServerTransport, WebSocketBearerToken, WebSocketListener,
    WebSocketUpgradeAdmission,
};
pub use fastmcp_transport::{event_store, http, memory};

/// Caller-owned, reactor-driven Unix process stdio for `serve_stdio_io`.
///
/// `serve_stdio_io` requires endpoints that are *already* nonblocking.
/// `AsyncStdin` and `AsyncStdout`, re-exported above, satisfy its `AsyncRead`
/// and `AsyncWrite` bounds but perform blocking I/O internally, so passing
/// them compiles and then blocks the serving runtime. These are the pair that
/// does not: `NativePipeReader::from_stdin` and `NativePipeWriter::from_stdout`
/// register with the caller's reactor and observe its cancellation and
/// deadline, with no helper thread and no blocking pool.
///
/// Bind them to the same `Cx` that serves the transport. A pipe whose own
/// context is cancelled or past its deadline reports a cooperative stop on
/// every poll, which the transport now ends with a diagnostic rather than
/// retrying without bound.
///
/// `crates/fastmcp-server/examples/native_stdio.rs` is the worked example.
#[cfg(unix)]
pub use fastmcp_transport::{NativePipeReader, NativePipeWriter, create_native_pipe};

// Re-export server types
//
// FND-01 scope, stated exactly, because the previous one-line gloss here read
// as a blanket ban and was the reason the shipped resource verifiers stayed
// unreachable for a consumer. What the policy actually forbids, by its own
// implemented rules rather than by prose:
//   FACADE-NO-JSONWEBTOKEN   the external token crate, absent from every
//                            dependency table of this manifest
//   FACADE-NO-JWT-FEATURE    a [features] key named exactly `jwt`, and any
//                            forwarding component equal to `jwt` after
//                            splitting on `/`, `:` and `?`
//   NO-JWT-ENCODING-KEY      local signing keys, zero `ident` matches in
//                            crates/**/*.rs
//   NO-JWT-VERIFIER-SURFACE  the removed verifier type's own identifier, zero
//                            matches; the shipped type is deliberately named
//                            differently
// So the removed surface is the externally-backed, locally-SIGNING one. The
// `jwt-resource-auth` feature is verification-only over in-workspace JOSE, is
// what `fastmcp-server` and `fastmcp-cli` have both carried since 2026-10-14,
// and trips none of those four rules. `providers` below re-exports its types
// unconditionally, so the feature equation in Cargo.toml is the whole wiring.
pub use fastmcp_server::{
    AllowAllAuthProvider, AuthFuture, AuthProvider, AuthRequest, BannerStyle, BidirectionalSenders,
    BoundHttpServer, BoundStdioServer, BoxFuture, CompletionHandler, ConsoleConfig,
    FinalElicitation, FinalElicitationContextExt, FinalResourceReadCacheHintProvenance, FinalRoots,
    FinalRootsContextExt, FinalSampling, FinalSamplingContextExt, FinalToolOutcome,
    FinalToolSchemaAuthority, HttpConnectionAdmissionError, HttpConnectionAdmissionPermit,
    HttpConnectionAdmissionProbe, HttpMetricsConfig, HttpNonquiescentShutdown, HttpOperatorHandle,
    HttpServerConfig, HttpServerShutdown, HttpShutdownSettlement, InboundRequestContext,
    InboundRequestTransport, MAX_OPERATOR_PROMETHEUS_BYTES, Middleware, MiddlewareDecision,
    ModernConnection, MountResult, NotificationSender, OPERATOR_PROMETHEUS_CONTENT_TYPE,
    OPERATOR_PROMETHEUS_SCHEMA_VERSION, OperatorConnectionCapacity, OperatorConnectionCounters,
    OperatorLifecycle, OperatorMetricsError, OperatorOutputCapacity, OperatorOutputCounters,
    OperatorProfile, OperatorReadiness, OperatorReason, OperatorSnapshot, OperatorSnapshotError,
    OperatorSnapshotSource, OperatorStdioOutput, OperatorStdioSnapshot, PendingRequests,
    ProgressNotificationSender, PromptHandler, RequestSender, ResourceHandler, Router,
    ServerHttpEndpoint, ServerHttpEndpointError, ServerHttpEndpointResponse,
    ServerHttpRequestCancellation, ServerHttpSession, ServerHttpSseResponse, ServerStats, Session,
    StaticTokenVerifier, StatsSnapshot, StdioOperatorHandle, SubscriptionListenHandle, TagFilters,
    TokenAuthProvider, TokenVerifier, ToolErrorKind, ToolExecutionMode, ToolHandler,
    TrafficVerbosity, TransportElicitationSender, TransportRootsProvider, TransportSamplingSender,
    UriParams, create_context_with_progress, create_context_with_progress_and_senders,
};
#[cfg(feature = "websocket-experimental")]
pub use fastmcp_server::{
    BoundWebSocketServer, WebSocketNonquiescentShutdown, WebSocketServerShutdown,
};

/// Tasks server APIs are available only with the official Tasks extension.
#[cfg(feature = "tasks")]
pub use fastmcp_server::{
    ApplicationTaskSupervisor, AuthorizedTaskServiceRunner, DEFAULT_IN_MEMORY_FINAL_TASKS,
    FileFinalTaskStore, FileFinalTaskStoreConfig, FileTaskReauthorizationPage,
    FinalTaskAcceptedInput, FinalTaskAcceptedInputClaim, FinalTaskAccessMetadata,
    FinalTaskApplicationControlAdmission, FinalTaskCreationAdmission, FinalTaskExecutionBudget,
    FinalTaskExecutionLimits, FinalTaskInitialWork, FinalTaskInitialWorkClaim,
    FinalTaskNotificationEmitter, FinalTaskOperation, FinalTaskRequestControlAdmission,
    FinalTaskRetentionAdmission, FinalTaskRetentionAuthority, FinalTaskRetentionDeadline,
    FinalTaskRetirementAdmission, FinalTaskRuntime, FinalTaskRuntimeConfig, FinalTaskSnapshot,
    FinalTaskStore, FinalTaskStoreFuture, FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff,
    FinalTaskWorkDescriptor, FinalTaskWorkerAdmission, InMemoryFinalTaskStore, TaskAccessAction,
    TaskAccessAuthorizer, TaskExecutionAuthorizer, TaskOperatorHandle, TaskRetentionAdministrator,
    TaskRetentionAuditPage, TaskRetentionAuthorization, TaskRetentionPolicy, TaskRetentionReason,
    TaskRetentionReceipt, TaskRetentionReclamation, TaskRetentionTarget,
};

/// Proxy APIs are available only with the proxy profile.
///
/// `ProxyLegacyPeerNotifications` is listed because `ProxyBackend` above is a
/// trait an external backend implements, and this is the return type of its
/// defaulted `take_legacy_peer_notifications`. Its three fields are public and
/// their types are `LoggingLevel` (already at this root), `serde_json::Value`
/// and `ProgressParams`, so a backend can now both name and build one.
///
/// `ProgressParams` is re-exported here rather than left alone because it was
/// reachable ONLY through `legacy_2024`, which is gated on
/// `feature = "legacy-2024-11-05"`. A consumer enabling `proxy` alone could
/// therefore name `ProxyLegacyPeerNotifications` and never construct it: a gap
/// that CROSSES profiles, where the API of one feature demands a type only a
/// different feature publishes. A static name check cannot see this and did
/// not; `cargo check` on the consumer-position test did, with
/// `error[E0432]: unresolved import fastmcp_rust::ProgressParams`. Gating it on
/// `proxy` keeps it available exactly where the API that demands it is.
///
/// The two other types in `ProxyBackend`'s signatures stay unexported on purpose:
/// `PreparedIncrementalHttpListen` has no public constructor and its own doc
/// says stdio backends return `None`, so it is a sealed witness rather than a
/// closure gap.
#[cfg(feature = "proxy")]
pub use fastmcp_protocol::ProgressParams;
#[cfg(feature = "proxy")]
pub use fastmcp_server::{
    FinalProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyCatalog, ProxyCatalogCacheHint,
    ProxyClient, ProxyFinalCatalog, ProxyHttpUpstreamConfig, ProxyLegacyPeerNotifications,
    ProxyMemoryClient, ProxyPromptCatalog, ProxyResourceCatalog, ProxyResourceTemplateCatalog,
    ProxyToolCatalog, ProxyTypedCatalog, ProxyUpstreamAdapter, ProxyUpstreamBinding,
    ProxyUpstreamBindingRegistry,
};

#[cfg(all(feature = "proxy", feature = "websocket-experimental"))]
pub use fastmcp_server::ProxyWebSocketClient;

/// Final Tasks proxy control, retention, and listener APIs require both features.
#[cfg(all(feature = "proxy", feature = "tasks"))]
pub use fastmcp_server::{
    ProxyFinalTaskListener, ProxyFinalTaskListenerEvent, ProxyTaskCleanupOutcome, ProxyTaskLimits,
    ProxyTaskOrphanAudit, ProxyTaskOrphanReason, ProxyTaskRetentionPolicy,
};

/// Proxy-backend legacy progress callback.
///
/// This intentionally differs from the client [`ProgressCallback`]: proxy
/// backends preserve an owned optional message from their legacy handler API.
#[cfg(feature = "proxy")]
pub type ProxyProgressCallback<'a> = &'a mut dyn FnMut(f64, Option<f64>, Option<String>);
pub use fastmcp_server::{
    DuplicateBehavior, LifespanHooks, LoggingConfig, ServerExtensionConfigurationError,
    ServerLaunchPolicyError, ShutdownHook, StartupHook,
};
pub use fastmcp_server::{
    ExtensionHandler, ExtensionHandlerInvocationError, ExtensionHandlerKey,
    ExtensionHandlerLookupError, ExtensionHandlerRegistrationError, ExtensionHandlerRegistry,
};

// Re-export bidirectional module for namespaced access (e.g. bidirectional::RequestSender)
pub use fastmcp_server::bidirectional;
pub use fastmcp_server::bidirectional::{
    DEFAULT_MAX_MRTR_INPUT_REQUESTS_PER_ROUND, DEFAULT_MAX_MRTR_INPUT_REQUESTS_TOTAL,
    DEFAULT_MAX_MRTR_REQUEST_STATE_BYTES, DEFAULT_MAX_MRTR_REQUEST_STATES, DEFAULT_MAX_MRTR_ROUNDS,
    DEFAULT_MRTR_REQUEST_STATE_TTL, HARD_MAX_MRTR_INPUT_REQUESTS_PER_ROUND,
    HARD_MAX_MRTR_INPUT_REQUESTS_TOTAL, HARD_MAX_MRTR_REQUEST_STATE_BYTES,
    HARD_MAX_MRTR_REQUEST_STATE_TTL, HARD_MAX_MRTR_REQUEST_STATES, HARD_MAX_MRTR_ROUNDS,
    MrtrCompletedInputs, MrtrExchangeRegistry, MrtrInputKind, MrtrInputRequest, MrtrInputRequests,
    MrtrInputRequired, MrtrInputResponse, MrtrInputResponses, MrtrRequestState, MrtrRetry,
};

// Re-export server middleware modules (no Docket/Redis in FND-01 surface).
#[cfg(feature = "enterprise-auth")]
pub use fastmcp_server::auth::enterprise::{
    ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseAuthProvider, EnterpriseResourceConfiguration,
    EnterpriseResourceError, EnterpriseResourcePolicy,
};
pub use fastmcp_server::caching::ResponseCachingMiddleware;
pub use fastmcp_server::providers;
pub use fastmcp_server::rate_limiting::{
    RateLimitingMiddleware, SlidingWindowRateLimitingMiddleware,
};

// The SERVER half of the client's continuation-replay contract, which this
// facade was already shipping without it.
//
// `http_auth::rpc::interaction::recovery::ContinuationReplayContract` is
// reachable here, because `http_auth` is forwarded below as a module and the
// chain to it is public the whole way. Its own doc states the dependency: "The
// native server's `ContinuationReplayMiddleware` supplies that contract when
// correctly placed around native MRTR dispatch", and it warns that
// "misconfiguration can repeat remote effects. No wire flag or idempotent
// annotation is accepted as a substitute." So a facade-only consumer could
// DECLARE a trusted replay deployment and had no way to build the journal that
// makes the declaration true, even though `fastmcp-server` has re-exported
// these three at its own root all along. Every other middleware family here --
// caching, both rate limiters, transforms -- was already forwarded; this one
// was the only omission.
//
// Three names are the whole closure. Both constructors take `&Cx`,
// `&ProcessGenerationGuard`, `SnapshotCloneStance`, `ContinuationReplayLimits`
// and an authorize closure over `McpContext`/`JsonRpcRequest`; the authority
// takes `ContinuationPartitionKey` (reached through the forwarded `partition`
// module), `PartitionAuthorization` (through `http_auth`) and
// `McpRequestCancellation`. All of those were already nameable EXCEPT the two
// runtime identity types, which only became reachable without tripping
// FND-01's `forbid=runtime` rule in the repair that removed the whole-module
// forward. Until then this gap was blocked twice over.
pub use fastmcp_server::http_admission;
pub use fastmcp_server::http_admission::HttpAdmissionLimits;
pub use fastmcp_server::http_admission::security::endpoint::listener::{
    BoundSecuredHttpServer, SecuredHttpIoLimits,
};
pub use fastmcp_server::http_admission::security::endpoint::revalidation::{
    SseAuthorizationError, SseRevalidationPolicy,
};
pub use fastmcp_server::http_admission::security::scope_policy::request::operation::{
    OperationScopePolicy, OperationScopePolicyError, OperationScopeRejection, ScopedOperation,
};
pub use fastmcp_server::http_admission::security::scope_policy::request::{
    ScopeRequestPolicy, ScopeRequestPolicyError, ScopeRequestRejection,
};
pub use fastmcp_server::http_admission::security::scope_policy::{
    RequiredScopes, ScopeImplicationPolicy, ScopePolicyAuthProvider, ScopePolicyError,
};
pub use fastmcp_server::http_admission::security::{HttpSecurityError, HttpSecurityPolicy};
pub use fastmcp_server::transform::{ArgTransform, TransformedTool, TransformedToolBuilder};
pub use fastmcp_server::{
    ContinuationReplayAuthority, ContinuationReplayLimits, ContinuationReplayMiddleware,
};
pub use fastmcp_server::{caching, oauth, oidc, rate_limiting, transform};

pub use fastmcp_server::ResourceSubscriptionMatcher;

// Re-export client types
#[cfg(all(feature = "websocket-experimental", feature = "tasks"))]
pub use fastmcp_client::WebSocketTaskSubscriptionOwner;
pub use fastmcp_client::{
    AsyncStdioClient, AsyncStdioClientBuilder, AsyncStdioExtensionEvent,
    AsyncStdioExtensionExecution, AsyncStdioRequestEvent, AsyncStdioRequestExecution,
    AsyncStdioSubscriptionEvent, AsyncStdioSubscriptionExecution, BoundedListPage,
    CachePartitionKey, CancellationRequested, Client, ClientBuilder, ClientHttpConnection,
    ClientHttpConnectionError, ClientHttpNegotiation, ClientHttpNegotiationDecision,
    ClientHttpNegotiationError, ClientHttpNegotiationState, ClientHttpResponse, ClientProtocolPlan,
    ClientProtocolPlanError, ClientSession, CollectedCatalog, CompletionContext, CompletionParams,
    CompletionReference, DEFAULT_FINAL_CACHE_CAPACITY, DEFAULT_FINAL_CACHE_MAX_BYTES,
    ExecutionTerminalReason, ExecutionTerminalRecord, ExecutionTerminalState, FinalCacheGeneration,
    FinalCacheInsert, FinalCacheKey, FinalCacheLookup, FinalCacheMiss, FinalCacheResultSet,
    FinalCacheStats, FinalCacheTtlDiagnostic, FinalResultCache, HttpClient, HttpClientError,
    HttpSubscriptionListener, HttpSubscriptionRecoveryError, HttpSubscriptionRecoveryPolicy,
    HttpSubscriptionWatch, HttpSubscriptionWatchEvent, ListPageLimits, MAX_FINAL_CACHE_CAPACITY,
    MAX_FINAL_CACHE_MAX_BYTES, MAX_HTTP_EXECUTION_REQUEST_BYTES, MAX_HTTP_IN_FLIGHT_EXECUTIONS,
    MAX_HTTP_RETAINED_EXECUTION_BYTES, MemoryClient, MemoryClientBuilder, MemoryExtensionEvent,
    MemoryExtensionExecution, MemoryRequestEvent, MemoryRequestExecution, MemorySubscriptionEvent,
    MemorySubscriptionExecution, ModernElicitationRequestHandler, ModernRootsRequestHandler,
    ModernSamplingRequestHandler, MrtrResponderFuture, OpaquePagination, PaginationBounds,
    PendingRequestRecord, ProgressCallback, Request, RequestExecution, RequestExecutor,
    RequestTimeoutPolicy, RequestTimeoutSource, ReverseRequest, ReverseRequestCancellation,
    ReverseRequestFuture, ReverseRequestHandlers, RootsRequestHandler, SamplingRequestHandler,
    StdioRequestExecution, StdioRequestExecutor, StdioSubscriptionEvent, SubscriptionFilter,
    SubscriptionListenCollector, SubscriptionTimeoutPolicy,
};
pub use fastmcp_client::{ResourceSubscriptionRelations, SubscriptionListenRequest};
#[cfg(unix)]
pub use fastmcp_client::{
    StdioInterruptedRequest, StdioProcessExit, StdioRecovery, StdioRestartError,
    StdioRestartPolicy, StdioSubscriptionRecovery, SupervisedStdioClient,
};
#[cfg(feature = "websocket-experimental")]
pub use fastmcp_client::{WebSocketCatalogSubscriptionOwner, WebSocketClient, WebSocketResponse};

#[cfg(feature = "tasks")]
pub use fastmcp_client::FinalTaskStreamWatch;
#[cfg(feature = "tasks")]
pub use fastmcp_client::{
    FinalTask, FinalTaskCancellationHandle, FinalTaskCancellationState, FinalTaskDrivePolicy,
    FinalTaskDriver, FinalTaskHandle, FinalTaskInputResponses, FinalTaskStatusNotification,
    FinalTaskSubmission, FinalTaskSubmissionError, FinalTaskSubmissionEvent,
    FinalTaskSubmissionState, FinalTaskWaitOutcome, FinalTaskWaitPolicy, FinalTaskWatch,
    FinalTaskWatchEvent, FinalToolCallOutcome, FinalUpdateTaskResult, StdioTaskSubscriptionEvent,
};

#[cfg(all(feature = "apps", feature = "tasks"))]
pub use fastmcp_client::McpAppsServerTaskPolicy;
#[cfg(all(feature = "apps", feature = "websocket-experimental"))]
pub use fastmcp_client::McpAppsWebSocketClientWirePolicy;
#[cfg(feature = "apps")]
pub use fastmcp_client::{
    MAX_MCP_APPS_VIEW_HTML_BYTES, MAX_MCP_APPS_VIEW_HTML_TOKENS, McpAppsBridgeTransport,
    McpAppsCatalogBinding, McpAppsClientWirePolicy, McpAppsHost, McpAppsHostConfiguration,
    McpAppsHostError, McpAppsHostPolicy, McpAppsHostRequestOutcome, McpAppsHttpClientWirePolicy,
    McpAppsInMemoryHostTransport, McpAppsInMemoryViewTransport, McpAppsInMemoryWireHostTransport,
    McpAppsInMemoryWireViewTransport, McpAppsMemoryClientWirePolicy, McpAppsViewCallToolResult,
    McpAppsViewHtmlError, McpAppsViewTool, McpAppsViewToolsPage, McpAppsWireBridgeTransport,
    McpAppsWireHost, McpAppsWireHostCleanup, McpAppsWireHostConfiguration, McpAppsWireHostEffects,
    McpAppsWireHostPolicy, McpAppsWireHostResponse, McpAppsWireHostWithEffects,
    admit_mcp_apps_view_html, mcp_apps_in_memory_pair, mcp_apps_in_memory_wire_pair,
    validate_mcp_apps_view_html,
};
// `mcp_apps_bridge` is forwarded because the list immediately above already
// hands consumers two traits an embedder IMPLEMENTS -- `McpAppsWireHostPolicy`
// and `McpAppsWireHostEffects` -- plus `McpAppsHostRequestOutcome`, while the
// types their signatures demand are declared only here:
//   `McpAppsWireHostPolicy::initialize` takes `&McpAppsPinnedInitializeParams`
//     and returns `McpAppsPinnedInitializeResult`,
//   `::progress` takes `&McpAppsProgressControlParams`,
//   `::cancelled` takes `&McpAppsCancelledControlParams`,
//   both of those take `&McpAppsJsonRpcRequestId`, as do the identical pair on
//     `McpAppsWireHostEffects`, and
//   `McpAppsHostRequestOutcome::PeerError` carries `McpAppsJsonRpcError`.
// A trait impl must RESTATE its parameter and return types verbatim, so the
// exemption that covers a plain `pub fn` parameter -- "the value is obtainable
// from an accessor" -- cannot apply here: `McpAppsJsonRpcRequestId::allocate`
// yields a value, never the name. Every affected method is defaulted, so the
// traits were implementable; what was unreachable was OVERRIDING the progress,
// cancellation and initialize hooks that are the extension point's whole
// purpose, without adding a direct dependency on `fastmcp-protocol`. Gated to
// match the declaring module, which is `#[cfg(feature = "apps")]` at
// crates/fastmcp-protocol/src/lib.rs:51.
#[cfg(feature = "apps")]
pub use fastmcp_protocol::mcp_apps_bridge;

/// Exact-2024 HTTP request staging is available only with its adapter profile.
#[cfg(feature = "legacy-2024-11-05")]
pub use fastmcp_client::{LegacyHttpRequest, LegacyHttpRequestCommit};

// Public client HTTP execution and configuration surfaces.
pub use fastmcp_client::http_auth;
pub use fastmcp_client::http_auth::{BearerBindingError, BoundBearerCredential};
pub use fastmcp_client::http_executor::parameter_headers::{
    GatewayToolHeaders, MAX_TOOL_HEADER_REQUEST_BYTES, ReviewedToolHeaders, ToolHeaderDispatchError,
};
/// Exact-2024 SSE client support is available only with its adapter profile.
#[cfg(feature = "legacy-2024-11-05")]
pub use fastmcp_client::http_executor::{LegacySseHttpClient, LegacySseHttpClientError};
pub use fastmcp_client::http_executor::{
    MAX_MODERN_HTTP_PROBE_BODY_BYTES, MODERN_MCP_ACCEPT, MODERN_MCP_ACCEPT_ENCODING,
    MODERN_MCP_CONTENT_TYPE, ModernHttpClient, ModernHttpClientError, ModernHttpConnectOutcome,
    ModernHttpExecutor, ModernHttpExecutorError, ModernHttpExtensionEvent,
    ModernHttpExtensionExecution, ModernHttpFinalCoreEvent, ModernHttpFinalCoreListenError,
    ModernHttpRequest, ModernHttpRequestControl, ModernHttpRequestExecution,
    ModernHttpResponseKind, ModernHttpResponseMetadata, ModernHttpResponseStream,
    ModernHttpSseResponseStream, ModernHttpSubscriptionListenCollector,
    ModernHttpSubscriptionListenError, ModernHttpSubscriptionListenEvent,
    ModernHttpSubscriptionListener, ModernHttpSubscriptionTermination, validate_response_head,
};
pub use fastmcp_client::mcp_config::{
    ConfigError, ConfigLoader, HttpEndpointConfig, HttpEndpointConfigError, McpConfig,
    ServerConfig, claude_desktop_config_path, default_config_paths,
};
pub use fastmcp_client::sse;
pub use fastmcp_client::sse::{SseEndOfStream, SseLimits, SseParseError};
pub use fastmcp_client::{http_executor, mcp_config};

// Re-export macros
#[cfg(feature = "extension-authoring")]
pub use fastmcp_derive::extension;
pub use fastmcp_derive::{JsonSchema, prompt, resource, tool};

/// Auto-policy composition helpers.
///
/// The returned client builder starts with [`ProtocolPolicy::Auto`] before any
/// subprocess or HTTP side effect. Its stdio and HTTP plan may be selected
/// explicitly; its sealed WebSocket entry point always performs Auto
/// negotiation.
///
/// Its WebSocket entry point accepts a caller-owned factory for fresh async
/// URI transports and has no synchronous split-transport escape route.
#[cfg(feature = "legacy-2024-11-05")]
pub mod auto {
    #[cfg(feature = "websocket-experimental")]
    pub use crate::WebSocketCatalogSubscriptionOwner;
    #[cfg(all(feature = "websocket-experimental", feature = "tasks"))]
    pub use crate::WebSocketTaskSubscriptionOwner;
    pub use crate::{
        ResourceSubscriptionMatcher, ResourceSubscriptionRelations, SubscriptionListenRequest,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_client::StdioTaskSubscriptionEvent;
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_client::WebSocketResponse;
    pub use fastmcp_client::http_auth::BoundBearerCredential;
    pub use fastmcp_client::http_executor::parameter_headers::{
        GatewayToolHeaders, MAX_TOOL_HEADER_REQUEST_BYTES, ReviewedToolHeaders,
        ToolHeaderDispatchError,
    };
    pub use fastmcp_client::http_executor::{
        ModernHttpExecutorError, ModernHttpExtensionEvent, ModernHttpExtensionExecution,
        ModernHttpFinalCoreEvent, ModernHttpFinalCoreListenError, ModernHttpRequestControl,
        ModernHttpRequestExecution, ModernHttpSubscriptionListenCollector,
        ModernHttpSubscriptionListenError, ModernHttpSubscriptionListenEvent,
        ModernHttpSubscriptionListener, ModernHttpSubscriptionTermination,
    };
    pub use fastmcp_client::sse::{SseEndOfStream, SseLimits, SseParseError};
    pub use fastmcp_client::{
        Client, ClientHttpConnection, ClientHttpConnectionError, ClientHttpNegotiation,
        ClientHttpNegotiationDecision, ClientHttpNegotiationError, ClientHttpNegotiationState,
        ClientHttpResponse, ClientProtocolPlan, ClientProtocolPlanError, ClientSession,
        CollectedCatalog, CompletionContext, CompletionParams, CompletionReference,
        FinalCacheStats, HttpClient, HttpClientError, HttpSubscriptionListener,
        HttpSubscriptionRecoveryError, HttpSubscriptionRecoveryPolicy, HttpSubscriptionWatch,
        HttpSubscriptionWatchEvent, MAX_HTTP_EXECUTION_REQUEST_BYTES,
        MAX_HTTP_IN_FLIGHT_EXECUTIONS, MAX_HTTP_RETAINED_EXECUTION_BYTES,
        ModernElicitationRequestHandler, ModernRootsRequestHandler, ModernSamplingRequestHandler,
        MrtrInputResponses, MrtrResponderFuture, Request, RequestExecution, RequestExecutor,
        RequestTimeoutPolicy, ReverseRequest, ReverseRequestCancellation, ReverseRequestFuture,
        ReverseRequestHandlers, RootsRequestHandler, SamplingRequestHandler, StdioRequestExecution,
        StdioRequestExecutor, StdioSubscriptionEvent, SubscriptionFilter,
        SubscriptionListenCollector, SubscriptionTimeoutPolicy,
    };
    #[cfg(unix)]
    pub use fastmcp_client::{
        StdioInterruptedRequest, StdioProcessExit, StdioRecovery, StdioRestartError,
        StdioRestartPolicy, StdioSubscriptionRecovery, SupervisedStdioClient,
    };
    pub use fastmcp_core::trace::OutboundTraceDecision;
    pub use fastmcp_core::{
        CanonicalHttpUrl, Cx, McpContext, McpError, McpRequestCancellation, McpResult, logging,
    };
    pub use fastmcp_protocol::common_types::{LoggingLevel, RawIcon};
    pub use fastmcp_protocol::extensions::{
        ClientExtensionDiscovery, ExtensionDescriptor, ExtensionDescriptorRegistry, ExtensionId,
        ExtensionNegotiationError, ExtensionRegistryReceipt, ExtensionSettings,
        ExtensionSettingsCompatibilityResolver, ExtensionSettingsResolution,
        NegotiatedExtensionSet, RejectingExtensionNegotiationResolver, ServerExtensionDiscovery,
    };
    pub use fastmcp_protocol::protocol_policy::{
        HttpEndpointBundle, HttpEndpointBundleError, ProtocolEra, ProtocolPolicy, ProtocolVersion,
    };
    pub use fastmcp_protocol::schema;
    pub use fastmcp_protocol::schema::FINAL_JSON_SCHEMA_DIALECT;
    pub use fastmcp_protocol::{
        AdmittedFinalFormSchema, AdmittedSchema, ClientCapabilities, ClientInfo, CoreResult,
        ElicitAction, ElicitCompleteNotificationParams, ElicitContentValue, ElicitMode,
        ElicitRequestFormParams, ElicitRequestParams, ElicitRequestUrlParams,
        ElicitRequestedSchema, ElicitResult, ElicitationCapability, ElicitationRequiredErrorData,
        FinalCallToolResult, FinalCoreResult, FinalCoreResultType, FinalCreateMessageParams,
        FinalCreateMessageResult, FinalEmbeddedRootsListParams, FinalEmbeddedRootsListResult,
        FinalGetPromptResult, FinalProgressNotificationParams, FinalReadResourceResult,
        FinalRequestMeta, FinalResourceTemplate, FormElicitationCapability, InputRequiredResult,
        JsonRpcRequest, JsonRpcResponse, ListPromptsParams, ListResourceTemplatesParams,
        ListResourcesParams, ListToolsParams, LogLevel, ProgressMarker, RequestId,
        ReversibleResourceTemplate, Role, Root, RootsCapability, SamplingCapability,
        SchemaAdmissionError, SchemaRegistryError, SchemaRegistryLimits, SchemaResourceRegistry,
        ServerCapabilities, ServerDiscoverResult, ServerInfo, ServerNotification, TemplateValue,
        TemplateValues, UriTemplate, UriTemplateError, UriTemplateExpansionLimits,
        UrlElicitationCapability, ValidationError, ValidationResult, admit_final_form_schema,
        admit_final_schema, validate_final_core_result,
    };
    #[cfg(all(feature = "proxy", feature = "tasks"))]
    pub use fastmcp_server::ProxyTaskRetentionPolicy;
    pub use fastmcp_server::caching::ResponseCachingMiddleware;
    #[cfg(feature = "extension-authoring")]
    pub use fastmcp_server::extensions::authoring::ExtensionRegistration;
    pub use fastmcp_server::http_admission::security::scope_policy::request::ScopeRequestPolicy;
    pub use fastmcp_server::http_admission::security::scope_policy::request::operation::OperationScopePolicy;
    pub use fastmcp_server::oauth::OAuthHttpRoutes;
    #[cfg(feature = "apps")]
    pub use fastmcp_server::providers::McpAppsUiResource;
    pub use fastmcp_server::rate_limiting::RateLimitingMiddleware;
    pub use fastmcp_server::transform::TransformedTool;
    #[cfg(feature = "tasks")]
    pub use fastmcp_server::{
        ApplicationTaskSupervisor, FileFinalTaskStore, FinalTaskRuntime, FinalTaskSnapshot,
        TaskAccessAuthorizer, TaskExecutionAuthorizer,
    };
    pub use fastmcp_server::{
        AuthProvider, BannerStyle, BoundStdioServer, CompletionHandler, ConsoleConfig,
        DuplicateBehavior, ExtensionHandlerRegistry, FinalSubscriptionPublisher,
        HttpOperatorHandle, HttpServerConfig, HttpServerShutdown, LoggingConfig, Middleware,
        NotificationSender, PromptHandler, ResourceHandler, ServerExtensionConfigurationError,
        ServerHttpEndpoint, ServerHttpEndpointError, ServerStats, StatsSnapshot,
        SubscriptionListenHandle, ToolHandler, TrafficVerbosity,
    };
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_server::{BoundWebSocketServer, WebSocketServerShutdown};
    #[cfg(feature = "proxy")]
    pub use fastmcp_server::{ProxyCatalog, ProxyClient, ProxyTypedCatalog};
    pub use fastmcp_transport::Transport;
    pub use fastmcp_transport::memory::MemoryTransport;
    pub use serde_json::{Map as JsonMap, Value as JsonValue};

    #[cfg(feature = "tasks")]
    pub use fastmcp_client::FinalTaskStreamWatch;
    #[cfg(all(feature = "apps", feature = "tasks"))]
    pub use fastmcp_client::McpAppsServerTaskPolicy;
    #[cfg(all(feature = "apps", feature = "websocket-experimental"))]
    pub use fastmcp_client::McpAppsWebSocketClientWirePolicy;
    #[cfg(feature = "tasks")]
    pub use fastmcp_client::{
        FinalTask, FinalTaskCancellationHandle, FinalTaskCancellationState, FinalTaskDrivePolicy,
        FinalTaskDriver, FinalTaskHandle, FinalTaskInputResponses, FinalTaskStatusNotification,
        FinalTaskWaitOutcome, FinalTaskWaitPolicy, FinalToolCallOutcome, FinalUpdateTaskResult,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_client::{
        McpAppsCatalogBinding, McpAppsClientWirePolicy, McpAppsHostError,
        McpAppsInMemoryWireHostTransport, McpAppsInMemoryWireViewTransport,
        McpAppsMemoryClientWirePolicy, McpAppsWireBridgeTransport, McpAppsWireHost,
        McpAppsWireHostCleanup, McpAppsWireHostConfiguration, McpAppsWireHostEffects,
        McpAppsWireHostPolicy, McpAppsWireHostWithEffects, mcp_apps_in_memory_wire_pair,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_protocol::extensions::McpAppsClientSettings;
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::extensions::{
        OFFICIAL_TASKS_EXTENSION_ID, OFFICIAL_TASKS_RESULT_DISCRIMINATOR,
        OfficialTasksNegotiationResolver, TasksNegotiationResolver, official_tasks_descriptor,
        official_tasks_empty_settings, register_official_tasks_extension,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::tasks_extension::TASK_UPDATE;
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::{
        FinalCancelTaskResult, FinalGetTaskResult, FinalTaskId, tasks_extension,
    };

    /// Auto-negotiated WebSocket client whose constructor is sealed to this
    /// module's fresh-transport factory path.
    #[cfg(feature = "websocket-experimental")]
    pub struct WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        inner: fastmcp_client::WebSocketClient<IO>,
    }

    #[cfg(feature = "websocket-experimental")]
    impl<IO> WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        fn from_inner(inner: fastmcp_client::WebSocketClient<IO>) -> Self {
            Self { inner }
        }

        /// Transfers an idle, negotiated Auto WebSocket connection into a proxy
        /// route.
        #[cfg(feature = "proxy")]
        pub fn into_proxy(self, configuration_generation: u64) -> McpResult<crate::ProxyClient>
        where
            IO: Send + 'static,
        {
            crate::ProxyClient::from_websocket(self.inner, configuration_generation)
        }

        /// Reports live bilateral MCP Apps activation on this caller-upgraded
        /// WebSocket stream.
        #[cfg(feature = "apps")]
        #[must_use]
        pub fn mcp_apps_active(&self) -> bool {
            self.inner.mcp_apps_active()
        }

        /// Starts a closed Apps Host whose reused core methods, MRTR rounds,
        /// and explicitly approved Tasks share this Auto-selected modern
        /// WebSocket client.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host<T>(
            &mut self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
        ) -> Result<McpAppsWireHost<T, McpAppsWebSocketClientWirePolicy<'_, IO>>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            IO: Send + 'static,
        {
            self.inner.mcp_apps_wire_host(transport, configuration)
        }

        /// Starts an activated Apps Host with explicit embedder forwarding.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host_with_policy<T, P>(
            &self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
            policy: P,
        ) -> Result<McpAppsWireHost<T, P>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            P: McpAppsWireHostPolicy,
        {
            self.inner
                .mcp_apps_wire_host_with_policy(transport, configuration, policy)
        }

        /// Sets the modern request `logLevel` metadata floor for subsequent
        /// requests on an Auto-selected modern WebSocket session. Exact-2024
        /// sessions reject this method; use [`Self::set_legacy_log_level`].
        pub fn set_log_level(&mut self, level: crate::LoggingLevel) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.set_log_level_typed(level)
        }

        /// Sends exact-2024 `logging/setLevel` on an Auto-selected legacy
        /// WebSocket session. Modern sessions reject this method; use
        /// [`Self::set_log_level`].
        pub async fn set_legacy_log_level(
            &mut self,
            cx: &Cx,
            level: crate::LogLevel,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.set_legacy_log_level(cx, level).await
        }

        /// Returns the session whose era was frozen by Auto negotiation.
        #[must_use]
        pub const fn session(&self) -> &fastmcp_client::ClientSession {
            self.inner.session()
        }

        /// Returns the era selected by the completed Auto handshake.
        #[must_use]
        pub const fn selected_protocol_era(
            &self,
        ) -> fastmcp_protocol::protocol_policy::ProtocolEra {
            self.inner.selected_protocol_era()
        }

        /// Whether the connection has entered terminal shutdown.
        #[must_use]
        pub const fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }

        /// Whether request, subscription, retirement, or callback ownership remains.
        ///
        /// Callers transferring an idle connection via [`Self::into_proxy`] can
        /// check this predicate first; `false` indicates no local protocol work
        /// remains bound to this owner.
        #[must_use]
        pub fn has_pending_protocol_work(&self) -> bool {
            self.inner.has_pending_protocol_work()
        }

        /// Reports whether complete-result caching is enabled on this connection.
        /// Only the modern era uses the cache; exact-2024 calls remain uncached.
        #[must_use]
        pub const fn final_result_cache_enabled(&self) -> bool {
            self.inner.final_result_cache_enabled()
        }

        /// Enables or disables caching without extending retained entries' TTLs.
        pub fn set_final_result_cache_enabled(&mut self, enabled: bool) {
            self.inner.set_final_result_cache_enabled(enabled);
        }

        /// Returns bounded cache counters without parameter or identity labels.
        #[must_use]
        pub const fn final_result_cache_stats(&self) -> crate::FinalCacheStats {
            self.inner.final_result_cache_stats()
        }

        /// Drains the bounded TTL diagnostics from modern catalog and resource results.
        #[must_use]
        pub fn take_final_cache_ttl_diagnostics(&mut self) -> Vec<crate::FinalCacheTtlDiagnostic> {
            self.inner.take_final_cache_ttl_diagnostics()
        }

        /// Erases this connection's cached results and fences outstanding fills.
        pub fn clear_final_result_cache(&mut self) {
            self.inner.clear_final_result_cache();
        }

        /// Structurally closes the selected connection through the caller Cx.
        pub async fn close(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.close(cx).await
        }

        /// Sends one request admitted by the era frozen through Auto negotiation.
        pub async fn request_with_raw_result(
            &mut self,
            cx: &Cx,
            method: impl Into<String>,
            params: Option<serde_json::Value>,
        ) -> McpResult<crate::WebSocketResponse>
        where
            IO: Send + 'static,
        {
            self.inner.request_with_raw_result(cx, method, params).await
        }

        /// Sends one modern core request under a caller-owned cancellation domain
        /// on an Auto-selected MCP 2026-07-28 WebSocket session.
        pub async fn request_final_core_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<FinalCoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_core_with_cancellation(cx, cancellation, method, parameters)
                .await
        }

        /// Proves the peer is answering in the era Auto negotiation selected:
        /// `ping` on exact 2024-11-05, the stateless `server/discover`
        /// round-trip on MCP 2026-07-28 (which removed `ping`).
        pub async fn ping(&mut self, cx: &Cx) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping(cx).await
        }

        /// Sends `ping` under a caller-owned cancellation domain.
        pub async fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping_with_cancellation(cx, cancellation).await
        }

        /// Lists one page of tools through the era selected by Auto negotiation.
        pub async fn list_tools(&mut self, cx: &Cx, cursor: Option<&str>) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_tools(cx, cursor).await
        }

        /// Lists one tag-filtered tools page through the selected era.
        pub async fn list_tools_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_tools_with_params(cx, params).await
        }

        /// Lists one tools page under a caller-owned cancellation domain.
        pub async fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_tools_with_cancellation(cx, cancellation, cursor)
                .await
        }

        /// Lists one tag-filtered tools page under caller-owned cancellation.
        pub async fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)
                .await
        }

        /// Lists one page of resources through the era selected by Auto negotiation.
        pub async fn list_resources(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_resources(cx, cursor).await
        }

        /// Lists one tag-filtered resources page through the selected era.
        pub async fn list_resources_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_resources_with_params(cx, params).await
        }

        /// Lists one resources page under a caller-owned cancellation domain.
        pub async fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_resources_with_cancellation(cx, cancellation, cursor)
                .await
        }

        /// Lists one tag-filtered resources page under caller-owned cancellation.
        pub async fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_resources_with_params_and_cancellation(cx, cancellation, params)
                .await
        }

        /// Lists one page of resource templates through the selected era.
        pub async fn list_resource_templates(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_resource_templates(cx, cursor).await
        }

        /// Lists one tag-filtered resource-template page through the selected era.
        pub async fn list_resource_templates_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_resource_templates_with_params(cx, params)
                .await
        }

        /// Lists one resource-template page under caller-owned cancellation.
        pub async fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_resource_templates_with_cancellation(cx, cancellation, cursor)
                .await
        }

        /// Lists one tag-filtered resource-template page under cancellation.
        pub async fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)
                .await
        }

        /// Lists one page of prompts through the era selected by Auto negotiation.
        pub async fn list_prompts(&mut self, cx: &Cx, cursor: Option<&str>) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_prompts(cx, cursor).await
        }

        /// Lists one tag-filtered prompts page through the selected era.
        pub async fn list_prompts_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.list_prompts_with_params(cx, params).await
        }

        /// Lists one prompts page under a caller-owned cancellation domain.
        pub async fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_prompts_with_cancellation(cx, cancellation, cursor)
                .await
        }

        /// Lists one tag-filtered prompts page under caller-owned cancellation.
        pub async fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)
                .await
        }

        /// Collects every tool page through the selected era under one
        /// absolute deadline, preserving all admitted pages without returning a
        /// partial collection on error.
        pub async fn list_all_tools(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.list_all_tools(cx, params)).await
        }

        /// Collects every tool page under a caller-owned cancellation domain.
        pub async fn list_all_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(
                self.inner
                    .list_all_tools_with_cancellation(cx, cancellation, params),
            )
            .await
        }

        /// Collects every resource page through the selected era under one
        /// absolute deadline.
        pub async fn list_all_resources(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.list_all_resources(cx, params)).await
        }

        /// Collects every resource page under a caller-owned cancellation domain.
        pub async fn list_all_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(
                self.inner
                    .list_all_resources_with_cancellation(cx, cancellation, params),
            )
            .await
        }

        /// Collects every resource-template page through the selected era under
        /// one absolute deadline.
        pub async fn list_all_resource_templates(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.list_all_resource_templates(cx, params)).await
        }

        /// Collects every resource-template page under a caller-owned
        /// cancellation domain.
        pub async fn list_all_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.list_all_resource_templates_with_cancellation(
                cx,
                cancellation,
                params,
            ))
            .await
        }

        /// Collects every prompt page through the selected era under one
        /// absolute deadline.
        pub async fn list_all_prompts(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.list_all_prompts(cx, params)).await
        }

        /// Collects every prompt page under a caller-owned cancellation domain.
        pub async fn list_all_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            Box::pin(
                self.inner
                    .list_all_prompts_with_cancellation(cx, cancellation, params),
            )
            .await
        }

        /// Reads one resource through the era selected by Auto negotiation.
        pub async fn read_resource(&mut self, cx: &Cx, uri: &str) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.read_resource(cx, uri).await
        }

        /// Reads one resource under a caller-owned cancellation domain.
        pub async fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            uri: &str,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .read_resource_with_cancellation(cx, cancellation, uri)
                .await
        }

        /// Reads one resource while admitting progress for the supplied marker.
        pub async fn read_resource_with_progress_marker(
            &mut self,
            cx: &Cx,
            uri: &str,
            progress_marker: crate::ProgressMarker,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .read_resource_with_progress_marker(cx, uri, progress_marker)
                .await
        }

        /// Gets one prompt through the era selected by Auto negotiation.
        pub async fn get_prompt(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.get_prompt(cx, name, arguments).await
        }

        /// Gets one prompt under a caller-owned cancellation domain.
        pub async fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        /// Gets one prompt while admitting progress for the supplied marker.
        pub async fn get_prompt_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: crate::ProgressMarker,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .get_prompt_with_progress_marker(cx, name, arguments, progress_marker)
                .await
        }

        /// Calls one tool through the era selected by Auto negotiation.
        pub async fn call_tool(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.call_tool(cx, name, arguments).await
        }

        /// Calls one tool under a caller-owned cancellation domain.
        pub async fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        /// Calls one tool while admitting progress for the supplied marker.
        pub async fn call_tool_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: crate::ProgressMarker,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_with_progress_marker(cx, name, arguments, progress_marker)
                .await
        }

        /// Completes through the era selected by Auto negotiation.
        ///
        /// The returned tagged result preserves whether the fresh transport
        /// selected MCP 2026-07-28 or exact MCP 2024-11-05; callers must not
        /// project it to a final-only completion type.
        pub async fn complete(
            &mut self,
            cx: &Cx,
            params: crate::CompletionParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner.complete(cx, params).await
        }

        /// Completes under a caller-owned cancellation domain.
        pub async fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            params: crate::CompletionParams,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .complete_with_cancellation(cx, cancellation, params)
                .await
        }

        /// Completes while admitting progress for the supplied marker.
        pub async fn complete_with_progress_marker(
            &mut self,
            cx: &Cx,
            params: crate::CompletionParams,
            progress_marker: crate::ProgressMarker,
        ) -> McpResult<CoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .complete_with_progress_marker(cx, params, progress_marker)
                .await
        }

        /// Sends one generic final extension request after bilateral
        /// discovery admission. Auto sessions selected to exact 2024 reject
        /// before allocating an ID or writing a frame.
        pub async fn request_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Sends one generic final extension request with request-local cancellation.
        ///
        /// Cancellation retires only this request's native upstream ID. The
        /// caller's context and independently owned work remain usable.
        pub async fn request_final_extension_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension_with_cancellation(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                )
                .await
        }

        /// Sends an admitted extension request with its request-owned server events.
        ///
        /// Only notifications admitted by the frozen descriptor and exact request
        /// ID reach the callback, before the final result. Delivery is bounded and
        /// does not extend the idle deadline. Cancellation or callback rejection
        /// retires this request while preserving unrelated work on the connection.
        pub async fn request_final_extension_with_notifications(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
            on_notification: &mut (
                     dyn FnMut(fastmcp_protocol::JsonRpcRequest) -> McpResult<()> + Send
                 ),
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension_with_notifications(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                    on_notification,
                )
                .await
        }

        /// Publishes one configured extension notification with fresh settings proof.
        /// Auto sessions selected to exact 2024 reject before writing a frame.
        /// This does not allocate a request ID or wait for a response.
        pub async fn notify_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .notify_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Calls a modern tool with an asynchronous, operation-local input responder.
        ///
        /// The future runs on the supplied context and is dropped on cancellation
        /// or deadline expiry. Exact-2024 sessions reject before any frame is sent.
        /// The complete typed result retains its metadata and unknown members.
        pub async fn call_tool_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            F: for<'cx> FnMut(
                &'cx Cx,
                &'cx crate::InputRequiredResult,
            ) -> fastmcp_client::MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Reads a modern resource with a caller-owned asynchronous responder.
        ///
        /// Capability admission precedes application work; the original URI,
        /// cancellation token, and absolute deadline apply to every round.
        /// Metadata and unknown result members remain available to the caller.
        pub async fn read_resource_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            deadline: std::time::Instant,
            uri: &str,
            respond: F,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            F: for<'cx> FnMut(
                &'cx Cx,
                &'cx crate::InputRequiredResult,
            ) -> fastmcp_client::MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .read_resource_with_async_mrtr_retry(cx, cancellation, deadline, uri, respond)
                .await
        }

        /// Gets a modern prompt with a caller-owned asynchronous responder.
        ///
        /// Invalid or late answers cannot publish a continuation, and a failed
        /// transport request is never automatically retried. The complete
        /// typed result preserves metadata and unknown members.
        pub async fn get_prompt_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            F: for<'cx> FnMut(
                &'cx Cx,
                &'cx crate::InputRequiredResult,
            ) -> fastmcp_client::MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .get_prompt_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Calls a Tasks-capable tool with an asynchronous input responder.
        ///
        /// A Task receipt already admitted by the native receiver remains
        /// available even if cancellation arrives in the same receive poll.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<crate::FinalToolCallOutcome>
        where
            F: for<'cx> FnMut(
                &'cx Cx,
                &'cx crate::InputRequiredResult,
            ) -> fastmcp_client::MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Reads a resource through an Auto-selected modern WebSocket session,
        /// following bounded MRTR continuations to its typed terminal result.
        ///
        /// An Auto connection frozen to exact 2024-11-05 rejects before a
        /// continuation is sent because that era has no final MRTR surface.
        pub async fn read_resource_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            uri: &str,
            respond: F,
        ) -> McpResult<crate::FinalReadResourceResult>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<fastmcp_client::MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_mrtr_retry(cx, deadline, uri, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. } => {
                    Ok(result.payload)
                }
                _ => Err(McpError::internal_error(
                    "Auto WebSocket MRTR resources/read received a non-terminal result",
                )),
            }
        }

        /// Gets a prompt through an Auto-selected modern WebSocket session,
        /// following bounded MRTR continuations to its typed terminal result.
        pub async fn get_prompt_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<crate::FinalGetPromptResult>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<fastmcp_client::MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_mrtr_retry(cx, deadline, name, arguments, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Auto WebSocket MRTR prompts/get received a non-terminal result",
                )),
            }
        }

        /// Calls a modern tool and follows bounded input-required rounds.
        ///
        /// Exact-2024 Auto sessions reject before sending because MRTR is a
        /// final-era operation.
        pub async fn call_tool_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<crate::FinalCallToolResult>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<fastmcp_client::MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_mrtr_retry(cx, deadline, name, arguments, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Auto WebSocket MRTR tools/call received a non-terminal result",
                )),
            }
        }

        /// Calls one Tasks-capable tool through an Auto-selected modern session
        /// without projecting its result algebra.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome(cx, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool through an Auto-selected modern session
        /// under a caller-owned cancellation token.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        /// Calls one Tasks-capable tool through an Auto-selected modern session
        /// while stamping the caller's progress token.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: crate::ProgressMarker,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_progress_marker(cx, name, arguments, progress_marker)
                .await
        }

        /// Attaches an existing Task through an Auto-selected modern WebSocket
        /// session. Attachment is read-only and never repeats creation.
        #[cfg(feature = "tasks")]
        pub async fn attach_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalTaskHandle>
        where
            IO: Send + 'static,
        {
            self.inner
                .attach_final_task(cx, cancellation, task_id)
                .await
        }

        /// Reconciles a retained Task without changing its identity or retention.
        #[cfg(feature = "tasks")]
        pub async fn poll_final_task<'handle>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<&'handle FinalTask>
        where
            IO: Send + 'static,
        {
            handle
                .poll_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Waits for a terminal Task or input request under a finite local budget.
        #[cfg(feature = "tasks")]
        pub async fn wait_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            policy: FinalTaskWaitPolicy,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            handle
                .wait_with_websocket(cx, &mut self.inner, cancellation, policy)
                .await
        }

        /// Drives an existing Task through this client's installed input
        /// callbacks and authoritative reads.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            driver
                .drive_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Drives a Task from notifications, bounded authoritative reads, and
        /// installed input handlers.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task_watching(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            driver
                .drive_watching_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Watches one Task through this session's existing subscription owner.
        #[cfg(feature = "tasks")]
        pub async fn watch_final_task<'client, 'handle>(
            &'client mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<FinalTaskStreamWatch<'client, 'handle, fastmcp_client::WebSocketClient<IO>>>
        where
            IO: Send + 'static,
        {
            handle
                .watch_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Submits explicit Task input without replaying an uncertain update.
        #[cfg(feature = "tasks")]
        pub async fn resume_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            handle
                .resume_input_with_websocket(cx, &mut self.inner, cancellation, input_responses)
                .await
        }

        /// Calls a Tasks-capable tool through an Auto-selected modern session,
        /// answering bounded input-required rounds with installed handlers.
        ///
        /// Exact-2024 sessions reject before allocating a request or writing a
        /// frame. The original capabilities, deadline, and cancellation token
        /// apply to every round. An admitted Task receipt is returned without
        /// polling it, including when cancellation arrives in the same poll.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_handlers(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<crate::FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_handlers(cx, cancellation, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool through an Auto-selected modern session,
        /// answering bounded input-required rounds with a local responder.
        ///
        /// Exact-2024 sessions reject before allocating a request or writing a
        /// frame. The deadline can tighten the configured timeout, and the
        /// original capabilities are checked before invoking the responder.
        /// The result retains the distinct Complete, Task, and InputRequired
        /// variants; uncertain sends are never replayed.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<crate::FinalToolCallOutcome>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<fastmcp_client::MrtrInputResponses>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Resolves one fresh Task input batch over an Auto-selected modern
        /// WebSocket session using the installed modern reverse handlers, then
        /// submits one update.
        ///
        /// Exact-2024 Auto sessions reject before allocating a request or
        /// writing a frame.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.resolve_task_inputs_final(
                cx,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// One-shot Task input resolution over an Auto-selected modern
        /// WebSocket session with caller-owned cancellation.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.resolve_task_inputs_final_with_cancellation(
                cx,
                cancellation,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// Reads one task through the official final Tasks extension on an
        /// Auto-selected modern WebSocket session.
        #[cfg(feature = "tasks")]
        pub async fn get_task(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
        ) -> McpResult<FinalGetTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner.get_task_final(cx, task_id).await
        }

        /// Supplies responses to one input-required final task on an
        /// Auto-selected modern WebSocket session.
        #[cfg(feature = "tasks")]
        pub async fn update_task(
            &mut self,
            cx: &Cx,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .update_task_final(cx, task, input_responses)
                .await
        }

        /// Requests cancellation through the official final Tasks extension on
        /// an Auto-selected modern WebSocket session.
        #[cfg(feature = "tasks")]
        pub async fn cancel_task(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
        ) -> McpResult<FinalCancelTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner.cancel_task_final(cx, task_id).await
        }

        /// Drains exact final progress notifications received by modern requests.
        #[must_use]
        pub fn take_progress_notifications(
            &mut self,
        ) -> Vec<crate::FinalProgressNotificationParams> {
            self.inner.take_final_progress_notifications()
        }

        /// Drains admitted non-progress final server notifications.
        #[must_use]
        pub fn take_server_notifications(&mut self) -> Vec<crate::ServerNotification> {
            self.inner.take_final_server_notifications()
        }

        /// Drains exact-2024 notifications retained by a legacy-selected session.
        #[must_use]
        pub fn take_legacy_notifications(&mut self) -> Vec<crate::JsonRpcRequest> {
            self.inner.take_legacy_notifications()
        }

        /// Starts an incremental final catalog listener.
        ///
        /// A legacy-selected Auto session rejects before sending because exact
        /// 2024-11-05 has no final subscriptions/listen operation.
        pub async fn open_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<crate::SubscriptionListenRequest>,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_subscriptions_listener(cx, notifications)
                .await
        }

        /// Opens a catalog or resource listener with request-scoped identity
        /// and capabilities, returning an independent owner for its lifetime.
        ///
        /// A legacy-selected Auto session rejects before sending because exact
        /// 2024-11-05 has no final `subscriptions/listen` operation.
        pub async fn open_owned_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<crate::SubscriptionListenRequest>,
            metadata: FinalRequestMeta,
        ) -> McpResult<crate::WebSocketCatalogSubscriptionOwner>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_owned_subscriptions_listener(cx, notifications, metadata)
                .await
        }

        /// Drives one incremental catalog-listener event.
        pub async fn next_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
        ) -> McpResult<crate::StdioSubscriptionEvent>
        where
            IO: Send + 'static,
        {
            self.inner.next_subscription_event(cx, cancellation).await
        }

        /// Starts an incremental official Tasks listener on an Auto-selected
        /// modern WebSocket session.
        ///
        /// Exact-2024 sessions reject before sending.
        #[cfg(feature = "tasks")]
        pub async fn open_final_task_subscription_listener(
            &mut self,
            cx: &Cx,
            notifications: SubscriptionFilter,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_final_task_subscription_listener(cx, notifications)
                .await
        }

        /// Opens one Tasks listener with request-local identity and
        /// capabilities on an Auto-selected modern WebSocket session.
        #[cfg(feature = "tasks")]
        pub async fn open_owned_final_task_subscription_listener(
            &mut self,
            cx: &Cx,
            notifications: SubscriptionFilter,
            metadata: FinalRequestMeta,
        ) -> McpResult<crate::WebSocketTaskSubscriptionOwner>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_owned_final_task_subscription_listener(cx, notifications, metadata)
                .await
        }

        /// Drives one bounded Tasks receive turn, returning `None` when an
        /// idle listener yields so its connection can serve another request.
        #[cfg(feature = "tasks")]
        pub async fn poll_final_task_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
        ) -> McpResult<Option<StdioTaskSubscriptionEvent>>
        where
            IO: Send + 'static,
        {
            self.inner
                .poll_final_task_subscription_event(cx, cancellation)
                .await
        }

        /// Drives one incremental official Tasks listener event without
        /// occupying ingress until the stream ends.
        #[cfg(feature = "tasks")]
        pub async fn next_final_task_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &crate::McpRequestCancellation,
        ) -> McpResult<StdioTaskSubscriptionEvent>
        where
            IO: Send + 'static,
        {
            self.inner
                .next_final_task_subscription_event(cx, cancellation)
                .await
        }

        /// Binds an evaluated outbound trace-context policy decision to this
        /// upgraded WebSocket peer. Discovery never propagates telemetry, and
        /// nonempty propagation disables final result caching.
        pub fn set_outbound_trace_context(
            &mut self,
            decision: Option<crate::OutboundTraceDecision>,
        ) -> McpResult<()> {
            self.inner.set_outbound_trace_context(decision)
        }

        /// Returns the active outbound trace-context decision for this peer.
        #[must_use]
        pub fn outbound_trace_context(&self) -> Option<&crate::OutboundTraceDecision> {
            self.inner.outbound_trace_context()
        }

        /// Returns bilaterally negotiated final extensions after discovery.
        #[must_use]
        pub fn negotiated_extensions(&self) -> Option<&crate::NegotiatedExtensionSet> {
            self.inner.session().negotiated_extensions()
        }
    }

    /// Auto-policy facade over the underlying client builder.
    ///
    /// It preserves Auto's stdio and HTTP policy selection while withholding
    /// the component's synchronous split-WebSocket constructors. The supported
    /// socket client remains the caller-driven async WebSocket transport in
    /// [`crate::transport`], available with the `websocket-experimental` feature.
    #[derive(Clone)]
    pub struct ClientBuilder {
        inner: fastmcp_client::ClientBuilder,
    }

    impl Default for ClientBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ClientBuilder {
        fn from_inner(inner: fastmcp_client::ClientBuilder) -> Self {
            Self { inner }
        }

        /// Creates a builder with Auto's default stdio plan.
        #[must_use]
        pub fn new() -> Self {
            Self::from_inner(fastmcp_client::ClientBuilder::new())
        }

        /// Sets the client identity used during discovery or initialization.
        #[must_use]
        pub fn client_info(self, name: impl Into<String>, version: impl Into<String>) -> Self {
            Self::from_inner(self.inner.client_info(name, version))
        }

        /// Sets the modern request/discovery title. Exact-2024 initialize stays name/version.
        #[must_use]
        pub fn title(self, title: impl Into<String>) -> Self {
            Self::from_inner(self.inner.title(title))
        }

        /// Sets the modern request/discovery description.
        #[must_use]
        pub fn description(self, description: impl Into<String>) -> Self {
            Self::from_inner(self.inner.description(description))
        }

        /// Sets the modern request/discovery website URL.
        #[must_use]
        pub fn website_url(self, website_url: impl Into<String>) -> Self {
            Self::from_inner(self.inner.website_url(website_url))
        }

        /// Sets the modern request/discovery icon set.
        #[must_use]
        pub fn icons(self, icons: Vec<crate::RawIcon>) -> Self {
            Self::from_inner(self.inner.icons(icons))
        }

        /// Sets the idle and absolute timeout policy for ordinary requests.
        #[must_use]
        pub fn request_timeout_policy(self, policy: fastmcp_client::RequestTimeoutPolicy) -> Self {
            Self::from_inner(self.inner.request_timeout_policy(policy))
        }

        /// Sets the modern HTTP `subscriptions/listen` idle and absolute policy.
        #[must_use]
        pub fn subscription_timeout_policy(self, policy: crate::SubscriptionTimeoutPolicy) -> Self {
            Self::from_inner(self.inner.subscription_timeout_policy(policy))
        }

        /// Sets the maximum retry count for connection attempts.
        #[must_use]
        pub fn max_retries(self, retries: u32) -> Self {
            Self::from_inner(self.inner.max_retries(retries))
        }

        /// Sets the delay between connection retries in milliseconds.
        #[must_use]
        pub fn retry_delay_ms(self, delay: u64) -> Self {
            Self::from_inner(self.inner.retry_delay_ms(delay))
        }

        /// Sets a bounded validated connection retry policy.
        pub fn connection_retry_policy(
            self,
            max_attempts: u32,
            retry_delay: std::time::Duration,
            total_elapsed: std::time::Duration,
        ) -> McpResult<Self> {
            self.inner
                .connection_retry_policy(max_attempts, retry_delay, total_elapsed)
                .map(Self::from_inner)
        }

        /// Preserves a trusted application's retry count and millisecond delay.
        #[must_use]
        pub fn application_retry_config(self, max_retries: u32, retry_delay_ms: u64) -> Self {
            Self::from_inner(
                self.inner
                    .application_retry_config(max_retries, retry_delay_ms),
            )
        }

        /// Selects the immutable stdio or HTTP protocol plan before connect.
        #[must_use]
        pub fn protocol_plan(self, protocol_plan: ClientProtocolPlan) -> Self {
            Self::from_inner(self.inner.protocol_plan(protocol_plan))
        }

        /// Binds caller-acquired authentication to the exact modern HTTPS endpoint.
        /// Authenticated discovery never falls back to an exact-2024 endpoint.
        #[must_use]
        pub fn http_bearer_credential(self, credential: crate::BoundBearerCredential) -> Self {
            Self::from_inner(self.inner.http_bearer_credential(credential))
        }

        /// Adds a private CA root for the exact modern HTTPS endpoint in the
        /// protocol plan. Discovery and subsequent MCP POSTs retain this trust;
        /// legacy fallback and a mismatching endpoint are refused before contact.
        pub fn http_resource_root_certificate(
            self,
            resource: crate::CanonicalHttpUrl,
            certificate: asupersync::tls::Certificate,
        ) -> Result<Self, crate::ModernHttpExecutorError> {
            self.inner
                .http_resource_root_certificate(resource, certificate)
                .map(Self::from_inner)
        }

        /// Returns the protocol plan that this builder will validate on connect.
        #[must_use]
        pub const fn selected_protocol_plan(&self) -> &ClientProtocolPlan {
            self.inner.selected_protocol_plan()
        }

        /// Starts side-effect-free HTTP negotiation for this builder plan.
        pub fn http_negotiation(
            &self,
        ) -> Result<ClientHttpNegotiation, ClientHttpNegotiationError> {
            self.inner.http_negotiation()
        }

        /// Adds one subprocess environment variable.
        #[must_use]
        pub fn env(self, key: impl Into<String>, value: impl Into<String>) -> Self {
            Self::from_inner(self.inner.env(key, value))
        }

        /// Sets the subprocess working directory.
        #[must_use]
        pub fn working_dir(self, path: impl Into<std::path::PathBuf>) -> Self {
            Self::from_inner(self.inner.working_dir(path))
        }

        /// Adds several subprocess environment variables.
        #[must_use]
        pub fn envs<I, K, V>(self, vars: I) -> Self
        where
            I: IntoIterator<Item = (K, V)>,
            K: Into<String>,
            V: Into<String>,
        {
            Self::from_inner(self.inner.envs(vars))
        }

        /// Selects whether the child inherits the parent environment.
        #[must_use]
        pub fn inherit_env(self, inherit: bool) -> Self {
            Self::from_inner(self.inner.inherit_env(inherit))
        }

        /// Sets the discovery or initialize capabilities.
        #[must_use]
        pub fn capabilities(self, capabilities: ClientCapabilities) -> Self {
            Self::from_inner(self.inner.capabilities(capabilities))
        }

        /// Configures modern and/or exact-2024 reverse request handlers for an
        /// Auto-negotiated connection.
        ///
        /// Use [`ReverseRequestHandlers::with_modern_sampling_create_message`],
        /// [`ReverseRequestHandlers::with_modern_roots_list`], or
        /// [`ReverseRequestHandlers::with_modern_elicitation_create`] for modern
        /// sessions, and the legacy setters for exact-2024 fallback sessions.
        #[must_use]
        pub fn reverse_request_handlers(self, handlers: ReverseRequestHandlers) -> Self {
            Self::from_inner(self.inner.reverse_request_handlers(handlers))
        }

        /// Configures MCP Apps settings for a modern connection.
        #[cfg(feature = "apps")]
        #[must_use]
        pub fn mcp_apps(self, settings: McpAppsClientSettings) -> Self {
            Self::from_inner(self.inner.mcp_apps(settings))
        }

        /// Installs final extension settings before connection.
        pub fn extension_registry<F, R>(
            self,
            descriptors: ExtensionDescriptorRegistry,
            client_discovery: ClientExtensionDiscovery,
            resolver_factory: F,
        ) -> McpResult<Self>
        where
            F: Fn() -> R + Send + Sync + 'static,
            R: ExtensionSettingsCompatibilityResolver + Send + 'static,
        {
            self.inner
                .extension_registry(descriptors, client_discovery, resolver_factory)
                .map(Self::from_inner)
        }

        /// Defers initialization until the selected client first needs it.
        #[must_use]
        pub fn auto_initialize(self, enabled: bool) -> Self {
            Self::from_inner(self.inner.auto_initialize(enabled))
        }

        /// Selects caller-owned child process-group cleanup where supported.
        #[must_use]
        pub fn owned_process_group(self, enabled: bool) -> Self {
            Self::from_inner(self.inner.owned_process_group(enabled))
        }

        /// Connects the selected stdio plan with an explicit capability context.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::auto;
        ///
        /// let _client = auto::ClientBuilder::new().connect_stdio("server", &[]);
        /// ```
        pub async fn connect_stdio_with_cx(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
        ) -> McpResult<Client> {
            self.inner.connect_stdio_with_cx(cx, command, args).await
        }

        /// Connects a Unix stdio subprocess with bounded, policy-preserving
        /// restart supervision.
        #[cfg(unix)]
        pub async fn connect_supervised_stdio_with_cx(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
            policy: StdioRestartPolicy,
        ) -> Result<SupervisedStdioClient, StdioRestartError> {
            self.inner
                .connect_supervised_stdio_with_cx(cx, command, args, policy)
                .await
        }

        /// Negotiates Auto WebSocket discovery with caller-owned fresh transports.
        ///
        /// The factory is called once for modern discovery and exactly once
        /// more only after a correlated JSON-RPC `MethodNotFound` refusal.
        /// Each call must return a fresh upgraded transport: the refused
        /// connection is never reused for the exact-2024 initialization.
        #[cfg(feature = "websocket-experimental")]
        pub async fn connect_websocket_auto_with_cx<IO, F, Fut>(
            self,
            cx: &Cx,
            fresh_transport: F,
        ) -> McpResult<WebSocketClient<IO>>
        where
            IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
            F: FnMut(&Cx) -> Fut,
            Fut: std::future::Future<
                    Output = McpResult<fastmcp_transport::websocket::AsyncWsClientTransport<IO>>,
                >,
        {
            self.inner
                .connect_websocket_auto_with_cx(cx, fresh_transport)
                .await
                .map(WebSocketClient::from_inner)
        }

        /// Connects the selected HTTP plan with an explicit capability context.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::auto;
        ///
        /// let _client = auto::ClientBuilder::new().connect_http();
        /// ```
        pub async fn connect_http_with_cx(
            self,
            cx: &Cx,
        ) -> Result<ClientHttpConnection, ClientHttpConnectionError> {
            self.inner.connect_http_with_cx(cx).await
        }

        /// Connects a ready selected HTTP client with an explicit capability context.
        pub async fn connect_http_client_with_cx(
            self,
            cx: &Cx,
        ) -> Result<HttpClient, HttpClientError> {
            Box::pin(self.inner.connect_http_client_with_cx(cx)).await
        }
    }

    /// Dual-era facade over the underlying server builder.
    ///
    /// The Auto policy is selected before registration and cannot be reset
    /// through this wrapper. Each accepted connection is then pinned by the
    /// component runtime to its exact opening-era lifecycle.
    pub struct ServerBuilder {
        inner: fastmcp_server::ServerBuilder,
    }

    impl ServerBuilder {
        /// Creates a builder permanently pinned to the supported Auto policy.
        #[must_use]
        pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
            Self {
                inner: fastmcp_server::ServerBuilder::try_new_with_fixed_protocol_policy(
                    name,
                    version,
                    ProtocolPolicy::Auto,
                )
                .expect("Auto is available while the auto facade is compiled"),
            }
        }

        /// Returns the sole policy admitted by this builder.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::Auto
        }

        #[must_use]
        pub fn on_duplicate(self, behavior: crate::DuplicateBehavior) -> Self {
            Self {
                inner: self.inner.on_duplicate(behavior),
            }
        }

        /// Sets logging behavior without changing the Auto protocol policy.
        #[must_use]
        pub fn logging(self, config: crate::LoggingConfig) -> Self {
            Self {
                inner: self.inner.logging(config),
            }
        }

        /// Sets the minimum server log level without changing the Auto policy.
        #[must_use]
        pub fn log_level(self, level: crate::logging::Level) -> Self {
            Self {
                inner: self.inner.log_level(level),
            }
        }

        /// Sets the server log level filter without changing the Auto policy.
        #[must_use]
        pub fn log_level_filter(self, filter: crate::logging::LevelFilter) -> Self {
            Self {
                inner: self.inner.log_level_filter(filter),
            }
        }

        /// Sets whether to include timestamps in server log output.
        #[must_use]
        pub fn log_timestamps(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_timestamps(show),
            }
        }

        /// Sets whether to include target/module paths in server log output.
        #[must_use]
        pub fn log_targets(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_targets(show),
            }
        }

        /// Sets whether to include source file and line numbers in server log output.
        #[must_use]
        pub fn log_file_line(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_file_line(show),
            }
        }

        #[must_use]
        pub fn auth_provider<P: crate::AuthProvider + 'static>(self, provider: P) -> Self {
            Self {
                inner: self.inner.auth_provider(provider),
            }
        }

        #[must_use]
        pub fn without_stats(self) -> Self {
            Self {
                inner: self.inner.without_stats(),
            }
        }

        #[must_use]
        pub fn request_timeout(self, seconds: u64) -> Self {
            Self {
                inner: self.inner.request_timeout(seconds),
            }
        }

        pub fn max_bidirectional_requests_per_connection(self, maximum: usize) -> McpResult<Self> {
            self.inner
                .max_bidirectional_requests_per_connection(maximum)
                .map(|inner| Self { inner })
        }

        /// Bounds modern subscriptions across the server and per verified principal.
        /// Defaults are 64 overall and 32 per principal, including opening and
        /// draining owners. Anonymous listeners share one principal partition.
        pub fn subscription_capacity(
            self,
            max_streams: usize,
            max_streams_per_principal: usize,
        ) -> McpResult<Self> {
            self.inner
                .subscription_capacity(max_streams, max_streams_per_principal)
                .map(|inner| Self { inner })
        }

        /// Bounds retained interactive continuations across the server and per
        /// verified owner. Anonymous and unverified callers share one partition.
        /// Byte limits charge payload and control data, not allocator overhead.
        pub fn mrtr_retention_capacity(
            self,
            max_states_per_owner: usize,
            max_payload_bytes: usize,
            max_payload_bytes_per_owner: usize,
        ) -> McpResult<Self> {
            self.inner
                .mrtr_retention_capacity(
                    max_states_per_owner,
                    max_payload_bytes,
                    max_payload_bytes_per_owner,
                )
                .map(|inner| Self { inner })
        }

        #[must_use]
        pub fn list_page_size(self, page_size: usize) -> Self {
            Self {
                inner: self.inner.list_page_size(page_size),
            }
        }

        #[must_use]
        pub fn on_startup<F, E>(self, hook: F) -> Self
        where
            F: FnOnce() -> Result<(), E> + Send + 'static,
            E: std::error::Error + Send + Sync + 'static,
        {
            Self {
                inner: self.inner.on_startup(hook),
            }
        }

        #[must_use]
        pub fn on_shutdown<F>(self, hook: F) -> Self
        where
            F: FnOnce() + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown(hook),
            }
        }

        /// Registers asynchronous startup owned by the native serving context.
        #[must_use]
        pub fn on_startup_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_startup_async(hook),
            }
        }

        /// Registers asynchronous cleanup after native request and Task settlement.
        #[must_use]
        pub fn on_shutdown_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown_async(hook),
            }
        }

        #[must_use]
        pub fn mask_error_details(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.mask_error_details(enabled),
            }
        }

        #[must_use]
        pub fn auto_mask_errors(self) -> Self {
            Self {
                inner: self.inner.auto_mask_errors(),
            }
        }

        /// Returns whether internal-error detail masking is currently enabled.
        #[must_use]
        pub fn is_error_masking_enabled(&self) -> bool {
            self.inner.is_error_masking_enabled()
        }

        #[must_use]
        pub fn strict_input_validation(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.strict_input_validation(enabled),
            }
        }

        /// Returns whether strict tool-input validation is currently enabled.
        #[must_use]
        pub fn is_strict_input_validation_enabled(&self) -> bool {
            self.inner.is_strict_input_validation_enabled()
        }

        /// Configures both the modern MCP path and exact-2024 SSE/message paths.
        #[must_use]
        pub fn http_config(self, config: crate::HttpServerConfig) -> Self {
            Self {
                inner: self.inner.http_config(config),
            }
        }

        /// Installs the configured OAuth authorization, token, and revocation
        /// routes on the native HTTP listener.
        ///
        /// This forwards only OAuth route configuration; it makes no OIDC or
        /// JWKS capability claim.
        #[must_use]
        pub fn oauth_http_routes(self, routes: crate::oauth::OAuthHttpRoutes) -> Self {
            Self {
                inner: self.inner.oauth_http_routes(routes),
            }
        }

        #[must_use]
        pub fn middleware<M: crate::Middleware + 'static>(self, middleware: M) -> Self {
            Self {
                inner: self.inner.middleware(middleware),
            }
        }

        /// Registers response caching middleware without changing the Auto protocol policy.
        #[must_use]
        pub fn response_caching(self, caching: crate::ResponseCachingMiddleware) -> Self {
            Self {
                inner: self.inner.response_caching(caching),
            }
        }

        /// Registers token-bucket rate limiting middleware without changing the Auto protocol policy.
        #[must_use]
        pub fn rate_limiting(self, rate_limiting: crate::RateLimitingMiddleware) -> Self {
            Self {
                inner: self.inner.rate_limiting(rate_limiting),
            }
        }

        /// Registers an already-admitted proxy catalog without changing Auto admission.
        #[cfg(feature = "proxy")]
        pub fn proxy(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyCatalog,
        ) -> McpResult<Self> {
            self.inner
                .proxy(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed proxy from an Auto-selected upstream client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy(self, prefix: &str, client: fastmcp_client::Client) -> McpResult<Self> {
            self.inner
                .as_proxy(prefix, client)
                .map(|inner| Self { inner })
        }

        /// Discovers the stdio catalog and limits forwarding to one verified owner.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_for_owner(
            self,
            prefix: &str,
            client: fastmcp_client::Client,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_for_owner(prefix, client, owner)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed proxy with a trusted finite Task retention contract.
        #[cfg(all(feature = "proxy", feature = "tasks"))]
        pub fn as_proxy_with_task_retention(
            self,
            prefix: &str,
            client: fastmcp_client::Client,
            retention: crate::ProxyTaskRetentionPolicy,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_with_task_retention(prefix, client, retention)
                .map(|inner| Self { inner })
        }

        /// Registers an unprefixed proxy from an Auto-selected upstream client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_raw(self, client: fastmcp_client::Client) -> McpResult<Self> {
            self.inner.as_proxy_raw(client).map(|inner| Self { inner })
        }

        /// Registers an unprefixed proxy with a trusted finite Task retention contract.
        #[cfg(all(feature = "proxy", feature = "tasks"))]
        pub fn as_proxy_raw_with_task_retention(
            self,
            client: fastmcp_client::Client,
            retention: crate::ProxyTaskRetentionPolicy,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_raw_with_task_retention(client, retention)
                .map(|inner| Self { inner })
        }

        /// Registers one typed proxy catalog while retaining Auto's selected-era routing.
        #[cfg(feature = "proxy")]
        pub fn proxy_typed(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            self.inner
                .proxy_typed(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed typed proxy catalog while retaining Auto's selected-era routing.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_typed(prefix, client, catalog)
                .map(|inner| Self { inner })
        }

        /// Restricts forwarding to one verified session owner in the selected era.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed_for_owner(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
            generation: u64,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_typed_for_owner(prefix, client, catalog, generation, owner)
                .map(|inner| Self { inner })
        }

        #[cfg(feature = "apps")]
        pub fn mcp_apps(self) -> Result<Self, crate::ServerExtensionConfigurationError> {
            self.inner.mcp_apps().map(|inner| Self { inner })
        }

        #[cfg(feature = "apps")]
        pub fn mcp_apps_ui_resource(
            self,
            resource: crate::modern::McpAppsUiResource,
        ) -> McpResult<Self> {
            self.inner
                .mcp_apps_ui_resource(resource)
                .map(|inner| Self { inner })
        }

        #[cfg(feature = "apps")]
        pub fn mcp_apps_tool<H: crate::ToolHandler + 'static>(self, handler: H) -> McpResult<Self> {
            self.inner
                .mcp_apps_tool(handler)
                .map(|inner| Self { inner })
        }

        /// Installs a sealed typed extension before this server is frozen.
        #[cfg(feature = "extension-authoring")]
        pub fn extension(
            self,
            registration: crate::extensions::authoring::ExtensionRegistration,
        ) -> Result<Self, crate::ServerExtensionConfigurationError> {
            self.inner
                .extension(registration)
                .map(|inner| Self { inner })
        }

        pub fn extension_registry<R>(
            self,
            handlers: crate::ExtensionHandlerRegistry,
            server_discovery: crate::ServerExtensionDiscovery,
            resolver: R,
        ) -> Result<Self, crate::ServerExtensionConfigurationError>
        where
            R: crate::ExtensionSettingsCompatibilityResolver + Send + 'static,
        {
            self.inner
                .extension_registry(handlers, server_discovery, resolver)
                .map(|inner| Self { inner })
        }

        #[cfg(feature = "tasks")]
        pub fn final_tasks(
            self,
            task_runtime: crate::FinalTaskRuntime,
        ) -> Result<Self, crate::ServerExtensionConfigurationError> {
            self.inner
                .final_tasks(task_runtime)
                .map(|inner| Self { inner })
        }

        /// Adds current original-operation and management authorization for local and proxied Tasks.
        ///
        /// Share the same immutable scope policy with secured HTTP admission.
        /// Each policy intersects and runs again before Task events; no worker
        /// execution or durable recovery authority is implied.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_access_authorizer(
            self,
            authorizer: std::sync::Arc<dyn crate::TaskAccessAuthorizer>,
        ) -> Self {
            Self {
                inner: self.inner.task_access_authorizer(authorizer),
            }
        }

        /// Authorizes process-local Task work against current application grants.
        ///
        /// Protected local Task creation requires this policy as well as
        /// [`Self::task_access_authorizer`]. Policies receive payload-free owner
        /// and original-operation metadata and must freshly check grants,
        /// expiry, and revocation without retaining the ingress context.
        /// The runtime rechecks before application work and fenced transitions.
        /// Multiple policies intersect. This does not establish durable recovery.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_execution_authorizer(
            self,
            authorizer: std::sync::Arc<dyn crate::TaskExecutionAuthorizer>,
        ) -> Self {
            Self {
                inner: self.inner.task_execution_authorizer(authorizer),
            }
        }

        /// Hosts the application's Tasks supervisor for the lifetime of each serve.
        ///
        /// Uses the default in-memory runtime or one supplied by [`Self::final_tasks`].
        /// Building validates that the runtime has no other installed Task service. Serving waits
        /// for readiness before admitting requests and settles the service on exit.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_supervisor(
            self,
            supervisor: std::sync::Arc<dyn crate::ApplicationTaskSupervisor>,
        ) -> Self {
            Self {
                inner: self.inner.task_supervisor(supervisor),
            }
        }

        /// Bounds concurrent application handoffs in the hosted Tasks service.
        ///
        /// Defaults to 32. Values from 1 through 256 are accepted; 1 requests
        /// sequential execution. Invalid values are rejected when building.
        /// Applies to [`Self::task_supervisor`] in either builder-call order.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_concurrency(self, max_concurrent_handoffs: usize) -> Self {
            Self {
                inner: self.inner.task_concurrency(max_concurrent_handoffs),
            }
        }

        /// Registers an ordinary component available after either successful
        /// Auto-era admission.
        #[must_use]
        pub fn tool<H: crate::ToolHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.tool(handler),
            }
        }

        /// Registers a dynamically transformed tool handler.
        #[must_use]
        pub fn transformed_tool(self, tool: crate::TransformedTool) -> Self {
            Self {
                inner: self.inner.transformed_tool(tool),
            }
        }

        #[must_use]
        pub fn resource<H: crate::ResourceHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.resource(handler),
            }
        }

        #[must_use]
        pub fn resource_subscriptions(self) -> Self {
            Self {
                inner: self.inner.resource_subscriptions(),
            }
        }

        /// Registers a full RFC 6570 catalog/completion template without a reader.
        /// A compatible exact-2024 view is used only for a legacy connection
        /// selected by Auto admission.
        #[must_use]
        pub fn resource_template(self, template: crate::FinalResourceTemplate) -> Self {
            Self {
                inner: self.inner.final_resource_template(template),
            }
        }

        #[must_use]
        pub fn prompt<H: crate::PromptHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.prompt(handler),
            }
        }

        /// Mounts another Auto server's catalog into this builder.
        ///
        /// A nonempty prefix rewrites tool and prompt names as `{prefix}/{name}`.
        /// Resource and template URIs stay exact so they remain absolute final
        /// URIs. Pass `None` to keep every child name exact.
        #[must_use]
        pub fn mount(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self
                    .inner
                    .mount_preserving_resource_uris(server.inner, prefix),
            }
        }

        /// Mounts only tools from another Auto server.
        #[must_use]
        pub fn mount_tools(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_tools(server.inner, prefix),
            }
        }

        /// Mounts only resources and templates from another Auto server.
        ///
        /// A nonempty prefix is not an absolute final URI, so those entries
        /// stay off the modern catalog. Pass `None` to keep resource URIs exact.
        #[must_use]
        pub fn mount_resources(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_resources(server.inner, prefix),
            }
        }

        /// Mounts only prompts from another Auto server.
        #[must_use]
        pub fn mount_prompts(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_prompts(server.inner, prefix),
            }
        }

        #[must_use]
        pub fn completion_handler<H: crate::CompletionHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.completion_handler(handler),
            }
        }

        #[must_use]
        pub fn prompt_completion_handler<H: crate::CompletionHandler + 'static>(
            self,
            prompt_name: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self.inner.prompt_completion_handler(prompt_name, handler),
            }
        }

        #[must_use]
        pub fn resource_template_completion_handler<H: crate::CompletionHandler + 'static>(
            self,
            uri_template: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self
                    .inner
                    .resource_template_completion_handler(uri_template, handler),
            }
        }

        #[must_use]
        pub fn legacy_resource_template_completion_handler<
            H: crate::CompletionHandler + 'static,
        >(
            self,
            uri_template: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self
                    .inner
                    .legacy_resource_template_completion_handler(uri_template, handler),
            }
        }

        #[must_use]
        pub fn instructions(self, instructions: impl Into<String>) -> Self {
            Self {
                inner: self.inner.instructions(instructions),
            }
        }

        #[must_use]
        pub fn title(self, title: impl Into<String>) -> Self {
            Self {
                inner: self.inner.title(title),
            }
        }

        #[must_use]
        pub fn description(self, description: impl Into<String>) -> Self {
            Self {
                inner: self.inner.description(description),
            }
        }

        #[must_use]
        pub fn website_url(self, website_url: impl Into<String>) -> Self {
            Self {
                inner: self.inner.website_url(website_url),
            }
        }

        #[must_use]
        pub fn icons(self, icons: Vec<crate::RawIcon>) -> Self {
            Self {
                inner: self.inner.icons(icons),
            }
        }

        #[must_use]
        pub fn with_console_config(self, config: crate::ConsoleConfig) -> Self {
            Self {
                inner: self.inner.with_console_config(config),
            }
        }

        #[must_use]
        pub fn with_banner(self, style: crate::BannerStyle) -> Self {
            Self {
                inner: self.inner.with_banner(style),
            }
        }

        #[must_use]
        pub fn without_banner(self) -> Self {
            Self {
                inner: self.inner.without_banner(),
            }
        }

        #[must_use]
        pub fn with_traffic_logging(self, verbosity: crate::TrafficVerbosity) -> Self {
            Self {
                inner: self.inner.with_traffic_logging(verbosity),
            }
        }

        /// Forces plain-text console output without colors or styling.
        #[must_use]
        pub fn plain_mode(self) -> Self {
            Self {
                inner: self.inner.plain_mode(),
            }
        }

        /// Forces ANSI color output even when stderr is not a TTY.
        #[must_use]
        pub fn force_color(self) -> Self {
            Self {
                inner: self.inner.force_color(),
            }
        }

        /// Returns a reference to the current console configuration.
        #[must_use]
        pub fn console_config(&self) -> &crate::ConsoleConfig {
            self.inner.console_config()
        }

        #[must_use]
        pub fn build(self) -> Server {
            self.try_build()
                .unwrap_or_else(|error| panic!("Auto facade server build rejected: {error}"))
        }

        pub fn try_build(self) -> McpResult<Server> {
            let inner = self
                .inner
                .try_build()
                .map_err(|error| McpError::invalid_params(error.to_string()))?;
            if inner.protocol_policy() != ProtocolPolicy::Auto {
                return Err(McpError::invalid_request(
                    "Auto facade server rejected a conflicting reserved launch policy",
                ));
            }
            Ok(Server { inner })
        }

        /// Builds a live dual-era HTTP endpoint with an exact legacy SSE origin.
        ///
        /// `legacy_origin` is used only for the exact MCP 2024-11-05 SSE
        /// endpoint event; modern Streamable HTTP remains at the configured MCP
        /// path.
        pub fn build_http_endpoint(
            self,
            legacy_origin: impl Into<String>,
        ) -> Result<crate::ServerHttpEndpoint, crate::ServerHttpEndpointError> {
            self.try_build()
                .map_err(|error| {
                    crate::ServerHttpEndpointError::InvalidConfiguration(error.to_string())
                })?
                .into_http_endpoint(legacy_origin)
        }
    }

    /// A server constructed through the immutable Auto facade policy.
    pub struct Server {
        inner: fastmcp_server::Server,
    }

    #[cfg(all(test, feature = "testing"))]
    impl Server {
        pub(crate) fn into_inner(self) -> fastmcp_server::Server {
            self.inner
        }
    }

    /// A bound Auto HTTP listener that retains the selected era per connection.
    pub struct HttpServer {
        inner: fastmcp_server::BoundHttpServer,
    }

    impl HttpServer {
        /// Retains bounded observations and connection admission for this listener.
        #[must_use]
        pub fn operator_handle(&self) -> crate::HttpOperatorHandle {
            self.inner.operator_handle()
        }

        pub fn local_addr(&self) -> McpResult<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        pub async fn serve(self, cx: &Cx) -> McpResult<crate::HttpServerShutdown> {
            self.inner.serve(cx).await
        }
    }

    impl Server {
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::Auto
        }

        /// Installs default-deny request-scope authorization ahead of
        /// application middleware and handlers on ordinary dispatch paths.
        ///
        /// Also installs original-operation and management Task authorization
        /// when local or proxied Tasks are configured. See
        /// [`fastmcp_server::Server::with_scope_authorization`] for full
        /// authentication, Task, and non-OAuth error semantics.
        pub fn with_scope_authorization(
            self,
            policy: crate::ScopeRequestPolicy,
        ) -> McpResult<Self> {
            self.inner
                .with_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        /// Installs named-operation and method scope authorization ahead of
        /// application caches, middleware, and handlers on ordinary dispatch
        /// paths.
        ///
        /// Calling twice intersects policies. See
        /// [`fastmcp_server::Server::with_operation_scope_authorization`] for
        /// Task authorization and unknown-target parity boundaries.
        pub fn with_operation_scope_authorization(
            self,
            policy: crate::OperationScopePolicy,
        ) -> McpResult<Self> {
            self.inner
                .with_operation_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        pub fn server_discovery(&self) -> McpResult<crate::ServerDiscoverResult> {
            self.inner.server_discovery()
        }

        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn final_task_runtime(&self) -> Option<&crate::FinalTaskRuntime> {
            self.inner.final_task_runtime()
        }

        /// Explicit host review of one recovered Task against the current tool.
        /// See [`fastmcp_server::Server::reauthorize_file_task`] for its authority,
        /// CAS, output-schema, and restart boundaries.
        #[cfg(feature = "tasks")]
        pub fn reauthorize_file_task(
            &self,
            store: &crate::FileFinalTaskStore,
            expected: &crate::FinalTaskSnapshot,
        ) -> McpResult<Option<crate::FinalTaskSnapshot>> {
            self.inner.reauthorize_file_task(store, expected)
        }

        pub fn publish_subscription_notification(
            &self,
            notification: crate::ServerNotification,
        ) -> McpResult<usize> {
            self.inner.publish_subscription_notification(notification)
        }

        /// Retains weak publication access after moving this server into its
        /// caller-owned HTTP/stdio lifecycle. No producer task is started.
        #[must_use]
        pub fn subscription_publisher(&self) -> crate::server::FinalSubscriptionPublisher {
            self.inner.subscription_publisher()
        }

        pub fn open_subscription_listen(
            &self,
            subscription_id: crate::RequestId,
            notifications: crate::SubscriptionFilter,
            notification_sender: crate::NotificationSender,
        ) -> McpResult<fastmcp_server::SubscriptionListenHandle> {
            self.inner
                .open_subscription_listen(subscription_id, notifications, notification_sender)
        }

        /// Opens a resource subscription bound to the supplied caller context.
        pub fn open_subscription_listen_in_context(
            &self,
            request_ctx: &crate::McpContext,
            subscription_id: crate::RequestId,
            notifications: crate::SubscriptionFilter,
            notification_sender: crate::NotificationSender,
        ) -> McpResult<fastmcp_server::SubscriptionListenHandle> {
            self.inner.open_subscription_listen_in_context(
                request_ctx,
                subscription_id,
                notifications,
                notification_sender,
            )
        }

        #[cfg(feature = "tasks")]
        pub fn publish_task_status_notification(
            &self,
            notification: crate::FinalTaskStatusNotification,
        ) -> McpResult<usize> {
            self.inner.publish_task_status_notification(notification)
        }

        /// Begins graceful termination for all live final subscription streams.
        #[must_use]
        pub fn terminate_subscription_streams(&self) -> usize {
            self.inner.terminate_subscription_streams()
        }

        /// Returns a point-in-time snapshot of server statistics, or `None`
        /// when statistics collection was disabled via [`ServerBuilder::without_stats`].
        #[must_use]
        pub fn stats(&self) -> Option<crate::StatsSnapshot> {
            self.inner.stats()
        }

        /// Returns the raw server statistics collector, or `None` when disabled.
        #[must_use]
        pub fn stats_collector(&self) -> Option<&crate::ServerStats> {
            self.inner.stats_collector()
        }

        /// Returns the configured server identity metadata.
        #[must_use]
        pub fn info(&self) -> &ServerInfo {
            self.inner.info()
        }

        /// Returns the configured server capabilities.
        #[must_use]
        pub fn capabilities(&self) -> &ServerCapabilities {
            self.inner.capabilities()
        }

        /// Returns whether this server has registered tools.
        #[must_use]
        pub fn has_tools(&self) -> bool {
            self.inner.has_tools()
        }

        /// Returns whether this server has registered resources or templates.
        #[must_use]
        pub fn has_resources(&self) -> bool {
            self.inner.has_resources()
        }

        /// Returns whether this server has registered prompts.
        #[must_use]
        pub fn has_prompts(&self) -> bool {
            self.inner.has_prompts()
        }

        /// Returns the installed frozen extension handler registry, if configured.
        #[must_use]
        pub fn extension_handler_registry(&self) -> Option<&ExtensionHandlerRegistry> {
            self.inner.extension_handler_registry()
        }

        /// Returns the canonical descriptor receipt for the installed extension registry.
        #[must_use]
        pub fn extension_registry_receipt(&self) -> Option<&ExtensionRegistryReceipt> {
            self.inner.extension_registry_receipt()
        }

        /// Renders a Rich server statistics panel to stderr when stats are enabled.
        pub fn display_stats(&self) {
            self.inner.display_stats();
        }

        /// Returns the active server logging configuration.
        #[must_use]
        pub fn logging_config(&self) -> &crate::LoggingConfig {
            self.inner.logging_config()
        }

        /// Returns the active server console configuration.
        #[must_use]
        pub fn console_config(&self) -> &crate::ConsoleConfig {
            self.inner.console_config()
        }

        /// Consumes this Auto server into a live dual-era HTTP endpoint.
        ///
        /// `legacy_origin` is used only for the exact MCP 2024-11-05 SSE
        /// endpoint event; modern Streamable HTTP remains at the configured MCP
        /// path.
        pub fn into_http_endpoint(
            self,
            legacy_origin: impl Into<String>,
        ) -> Result<crate::ServerHttpEndpoint, crate::ServerHttpEndpointError> {
            self.inner.into_http_endpoint(legacy_origin)
        }

        pub async fn bind_http(self, cx: &Cx, addr: impl Into<String>) -> McpResult<HttpServer> {
            self.inner
                .bind_http(cx, addr)
                .await
                .map(|inner| HttpServer { inner })
        }

        pub async fn serve_http(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<crate::HttpServerShutdown> {
            self.inner.serve_http(cx, addr).await
        }

        #[cfg(feature = "websocket-experimental")]
        pub async fn bind_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<crate::BoundWebSocketServer> {
            self.inner.bind_websocket(cx, addr).await
        }

        #[cfg(feature = "websocket-experimental")]
        pub async fn serve_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<crate::WebSocketServerShutdown> {
            self.inner.serve_websocket(cx, addr).await
        }

        /// Serves Auto-selected MCP over one bounded in-process connection.
        ///
        /// The opening request selects modern or exact MCP 2024-11-05 once.
        /// Receive, request execution, and response backpressure stay on the
        /// caller's runtime. A timer driver is required; asynchronous handlers
        /// need neither a reactor nor a blocking pool. Synchronous handlers
        /// still require the caller's blocking facility.
        ///
        /// Closing the peer's send half starts a bounded response drain. Keep
        /// its receive half alive to collect accepted results before EOF.
        pub async fn serve_memory(
            self,
            cx: &Cx,
            transport: crate::memory::MemoryTransport,
        ) -> McpResult<()> {
            self.inner.serve_memory(cx, transport).await
        }

        /// Serves Auto-selected MCP over caller-owned asynchronous NDJSON I/O.
        ///
        /// The opening request selects modern or exact MCP 2024-11-05 once;
        /// the protocol era remains fixed for the connection. Ingress, request
        /// execution, and egress share the caller's runtime. This returning
        /// lifecycle creates no nested runtime, thread, or detached receive pump.
        /// The reader and writer must already be nonblocking async endpoints.
        /// Synchronous tools require a caller-configured blocking facility.
        pub async fn serve_stdio_io<R, W>(self, cx: &Cx, reader: R, writer: W) -> McpResult<()>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.serve_stdio_io(cx, reader, writer).await
        }

        /// Binds native NDJSON endpoints with observations available before serving.
        ///
        /// Retain the bound server's operator handle, then call its `serve` method
        /// on the caller's runtime. Capture observes retained output without I/O.
        pub fn bind_stdio_io<R, W>(self, reader: R, writer: W) -> crate::BoundStdioServer<R, W>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.bind_stdio_io(reader, writer)
        }

        /// Runs this Auto server over stdio on the supplied caller-owned context.
        ///
        /// The facade does not create a runtime or detach the stdio pump; the
        /// provided context remains the owner of cancellation and structured
        /// shutdown.
        pub async fn run_stdio_with_cx(self, cx: &Cx) -> ! {
            self.inner.run_stdio_with_cx(cx).await
        }

        /// Runs this Auto server on a caller-owned transport until it closes.
        ///
        /// Unlike [`Self::run_stdio_with_cx`], this returning lifecycle does
        /// not terminate the process, so embedding applications retain
        /// structured shutdown and error handling.
        /// This is a synchronous loop: async callers must use their
        /// [`Cx::spawn_blocking`] pool and await its task handle, passing the
        /// blocking closure's child context into this method.
        pub fn run_transport_returning_with_cx<T>(self, cx: &Cx, transport: T) -> McpResult<()>
        where
            T: crate::Transport + Send + 'static,
        {
            self.inner.run_transport_returning_with_cx(cx, transport)
        }
    }

    /// Creates the public client builder with Auto's default stdio plan.
    #[must_use]
    pub fn client_builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Creates a server builder pinned to dual-era Auto admission.
    #[must_use]
    pub fn server_builder(name: impl Into<String>, version: impl Into<String>) -> ServerBuilder {
        ServerBuilder::new(name, version)
    }
}

/// Primary MCP 2026-07-28 public vocabulary.
///
/// This module deliberately names the modern discovery, extension, endpoint,
/// and policy surfaces instead of relying on the legacy root constant. The
/// underlying server/client implementations retain their own qualification
/// boundaries; re-exporting a type here does not claim aggregate protocol
/// conformance. In particular, it does not expose the legacy reverse JSON-RPC
/// transport senders, policy-reset APIs, dual-era HTTP connectors, or the
/// era-less server dispatcher. Use the root exports for intentionally
/// unqualified integration seams, or
/// `legacy_2024` for exact-2024 APIs.
///
/// ```compile_fail
/// use fastmcp_rust::modern::{ClientBuilder, ProtocolPolicy};
///
/// let _ = ClientBuilder::new().protocol_plan(ProtocolPolicy::LegacyOnly);
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{ClientBuilder, ReverseRequestHandlers};
///
/// let _ = ClientBuilder::new().reverse_request_handlers(ReverseRequestHandlers::new());
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{CoreRequest, CoreResult, decode_peer_result};
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::CancellationWireMessage;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{
///     CancellationRequested, McpRequestCancellation, StreamableHttpRequestCancellation,
/// };
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::ResourceTemplate;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{ClientHttpConnection, DualEraHttpEndpoint};
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::ServerBuilder;
///
/// let server = ServerBuilder::new("final-only", "1.0.0").build();
/// let _ = server.dispatch_request;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::ServerBuilder;
///
/// let _ = ServerBuilder::new("final-only", "1.0.0").resource_subscriptions();
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::AsyncWsClientTransport;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{ModernHttpClient, ModernHttpConnectOutcome};
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::ModernHttpExecutor;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::BoundHttpServer;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::Client;
///
/// fn escape(client: Client) {
///     let _ = client.inner;
/// }
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::HttpClient;
///
/// fn escape(client: HttpClient) {
///     let _ = client.inner;
/// }
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::modern::{Client, HttpClient, HttpServer, Server};
///
/// fn escape(client: Client, http_client: HttpClient, server: Server, http_server: HttpServer) {
///     let _ = std::ops::Deref::deref(&client);
///     let _ = std::ops::Deref::deref(&http_client);
///     let _ = std::ops::Deref::deref(&server);
///     let _ = std::ops::Deref::deref(&http_server);
/// }
/// ```
pub mod modern {
    pub use crate::{
        ResourceSubscriptionMatcher, ResourceSubscriptionRelations, SubscriptionListenRequest,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_client::StdioTaskSubscriptionEvent;
    pub use fastmcp_client::http_executor::parameter_headers::{
        GatewayToolHeaders, MAX_TOOL_HEADER_REQUEST_BYTES, ReviewedToolHeaders,
        ToolHeaderDispatchError,
    };
    pub use fastmcp_client::http_executor::{
        MAX_MODERN_HTTP_PROBE_BODY_BYTES, MODERN_MCP_ACCEPT, MODERN_MCP_ACCEPT_ENCODING,
        MODERN_MCP_CONTENT_TYPE, ModernHttpClientError, ModernHttpExecutorError,
        ModernHttpExtensionEvent, ModernHttpExtensionExecution, ModernHttpFinalCoreEvent,
        ModernHttpFinalCoreListenError, ModernHttpRequestControl, ModernHttpRequestExecution,
        ModernHttpSubscriptionListenCollector, ModernHttpSubscriptionListenError,
        ModernHttpSubscriptionListenEvent, ModernHttpSubscriptionListener,
        ModernHttpSubscriptionTermination,
    };
    pub use fastmcp_client::sse::SseLimits;
    pub use fastmcp_client::{
        AsyncStdioClient, AsyncStdioClientBuilder, AsyncStdioExtensionEvent,
        AsyncStdioExtensionExecution, AsyncStdioRequestEvent, AsyncStdioRequestExecution,
        AsyncStdioSubscriptionEvent, AsyncStdioSubscriptionExecution, BoundedListPage,
        CachePartitionKey, CompletionContext, CompletionParams, CompletionReference,
        DEFAULT_FINAL_CACHE_CAPACITY, DEFAULT_FINAL_CACHE_MAX_BYTES, ExecutionTerminalReason,
        ExecutionTerminalRecord, ExecutionTerminalState, FinalCacheGeneration, FinalCacheInsert,
        FinalCacheKey, FinalCacheLookup, FinalCacheMiss, FinalCacheResultSet, FinalCacheStats,
        FinalCacheTtlDiagnostic, FinalResultCache, HttpClientError, HttpSubscriptionListener,
        HttpSubscriptionRecoveryError, HttpSubscriptionRecoveryPolicy, HttpSubscriptionWatch,
        HttpSubscriptionWatchEvent, ListPageLimits, MAX_FINAL_CACHE_CAPACITY,
        MAX_FINAL_CACHE_MAX_BYTES, MAX_HTTP_EXECUTION_REQUEST_BYTES, MAX_HTTP_IN_FLIGHT_EXECUTIONS,
        MAX_HTTP_RETAINED_EXECUTION_BYTES, MAX_MRTR_CONTINUATION_ROUNDS, MAX_MRTR_INPUT_RESPONSES,
        MAX_MRTR_TOTAL_INPUT_RESPONSES, MemoryClient, MemoryClientBuilder, MemoryExtensionEvent,
        MemoryExtensionExecution, MemoryRequestEvent, MemoryRequestExecution,
        MemorySubscriptionEvent, MemorySubscriptionExecution, ModernElicitationRequestHandler,
        ModernRootsRequestHandler, ModernSamplingRequestHandler, MrtrInputResponses,
        MrtrResponderFuture, OpaquePagination, PaginationBounds, PendingRequestRecord,
        ProgressCallback, RequestTimeoutPolicy, RequestTimeoutSource, ReverseRequestCancellation,
        ReverseRequestFuture, ReverseRequestHandlers, StdioSubscriptionEvent, SubscriptionFilter,
        SubscriptionListenCollector, SubscriptionTimeoutPolicy,
    };
    #[cfg(unix)]
    pub use fastmcp_client::{
        StdioInterruptedRequest, StdioProcessExit, StdioRecovery, StdioRestartError,
        StdioRestartPolicy, StdioSubscriptionRecovery, SupervisedStdioClient,
    };
    pub use fastmcp_core::trace::{
        BaggageForwardingLimits, OutboundTraceDecision, OutboundTracePolicy, TraceContextError,
        TraceContextRecovery, TraceEndpoint, TracePolicyDiagnostic, TracePolicyError,
        TracePolicyOutcome, TracePropagationRule, TraceTransport,
    };
    pub use fastmcp_core::{
        CanonicalHttpUrl, ClientCapabilityInfo, ClientImplementationInfo, ClientRoot, Cx,
        ElicitationAction, ElicitationMode, ElicitationRequest, ElicitationResponse,
        ElicitationSender, MAX_PROMPT_GET_DEPTH, MAX_RESOURCE_READ_DEPTH, MAX_TOOL_CALL_DEPTH,
        McpCatalogKind, McpContext, McpContextLeaseGuard, McpError, McpLogLevel, McpOutcome,
        McpRequestCancellation, McpResult, NoOpElicitationSender, NoOpNotificationSender,
        NoOpSamplingSender, NotificationSender, Outcome, ProgressReporter, PromptCaller,
        PromptGetResult, PromptMessageItem, PromptMessageRole, ResourceContentItem,
        ResourceReadResult, ResourceReader, RootsProvider, SamplingIncludeContext,
        SamplingMessageContent, SamplingModelHint, SamplingModelPreferences, SamplingRequest,
        SamplingRequestMessage, SamplingResponse, SamplingRole, SamplingSender, SamplingStopReason,
        ServerCapabilityInfo, ToolCallResult, ToolCaller, ToolContentItem, logging,
    };
    pub use fastmcp_derive::{JsonSchema, prompt, resource, tool};
    pub use fastmcp_protocol::common_types::{
        AbsoluteUri, AnnotationAudience, Annotations, CancellationNotification,
        CancellationRequestId, CommonTypeError, CommonWireDirection, ContentBlock,
        EmbeddedResourceContents, ExactNonNegativeJsonNumber, FinalCommonTypesSchema, IconTheme,
        Implementation, JsonInteger, LoggingLevel, OpaqueCursor, OpenMetadata, RawIcon,
        RawIconSourceUri, ResourceLink, SamplingContentBlock, TraceContext,
        UntrustedCancellationReason,
    };
    pub use fastmcp_protocol::extensions::{
        ClientExtensionDiscovery, EffectiveExtensionSettings, ExtensionDescriptor,
        ExtensionDescriptorRegistry, ExtensionDirection, ExtensionDiscovery,
        ExtensionDispatchError, ExtensionFallbackPolicy, ExtensionHttpEraDisposition, ExtensionId,
        ExtensionInactiveReason, ExtensionLocalEnablement, ExtensionMethodDescriptor,
        ExtensionNegotiationError, ExtensionNegotiationResolver, ExtensionNotificationDescriptor,
        ExtensionPeer, ExtensionRegistryError, ExtensionRegistryReceipt,
        ExtensionRoutingHeaderDescriptor, ExtensionSettings,
        ExtensionSettingsCompatibilityResolver, ExtensionSettingsResolution,
        ExtensionSettingsSchema, MAX_EXTENSION_DESCRIPTORS, MAX_EXTENSION_ID_BYTES,
        MAX_EXTENSION_MEMBER_NAME_BYTES, MAX_EXTENSION_REGISTRY_CANONICAL_BYTES,
        MAX_EXTENSION_ROUTING_HEADER_BYTES, MAX_EXTENSION_ROUTING_HEADERS,
        MAX_EXTENSION_SETTINGS_ENTRIES, MAX_EXTENSION_SETTINGS_KEY_BYTES,
        MAX_EXTENSION_SETTINGS_NESTING, MAX_EXTENSION_SETTINGS_VALUE_BYTES,
        MAX_STDIO_CORRELATION_METHODS, NegotiatedExtension, NegotiatedExtensionSet,
        NotificationActivationProofDescriptor, NotificationActivationProofLocation,
        RejectingExtensionNegotiationResolver, ServerExtensionDiscovery, StdioCorrelationCodec,
        StdioCorrelationDescriptor, StdioNotificationCorrelation,
    };
    pub use fastmcp_protocol::methods::Final2026Peer;
    pub use fastmcp_protocol::protocol_policy::MODERN_PROTOCOL_VERSION;
    pub use fastmcp_protocol::schema::FINAL_JSON_SCHEMA_DIALECT;
    pub use fastmcp_protocol::{
        AdmittedFinalFormSchema, AdmittedSchema, CacheScope, CacheTtl, CacheTtlConversionError,
        CacheableResult, ClientCapabilities, ClientInfo, ClientNotification, CompleteResult,
        CompleteResultPayload, DiscoveryCacheHints, ElicitAction, ElicitCompleteNotificationParams,
        ElicitContentValue, ElicitMode, ElicitRequestFormParams, ElicitRequestParams,
        ElicitRequestUrlParams, ElicitRequestedSchema, ElicitResult, ElicitationCapability,
        ElicitationRequiredErrorData, ExactJsonMember, ExactJsonObject, ExactJsonValue,
        FINAL_CLIENT_CAPABILITIES_META_KEY, FINAL_CLIENT_INFO_META_KEY,
        FINAL_PROTOCOL_VERSION as PROTOCOL_VERSION, FINAL_PROTOCOL_VERSION_META_KEY,
        FINAL_SERVER_INFO_META_KEY, FinalArguments, FinalBaseMetadata, FinalCallToolParams,
        FinalCallToolResult, FinalCancelledNotificationParams, FinalCompletionArgument,
        FinalCompletionContext, FinalCompletionParams, FinalCompletionReference,
        FinalCompletionResult, FinalCompletionValues, FinalCoreRequest, FinalCoreResult,
        FinalCoreResultType, FinalCreateMessageInputRequiredResult, FinalCreateMessageParams,
        FinalCreateMessageResult, FinalEmbeddedCreateMessageParams, FinalEmbeddedElicitationParams,
        FinalEmbeddedElicitationResult, FinalEmbeddedFormElicitationParams, FinalEmbeddedInputKind,
        FinalEmbeddedInputRequest, FinalEmbeddedInputResponse, FinalEmbeddedRootsListParams,
        FinalEmbeddedRootsListResult, FinalEmbeddedUrlElicitationParams,
        FinalEmptyNotificationParams, FinalEmptyParams, FinalEmptyResult, FinalGetPromptParams,
        FinalGetPromptResult, FinalHttpRequestMetadata, FinalInputRequiredResultType,
        FinalInputResponseCorrelationError, FinalInputResponses, FinalListParams,
        FinalListPromptsResult, FinalListResourceTemplatesResult, FinalListResourcesResult,
        FinalListToolsResult, FinalLogMessageParams, FinalNotificationError,
        FinalProgressNotificationParams, FinalPrompt, FinalPromptArgument, FinalPromptMessage,
        FinalProtocolVersion, FinalReadResourceParams, FinalReadResourceResult,
        FinalRequestAdmission, FinalRequestMeta, FinalResource, FinalResourceTemplate,
        FinalResourceUpdatedNotificationParams, FinalSamplingMessage, FinalSamplingMessageContent,
        FinalSamplingMessageContentBlock, FinalSubscriptionsAcknowledgedNotificationParams,
        FinalSubscriptionsListenParams, FinalSubscriptionsListenResult, FinalTool,
        FinalToolAnnotations, FinalToolChoice, FinalToolChoiceMode, FormElicitationCapability,
        HEADER_MISMATCH_ERROR_CODE, HeaderMismatchError, HeaderMismatchReason, IncludeContext,
        InputRequiredResult, JsonRpcRequest, ListPromptsParams, ListResourceTemplatesParams,
        ListResourcesParams, ListToolsParams, MAX_RESULT_CONTAINER_MEMBERS, MAX_RESULT_DEPTH,
        MAX_RESULT_ENCODED_BYTES, MAX_RESULT_NUMBER_BYTES, MAX_RESULT_STRING_BYTES,
        MCP_METHOD_HEADER, MCP_NAME_HEADER, MCP_PROTOCOL_VERSION_HEADER,
        MISSING_REQUIRED_CLIENT_CAPABILITY_ERROR_CODE, MetadataView,
        MissingRequiredClientCapabilityError, ModelHint, ModelPreferences, PaginatedResult,
        ProgressMarker, ProtocolVersionError as FinalProtocolVersionError, RawResultEnvelope,
        RequestAdmissionError, RequestId, RequestVersionMetadata, RequiredCapabilitiesError,
        ResultMeta, ReversibleResourceTemplate, Role, Root, RootsCapability,
        SERVER_DISCOVER_METHOD, SERVER_DISCOVER_SUPPORTED_VERSIONS,
        SUPPORTED_FINAL_PROTOCOL_VERSIONS, SamplingCapability, SchemaAdmissionError,
        SchemaRegistryError, SchemaRegistryLimits, SchemaResourceRegistry, ServerBehavior,
        ServerBehaviorRegistry, ServerDiscoverCapabilities, ServerDiscoverRequest,
        ServerDiscoverResult, ServerDiscoveryError, ServerInstructionError, ServerInstructions,
        ServerNotification, StopReason, TemplateValue, TemplateValues, TypedCompleteMembers,
        UNSUPPORTED_PROTOCOL_VERSION_ERROR_CODE, UnknownResultMembers,
        UnsupportedProtocolVersionError, UriTemplate, UriTemplateError, UriTemplateExpansionLimits,
        UriTemplateExpression, UriTemplateModifier, UriTemplateOperator, UriTemplatePart,
        UrlElicitationCapability, ValidationError, ValidationResult, admit_final_form_schema,
        admit_final_http_request, admit_final_request, admit_final_schema, decode_typed_complete,
        encode_complete_result, encode_result, exact_json_from_serde, exact_json_to_serde,
        parse_exact_json, validate_final_core_result, validate_final_protocol_version,
    };
    pub use fastmcp_protocol::{common_types, http_headers, schema};

    /// Curated final extension vocabulary.
    ///
    /// This is deliberately not a re-export of `fastmcp_protocol::extensions`:
    /// an Apps-enabled transitive dependency must not make MCP Apps names
    /// available through an Apps-disabled facade.
    pub mod extensions {
        /// Capability-restricted, compile-linked extension authoring.
        ///
        /// Install a registration with [`super::ServerBuilder::extension`].
        /// Its context exposes negotiated settings and cancellation observation,
        /// and cannot grant access to the runtime, credentials, or raw ingress.
        /// This surface supports typed client-to-server requests/notifications and
        /// request-owned server notifications on modern stdio and memory transports.
        #[cfg(feature = "extension-authoring")]
        pub mod authoring {
            #[cfg(feature = "proxy")]
            pub use fastmcp_server::extensions::authoring::ExtensionHttpUpstream;
            #[cfg(feature = "proxy")]
            pub use fastmcp_server::extensions::authoring::ExtensionMemoryUpstream;
            #[cfg(all(feature = "proxy", unix))]
            pub use fastmcp_server::extensions::authoring::ExtensionStdioUpstream;
            #[cfg(all(feature = "proxy", feature = "websocket-experimental"))]
            pub use fastmcp_server::extensions::authoring::ExtensionWebSocketUpstream;
            pub use fastmcp_server::extensions::authoring::{
                ExtensionBuilder, ExtensionContext, ExtensionDescriptor, ExtensionHandler,
                ExtensionNotification, ExtensionNotificationContext, ExtensionNotificationHandler,
                ExtensionRegistration, ExtensionRequestNotification,
            };
        }

        pub use fastmcp_protocol::extensions::{
            ClientExtensionDiscovery, EffectiveExtensionSettings, ExtensionDescriptor,
            ExtensionDescriptorRegistry, ExtensionDirection, ExtensionDiscovery,
            ExtensionDispatchError, ExtensionFallbackPolicy, ExtensionHttpEraDisposition,
            ExtensionId, ExtensionInactiveReason, ExtensionLocalEnablement,
            ExtensionMethodDescriptor, ExtensionNegotiationError, ExtensionNegotiationResolver,
            ExtensionNotificationDescriptor, ExtensionPeer, ExtensionRegistryError,
            ExtensionRegistryReceipt, ExtensionRoutingHeaderDescriptor, ExtensionSettings,
            ExtensionSettingsCompatibilityResolver, ExtensionSettingsResolution,
            ExtensionSettingsSchema, MAX_EXTENSION_DESCRIPTORS, MAX_EXTENSION_ID_BYTES,
            MAX_EXTENSION_MEMBER_NAME_BYTES, MAX_EXTENSION_REGISTRY_CANONICAL_BYTES,
            MAX_EXTENSION_ROUTING_HEADER_BYTES, MAX_EXTENSION_ROUTING_HEADERS,
            MAX_EXTENSION_SETTINGS_ENTRIES, MAX_EXTENSION_SETTINGS_KEY_BYTES,
            MAX_EXTENSION_SETTINGS_NESTING, MAX_EXTENSION_SETTINGS_VALUE_BYTES,
            MAX_STDIO_CORRELATION_METHODS, NegotiatedExtension, NegotiatedExtensionSet,
            NotificationActivationProofDescriptor, NotificationActivationProofLocation,
            RejectingExtensionNegotiationResolver, ServerExtensionDiscovery, StdioCorrelationCodec,
            StdioCorrelationDescriptor, StdioNotificationCorrelation,
        };

        #[cfg(feature = "apps")]
        pub use fastmcp_protocol::extensions::{
            MAX_MCP_APPS_MIME_TYPE_BYTES, MAX_MCP_APPS_MIME_TYPES,
            MCP_APPS_ACTIVATION_PREDICATE_ID, MCP_APPS_CLIENT_SETTINGS_SCHEMA_ID,
            MCP_APPS_DOWNLOAD_FILE_METHOD, MCP_APPS_HOST_CONTEXT_CHANGED_NOTIFICATION,
            MCP_APPS_HTML_MIME_TYPE, MCP_APPS_INITIALIZE_METHOD, MCP_APPS_INITIALIZED_NOTIFICATION,
            MCP_APPS_MESSAGE_METHOD, MCP_APPS_NEGOTIATION_RESOLVER_ID, MCP_APPS_OPEN_LINK_METHOD,
            MCP_APPS_REQUEST_DISPLAY_MODE_METHOD, MCP_APPS_REQUEST_TEARDOWN_NOTIFICATION,
            MCP_APPS_RESOURCE_TEARDOWN_METHOD, MCP_APPS_SANDBOX_PROXY_READY_NOTIFICATION,
            MCP_APPS_SANDBOX_RESOURCE_READY_NOTIFICATION, MCP_APPS_SERVER_SETTINGS_SCHEMA_ID,
            MCP_APPS_SIZE_CHANGED_NOTIFICATION, MCP_APPS_TOOL_CANCELLED_NOTIFICATION,
            MCP_APPS_TOOL_INPUT_NOTIFICATION, MCP_APPS_TOOL_INPUT_PARTIAL_NOTIFICATION,
            MCP_APPS_TOOL_RESULT_NOTIFICATION, MCP_APPS_UPDATE_MODEL_CONTEXT_METHOD,
            McpAppsClientSettings, McpAppsNegotiationResolver, OFFICIAL_MCP_APPS_EXTENSION_ID,
            official_mcp_apps_descriptor, official_mcp_apps_empty_server_settings,
            official_mcp_apps_extension_id, official_mcp_apps_negotiation_resolver,
            register_official_mcp_apps_extension, resolve_official_mcp_apps_settings,
        };

        #[cfg(feature = "tasks")]
        pub use fastmcp_protocol::extensions::{
            OFFICIAL_TASKS_EMPTY_SETTINGS_CODEC_ID, OFFICIAL_TASKS_EMPTY_SETTINGS_SCHEMA_ID,
            OFFICIAL_TASKS_EXTENSION_ID, OFFICIAL_TASKS_METHODS, OFFICIAL_TASKS_NOTIFICATION,
            OFFICIAL_TASKS_RESULT_DISCRIMINATOR, OfficialTasksNegotiationResolver,
            TasksNegotiationResolver, official_tasks_descriptor, official_tasks_empty_settings,
            official_tasks_extension_id, register_official_tasks_extension,
        };
    }
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_client::WebSocketResponse;
    pub use fastmcp_client::http_auth::BoundBearerCredential;
    #[cfg(feature = "enterprise-auth")]
    pub use fastmcp_server::auth::enterprise::{
        ENTERPRISE_AUTHORIZATION_EXTENSION_ID, EnterpriseAuthProvider,
        EnterpriseResourceConfiguration, EnterpriseResourceError, EnterpriseResourcePolicy,
    };
    pub use fastmcp_server::bidirectional::{
        DEFAULT_MAX_MRTR_INPUT_REQUESTS_PER_ROUND, DEFAULT_MAX_MRTR_INPUT_REQUESTS_TOTAL,
        DEFAULT_MAX_MRTR_REQUEST_STATE_BYTES, DEFAULT_MAX_MRTR_REQUEST_STATES,
        DEFAULT_MAX_MRTR_ROUNDS, DEFAULT_MRTR_REQUEST_STATE_TTL,
        HARD_MAX_MRTR_INPUT_REQUESTS_PER_ROUND, HARD_MAX_MRTR_INPUT_REQUESTS_TOTAL,
        HARD_MAX_MRTR_REQUEST_STATE_BYTES, HARD_MAX_MRTR_REQUEST_STATE_TTL,
        HARD_MAX_MRTR_REQUEST_STATES, HARD_MAX_MRTR_ROUNDS, MrtrCompletedInputs,
        MrtrExchangeRegistry, MrtrInputKind, MrtrInputRequest, MrtrInputRequests,
        MrtrInputRequired, MrtrInputResponse, MrtrInputResponses as ServerMrtrInputResponses,
        MrtrRequestState, MrtrRetry,
    };
    pub use fastmcp_server::caching::ResponseCachingMiddleware;
    pub use fastmcp_server::oauth::OAuthHttpRoutes;
    pub use fastmcp_server::providers;
    pub use fastmcp_server::rate_limiting::{
        RateLimitingMiddleware, SlidingWindowRateLimitingMiddleware,
    };
    pub use fastmcp_server::transform::{ArgTransform, TransformedTool, TransformedToolBuilder};
    pub use fastmcp_server::{
        AuthProvider, AuthRequest, BannerStyle, BoundStdioServer, BoxFuture, CompletionHandler,
        ConsoleConfig, DuplicateBehavior, ExtensionHandler, ExtensionHandlerInvocationError,
        ExtensionHandlerKey, ExtensionHandlerLookupError, ExtensionHandlerRegistrationError,
        ExtensionHandlerRegistry, FinalElicitation, FinalElicitationContextExt, FinalMethodOutcome,
        FinalResourceReadCacheHintProvenance, FinalRoots, FinalRootsContextExt, FinalSampling,
        FinalSamplingContextExt, FinalSubscriptionPublisher, FinalToolOutcome,
        FinalToolSchemaAuthority, HttpNonquiescentShutdown, HttpOperatorHandle, HttpServerConfig,
        HttpServerShutdown, HttpShutdownSettlement, LifespanHooks, LoggingConfig, Middleware,
        MiddlewareDecision, MountResult, PendingRequests, ProgressNotificationSender,
        PromptHandler, RequestSender, ResourceHandler, ServerExtensionConfigurationError,
        ServerHttpEndpoint, ServerHttpEndpointError, ServerStats, ShutdownHook, StartupHook,
        StatsSnapshot, SubscriptionListenHandle, TagFilters, ToolErrorKind, ToolExecutionMode,
        ToolHandler, TrafficVerbosity, TransportElicitationSender, TransportRootsProvider,
        TransportSamplingSender, UriParams, create_context_with_progress,
    };
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_server::{
        BoundWebSocketServer, WebSocketNonquiescentShutdown, WebSocketServerShutdown,
    };
    pub use fastmcp_transport::http::{
        StreamableHttpRequestIngress, StreamableHttpRequestResponseMessage,
        StreamableHttpRequestResponseSender,
    };
    pub use fastmcp_transport::memory::MemoryTransport;
    pub use fastmcp_transport::{
        ModernHttpRequestAdmission, SendPermit, StreamableHttpRequestResponseStream,
        StreamableHttpResponseStream, StreamableHttpTransport, Transport, TransportError,
    };
    pub use serde_json::{Map as JsonMap, Value as JsonValue};

    #[cfg(feature = "tasks")]
    pub use fastmcp_client::FinalTaskStreamWatch;
    #[cfg(feature = "tasks")]
    pub use fastmcp_client::{
        FinalTask, FinalTaskCancellationHandle, FinalTaskCancellationState, FinalTaskDrivePolicy,
        FinalTaskDriver, FinalTaskHandle, FinalTaskInputResponses, FinalTaskStatusNotification,
        FinalTaskSubmission, FinalTaskSubmissionError, FinalTaskSubmissionEvent,
        FinalTaskSubmissionState, FinalTaskWaitOutcome, FinalTaskWaitPolicy, FinalTaskWatch,
        FinalTaskWatchEvent, FinalToolCallOutcome, FinalUpdateTaskResult,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::extensions::{
        OFFICIAL_TASKS_EMPTY_SETTINGS_CODEC_ID, OFFICIAL_TASKS_EMPTY_SETTINGS_SCHEMA_ID,
        OFFICIAL_TASKS_EXTENSION_ID, OFFICIAL_TASKS_METHODS, OFFICIAL_TASKS_NOTIFICATION,
        OFFICIAL_TASKS_RESULT_DISCRIMINATOR, OfficialTasksNegotiationResolver,
        TasksNegotiationResolver, official_tasks_descriptor, official_tasks_empty_settings,
        official_tasks_extension_id, register_official_tasks_extension,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::tasks_extension::TASK_UPDATE;
    #[cfg(feature = "tasks")]
    pub use fastmcp_protocol::{
        CompleteTaskResult, CreateTaskResult, EmptyTaskResult, FinalCancelTaskParams,
        FinalCancelTaskResult, FinalGetTaskParams, FinalGetTaskResult, FinalTaskCallToolResult,
        FinalTaskError, FinalTaskId, FinalTaskStatus, FinalTaskStatusNotificationParams,
        MAX_TASK_ID_BYTES, MAX_TASK_INPUT_MAP_ENTRIES, MAX_TASK_SUBSCRIPTION_IDS,
        RELATED_TASK_META_KEY, TASK_CANCEL, TASK_GET, TASK_STATUS_NOTIFICATION,
        TASK_SUBSCRIPTION_IDS_KEY, TASKS_EXTENSION, TaskBase as FinalTaskBase,
        TaskDuration as FinalTaskDuration, TaskInputLedger as FinalTaskInputLedger,
        TaskInputRequests as FinalTaskInputRequests, TaskMethodRequest as FinalTaskMethodRequest,
        TaskRequestMeta as FinalTaskRequestMeta, TaskTimestamp as FinalTaskTimestamp,
        TaskWireError, UpdateTaskParams as FinalUpdateTaskParams, set_task_subscription_ids,
        task_subscription_ids, tasks_extension,
    };
    #[cfg(feature = "tasks")]
    pub use fastmcp_server::{
        ApplicationTaskSupervisor, AuthorizedTaskServiceRunner, DEFAULT_IN_MEMORY_FINAL_TASKS,
        FileFinalTaskStore, FileFinalTaskStoreConfig, FileTaskReauthorizationPage,
        FinalTaskAcceptedInput, FinalTaskAccessMetadata, FinalTaskApplicationControlAdmission,
        FinalTaskCreationAdmission, FinalTaskExecutionBudget, FinalTaskExecutionLimits,
        FinalTaskInitialWork, FinalTaskNotificationEmitter, FinalTaskOperation,
        FinalTaskRequestControlAdmission, FinalTaskRetentionAdmission, FinalTaskRetentionAuthority,
        FinalTaskRetentionDeadline, FinalTaskRetirementAdmission, FinalTaskRuntime,
        FinalTaskRuntimeConfig, FinalTaskSnapshot, FinalTaskStore, FinalTaskStoreFuture,
        FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff, FinalTaskWorkDescriptor,
        FinalTaskWorkerAdmission, InMemoryFinalTaskStore, TaskAccessAction, TaskAccessAuthorizer,
        TaskExecutionAuthorizer, TaskOperatorHandle, TaskRetentionAdministrator,
        TaskRetentionAuditPage, TaskRetentionAuthorization, TaskRetentionPolicy,
        TaskRetentionReason, TaskRetentionReceipt, TaskRetentionReclamation, TaskRetentionTarget,
    };

    #[cfg(all(feature = "apps", feature = "tasks"))]
    pub use fastmcp_client::McpAppsServerTaskPolicy;
    #[cfg(all(feature = "apps", feature = "websocket-experimental"))]
    pub use fastmcp_client::McpAppsWebSocketClientWirePolicy;
    #[cfg(feature = "apps")]
    pub use fastmcp_client::{
        MAX_MCP_APPS_VIEW_HTML_BYTES, MAX_MCP_APPS_VIEW_HTML_TOKENS, McpAppsHostRequestOutcome,
        McpAppsViewCallToolResult, McpAppsViewHtmlError, McpAppsViewTool, McpAppsViewToolsPage,
        McpAppsWireHostResponse, admit_mcp_apps_view_html, validate_mcp_apps_view_html,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_client::{
        McpAppsBridgeTransport, McpAppsCatalogBinding, McpAppsClientWirePolicy, McpAppsHost,
        McpAppsHostConfiguration, McpAppsHostError, McpAppsHostPolicy, McpAppsHttpClientWirePolicy,
        McpAppsInMemoryHostTransport, McpAppsInMemoryViewTransport,
        McpAppsInMemoryWireHostTransport, McpAppsInMemoryWireViewTransport,
        McpAppsMemoryClientWirePolicy, McpAppsWireBridgeTransport, McpAppsWireHost,
        McpAppsWireHostCleanup, McpAppsWireHostConfiguration, McpAppsWireHostEffects,
        McpAppsWireHostPolicy, McpAppsWireHostWithEffects, mcp_apps_in_memory_pair,
        mcp_apps_in_memory_wire_pair,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_protocol::extensions::{
        MAX_MCP_APPS_MIME_TYPE_BYTES, MAX_MCP_APPS_MIME_TYPES, MCP_APPS_ACTIVATION_PREDICATE_ID,
        MCP_APPS_CLIENT_SETTINGS_SCHEMA_ID, MCP_APPS_DOWNLOAD_FILE_METHOD,
        MCP_APPS_HOST_CONTEXT_CHANGED_NOTIFICATION, MCP_APPS_HTML_MIME_TYPE,
        MCP_APPS_INITIALIZE_METHOD, MCP_APPS_INITIALIZED_NOTIFICATION, MCP_APPS_MESSAGE_METHOD,
        MCP_APPS_NEGOTIATION_RESOLVER_ID, MCP_APPS_OPEN_LINK_METHOD,
        MCP_APPS_REQUEST_DISPLAY_MODE_METHOD, MCP_APPS_REQUEST_TEARDOWN_NOTIFICATION,
        MCP_APPS_RESOURCE_TEARDOWN_METHOD, MCP_APPS_SANDBOX_PROXY_READY_NOTIFICATION,
        MCP_APPS_SANDBOX_RESOURCE_READY_NOTIFICATION, MCP_APPS_SERVER_SETTINGS_SCHEMA_ID,
        MCP_APPS_SIZE_CHANGED_NOTIFICATION, MCP_APPS_TOOL_CANCELLED_NOTIFICATION,
        MCP_APPS_TOOL_INPUT_NOTIFICATION, MCP_APPS_TOOL_INPUT_PARTIAL_NOTIFICATION,
        MCP_APPS_TOOL_RESULT_NOTIFICATION, MCP_APPS_UPDATE_MODEL_CONTEXT_METHOD,
        McpAppsClientSettings, McpAppsNegotiationResolver, OFFICIAL_MCP_APPS_EXTENSION_ID,
        official_mcp_apps_descriptor, official_mcp_apps_empty_server_settings,
        official_mcp_apps_extension_id, official_mcp_apps_negotiation_resolver,
        register_official_mcp_apps_extension, resolve_official_mcp_apps_settings,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_protocol::{
        MAX_MCP_APPS_CSP_DOMAIN_BYTES, MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE,
        MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES, MAX_MCP_APPS_UI_METADATA_MEMBERS,
        MCP_APPS_DEPRECATED_RESOURCE_URI_METADATA_KEY, MCP_APPS_UI_METADATA_KEY,
        McpAppsBridgeImplementation, McpAppsCspDirective, McpAppsCspMode, McpAppsCspSource,
        McpAppsDisplayMode, McpAppsLifecycleError, McpAppsMetadataError,
        McpAppsPinnedHostCapabilities, McpAppsPinnedHostContext, McpAppsResourceBinding,
        McpAppsResourceBindingError, McpAppsResourceCsp, McpAppsResourceMetadata,
        McpAppsResourcePermission, McpAppsResourcePermissions, McpAppsResourceRead,
        McpAppsResultProjectionError, McpAppsSamplingCapability, McpAppsSamplingParams,
        McpAppsSamplingResult, McpAppsSandboxHostPolicy, McpAppsSandboxPermission,
        McpAppsSandboxPolicy, McpAppsSandboxPolicyError, McpAppsToolMetadata, McpAppsToolResult,
        McpAppsToolVisibility, McpAppsViewLifecycle, project_final_core_tools_call_result,
    };
    #[cfg(feature = "apps")]
    pub use fastmcp_server::providers::McpAppsUiResource;

    #[cfg(all(feature = "proxy", feature = "websocket-experimental"))]
    pub use fastmcp_server::ProxyWebSocketClient;
    #[cfg(feature = "proxy")]
    pub use fastmcp_server::{
        FinalProgressCallback, ProxyCatalog, ProxyClient, ProxyHttpUpstreamConfig,
        ProxyMemoryClient, ProxyTypedCatalog, ProxyUpstreamAdapter, ProxyUpstreamBinding,
        ProxyUpstreamBindingRegistry,
    };
    #[cfg(all(feature = "proxy", feature = "tasks"))]
    pub use fastmcp_server::{
        ProxyTaskCleanupOutcome, ProxyTaskLimits, ProxyTaskOrphanAudit, ProxyTaskOrphanReason,
        ProxyTaskRetentionPolicy,
    };

    #[cfg(feature = "websocket-experimental")]
    pub use crate::WebSocketCatalogSubscriptionOwner;
    #[cfg(all(feature = "websocket-experimental", feature = "tasks"))]
    pub use crate::WebSocketTaskSubscriptionOwner;
    pub use fastmcp_server::http_admission;
    pub use fastmcp_server::http_admission::HttpAdmissionLimits;
    pub use fastmcp_server::http_admission::security::endpoint::listener::SecuredHttpIoLimits;
    pub use fastmcp_server::http_admission::security::endpoint::revalidation::{
        SseAuthorizationError, SseRevalidationPolicy,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::request::operation::{
        OperationScopePolicy, OperationScopePolicyError, OperationScopeRejection, ScopedOperation,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::request::{
        ScopeRequestPolicy, ScopeRequestPolicyError, ScopeRequestRejection,
    };
    pub use fastmcp_server::http_admission::security::scope_policy::{
        RequiredScopes, ScopeImplicationPolicy, ScopePolicyAuthProvider, ScopePolicyError,
    };
    pub use fastmcp_server::http_admission::security::{HttpSecurityError, HttpSecurityPolicy};

    /// A non-resettable marker for the modern facade's sole protocol policy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ModernOnly;

    /// Final-only facade over the underlying client builder.
    #[derive(Clone)]
    pub struct ClientBuilder {
        inner: fastmcp_client::ClientBuilder,
    }

    impl Default for ClientBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ClientBuilder {
        /// Creates a builder permanently pinned to MCP 2026-07-28 stdio.
        #[must_use]
        pub fn new() -> Self {
            Self {
                inner: fastmcp_client::ClientBuilder::new().protocol_plan(
                    fastmcp_client::ClientProtocolPlan::stdio(
                        fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
                    ),
                ),
            }
        }

        /// Returns the sole policy admitted by this facade.
        #[must_use]
        pub const fn protocol_policy(&self) -> ModernOnly {
            ModernOnly
        }

        /// Sets the client identity for final discovery.
        #[must_use]
        pub fn client_info(self, name: impl Into<String>, version: impl Into<String>) -> Self {
            Self {
                inner: self.inner.client_info(name, version),
            }
        }

        /// Sets the modern request/discovery title.
        #[must_use]
        pub fn title(self, title: impl Into<String>) -> Self {
            Self {
                inner: self.inner.title(title),
            }
        }

        /// Sets the modern request/discovery description.
        #[must_use]
        pub fn description(self, description: impl Into<String>) -> Self {
            Self {
                inner: self.inner.description(description),
            }
        }

        /// Sets the modern request/discovery website URL.
        #[must_use]
        pub fn website_url(self, website_url: impl Into<String>) -> Self {
            Self {
                inner: self.inner.website_url(website_url),
            }
        }

        /// Sets the modern request/discovery icon set.
        #[must_use]
        pub fn icons(self, icons: Vec<crate::RawIcon>) -> Self {
            Self {
                inner: self.inner.icons(icons),
            }
        }

        /// Sets the ordinary request timeout policy.
        #[must_use]
        pub fn request_timeout_policy(self, policy: RequestTimeoutPolicy) -> Self {
            Self {
                inner: self.inner.request_timeout_policy(policy),
            }
        }

        /// Sets the modern HTTP `subscriptions/listen` idle and absolute policy.
        #[must_use]
        pub fn subscription_timeout_policy(self, policy: SubscriptionTimeoutPolicy) -> Self {
            Self {
                inner: self.inner.subscription_timeout_policy(policy),
            }
        }

        /// Sets the bounded connection retry count without changing the
        /// final-only protocol selection.
        #[must_use]
        pub fn max_retries(self, retries: u32) -> Self {
            Self {
                inner: self.inner.max_retries(retries),
            }
        }

        /// Sets the connection retry delay without changing the final-only
        /// protocol selection.
        #[must_use]
        pub fn retry_delay_ms(self, delay: u64) -> Self {
            Self {
                inner: self.inner.retry_delay_ms(delay),
            }
        }

        /// Sets a validated bounded connection retry policy.
        pub fn connection_retry_policy(
            self,
            max_attempts: u32,
            retry_delay: std::time::Duration,
            total_elapsed: std::time::Duration,
        ) -> McpResult<Self> {
            self.inner
                .connection_retry_policy(max_attempts, retry_delay, total_elapsed)
                .map(|inner| Self { inner })
        }

        /// Preserves a trusted application's retry count and millisecond delay
        /// without changing the final-only protocol selection.
        #[must_use]
        pub fn application_retry_config(self, max_retries: u32, retry_delay_ms: u64) -> Self {
            Self {
                inner: self
                    .inner
                    .application_retry_config(max_retries, retry_delay_ms),
            }
        }

        /// Configures final discovery capabilities.
        #[must_use]
        pub fn capabilities(self, capabilities: ClientCapabilities) -> Self {
            Self {
                inner: self.inner.capabilities(capabilities),
            }
        }

        /// Installs modern reverse-request handlers before connection.
        ///
        /// Exact-2024 sampling/roots callbacks remain rejected on this
        /// ModernOnly builder. Use
        /// [`ReverseRequestHandlers::with_modern_sampling_create_message`],
        /// [`ReverseRequestHandlers::with_modern_roots_list`], or
        /// [`ReverseRequestHandlers::with_modern_elicitation_create`].
        #[must_use]
        pub fn modern_reverse_request_handlers(self, handlers: ReverseRequestHandlers) -> Self {
            Self {
                inner: self.inner.reverse_request_handlers(handlers),
            }
        }

        /// Configures the MCP Apps MIME types advertised during final discovery.
        #[must_use]
        #[cfg(feature = "apps")]
        pub fn mcp_apps(self, settings: McpAppsClientSettings) -> Self {
            Self {
                inner: self.inner.mcp_apps(settings),
            }
        }

        /// Installs final-only client extension settings before connection.
        pub fn extension_registry<F, R>(
            self,
            descriptors: ExtensionDescriptorRegistry,
            client_discovery: ClientExtensionDiscovery,
            resolver_factory: F,
        ) -> McpResult<Self>
        where
            F: Fn() -> R + Send + Sync + 'static,
            R: ExtensionSettingsCompatibilityResolver + Send + 'static,
        {
            self.inner
                .extension_registry(descriptors, client_discovery, resolver_factory)
                .map(|inner| Self { inner })
        }

        /// Connects a sealed authored extension to an independent HTTP upstream.
        ///
        /// The supplied registration contributes its complete typed contract
        /// and settings resolver; none of its handlers run. The returned opaque
        /// handle installs with `ExtensionBuilder::typed_http_proxy_request` or
        /// its explicit `typed_http_proxy_request_with_notifications` variant.
        /// Identity, credentials, TLS and timeout configuration belong to this
        /// upstream builder. Request-owned server notifications require the
        /// notification-aware route. Standalone client notifications are rejected.
        #[cfg(all(feature = "extension-authoring", feature = "proxy"))]
        pub async fn connect_extension_http_upstream_with_cx<ClientSettings>(
            self,
            cx: &Cx,
            endpoint: CanonicalHttpUrl,
            registration: extensions::authoring::ExtensionRegistration,
            client_settings: &ClientSettings,
        ) -> McpResult<extensions::authoring::ExtensionHttpUpstream>
        where
            ClientSettings: serde::Serialize + Sync + ?Sized,
        {
            let plan = modern_http_plan(endpoint).map_err(|_| {
                McpError::invalid_params("invalid modern HTTP extension upstream endpoint")
            })?;
            Box::pin(registration.connect_http_upstream(
                cx,
                self.inner.protocol_plan(plan),
                client_settings,
            ))
            .await
        }

        /// Connects a typed extension gateway using a shared managed OAuth login.
        ///
        /// The upstream endpoint comes from the login's exact HTTPS resource.
        /// This builder supplies the upstream identity, TLS and transport policy;
        /// the managed session acquires and renews its own credentials. Initial
        /// discovery seals the contract's effective settings, and every forwarded
        /// operation negotiates them again under its current grant.
        ///
        /// Install the returned handle with a `typed_http_proxy_*` route. Requests,
        /// request-owned notifications and standalone client notifications retain
        /// independent cancellation lifetimes and bounded admission. The timeout
        /// covers acquisition, discovery, callbacks and response I/O for each
        /// operation. A failed operation is never replayed automatically.
        #[cfg(all(feature = "extension-authoring", feature = "proxy"))]
        pub async fn connect_managed_extension_http_upstream_with_cx<ClientSettings>(
            self,
            cx: &Cx,
            session: fastmcp_client::http_auth::managed::ManagedOAuthSession,
            registration: extensions::authoring::ExtensionRegistration,
            client_settings: &ClientSettings,
            operation_timeout: std::time::Duration,
        ) -> McpResult<extensions::authoring::ExtensionHttpUpstream>
        where
            ClientSettings: serde::Serialize + Sync + ?Sized,
        {
            let plan = modern_http_plan(session.resource().clone()).map_err(|_| {
                McpError::invalid_params("invalid managed HTTP extension upstream endpoint")
            })?;
            Box::pin(registration.connect_managed_http_upstream(
                cx,
                session,
                self.inner.protocol_plan(plan),
                client_settings,
                operation_timeout,
            ))
            .await
        }

        /// Connects a complete authored contract to a native Unix stdio child.
        ///
        /// Discovery and independent extension settings negotiation finish on
        /// the caller's runtime before the opaque handle becomes available.
        /// Install it with the typed stdio proxy request/notification routes.
        /// The upstream builder retains its own identity, subprocess policy and
        /// deadlines; each forwarded request has an independent cancellation
        /// lifetime on the child's single bounded ingress driver.
        #[cfg(all(feature = "extension-authoring", feature = "proxy", unix))]
        pub async fn connect_extension_stdio_upstream_with_cx<ClientSettings>(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
            registration: extensions::authoring::ExtensionRegistration,
            client_settings: &ClientSettings,
        ) -> McpResult<extensions::authoring::ExtensionStdioUpstream>
        where
            ClientSettings: serde::Serialize + Sync + ?Sized,
        {
            Box::pin(registration.connect_stdio_upstream(
                cx,
                self.inner,
                command,
                args,
                client_settings,
            ))
            .await
        }

        /// Connects an authored extension to an owned native WebSocket transport.
        ///
        /// The caller supplies the upgraded transport and owns its TLS policy.
        /// Discovery independently negotiates the complete declaration before
        /// returning the shared upstream handle. Install it with a typed
        /// WebSocket proxy request, notification-aware request, or
        /// client-notification route. Notification-aware routes validate each
        /// server event and rebuild its downstream request correlation.
        #[cfg(all(
            feature = "extension-authoring",
            feature = "proxy",
            feature = "websocket-experimental"
        ))]
        pub async fn connect_extension_websocket_upstream_with_cx<ClientSettings, IO>(
            self,
            cx: &Cx,
            transport: fastmcp_transport::websocket::AsyncWsClientTransport<IO>,
            registration: extensions::authoring::ExtensionRegistration,
            client_settings: &ClientSettings,
        ) -> McpResult<extensions::authoring::ExtensionWebSocketUpstream<IO>>
        where
            ClientSettings: serde::Serialize + Sync + ?Sized,
            IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            Box::pin(registration.connect_websocket_upstream(
                cx,
                self.inner,
                transport,
                client_settings,
            ))
            .await
        }

        /// Sets the working directory for the final-only stdio subprocess.
        #[must_use]
        pub fn working_dir(self, path: impl Into<std::path::PathBuf>) -> Self {
            Self {
                inner: self.inner.working_dir(path),
            }
        }

        /// Adds one environment variable to the final-only stdio subprocess.
        #[must_use]
        pub fn env(self, key: impl Into<String>, value: impl Into<String>) -> Self {
            Self {
                inner: self.inner.env(key, value),
            }
        }

        /// Adds several environment variables to the final-only stdio subprocess.
        #[must_use]
        pub fn envs<I, K, V>(self, vars: I) -> Self
        where
            I: IntoIterator<Item = (K, V)>,
            K: Into<String>,
            V: Into<String>,
        {
            Self {
                inner: self.inner.envs(vars),
            }
        }

        /// Selects whether the final-only subprocess inherits the parent environment.
        #[must_use]
        pub fn inherit_env(self, inherit: bool) -> Self {
            Self {
                inner: self.inner.inherit_env(inherit),
            }
        }

        /// Defers final discovery until the first client operation.
        #[must_use]
        pub fn auto_initialize(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.auto_initialize(enabled),
            }
        }

        /// Selects private process-group ownership for the final-only child.
        #[must_use]
        pub fn owned_process_group(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.owned_process_group(enabled),
            }
        }

        /// Connects the final-only stdio plan with an explicit capability context.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::modern;
        ///
        /// let _client = modern::ClientBuilder::new().connect_stdio("server", &[]);
        /// ```
        pub async fn connect_stdio_with_cx(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
        ) -> McpResult<Client> {
            self.inner
                .connect_stdio_with_cx(cx, command, args)
                .await
                .map(Client::from_inner)
        }

        /// Connects a supervised modern Unix subprocess. Recovery is explicit,
        /// repeats discovery, and never replays an interrupted application RPC.
        #[cfg(unix)]
        pub async fn connect_supervised_stdio_with_cx(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
            policy: StdioRestartPolicy,
        ) -> Result<SupervisedStdioClient, StdioRestartError> {
            self.inner
                .connect_supervised_stdio_with_cx(cx, command, args, policy)
                .await
        }

        /// Negotiates an owned native async WebSocket transport under the
        /// fixed MCP 2026-07-28 policy.
        #[cfg(feature = "websocket-experimental")]
        pub async fn connect_websocket_with_cx<IO>(
            self,
            cx: &Cx,
            transport: fastmcp_transport::websocket::AsyncWsClientTransport<IO>,
        ) -> McpResult<WebSocketClient<IO>>
        where
            IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
        {
            self.inner
                .connect_websocket_with_cx(cx, transport)
                .await
                .map(WebSocketClient::from_inner)
        }

        /// Binds caller-acquired authentication to the exact modern HTTPS endpoint.
        /// The endpoint passed to connect must match the credential's resource.
        #[must_use]
        pub fn http_bearer_credential(self, credential: crate::BoundBearerCredential) -> Self {
            Self {
                inner: self.inner.http_bearer_credential(credential),
            }
        }

        /// Adds a private CA root for the exact modern HTTPS endpoint passed to
        /// [`Self::connect_http_with_cx`]. Discovery and subsequent MCP POSTs
        /// retain this trust; a mismatching endpoint is refused before contact.
        pub fn http_resource_root_certificate(
            self,
            resource: CanonicalHttpUrl,
            certificate: asupersync::tls::Certificate,
        ) -> Result<Self, ModernHttpExecutorError> {
            self.inner
                .http_resource_root_certificate(resource, certificate)
                .map(|inner| Self { inner })
        }

        /// Connects this configured final-only builder over one final HTTP endpoint
        /// with an explicit cancellation context.
        ///
        /// The builder retains its client identity, capabilities, timeout policy,
        /// and MCP Apps configuration; only its immutable transport plan changes.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::{CanonicalHttpUrl, modern};
        ///
        /// let endpoint = CanonicalHttpUrl::parse("https://example.com/mcp")
        ///     .expect("canonical modern endpoint");
        /// let _client = modern::ClientBuilder::new().connect_http(endpoint);
        /// ```
        pub async fn connect_http_with_cx(
            self,
            cx: &Cx,
            endpoint: CanonicalHttpUrl,
        ) -> Result<HttpClient, HttpClientConnectError> {
            let plan = modern_http_plan(endpoint).map_err(HttpClientConnectError::Plan)?;
            Box::pin(
                self.inner
                    .protocol_plan(plan)
                    .connect_http_client_with_cx(cx),
            )
            .await
            .map_err(HttpClientConnectError::Connect)
            .and_then(HttpClient::from_inner)
        }
    }

    /// Modern-only WebSocket client constructed only by the pinned builder.
    #[cfg(feature = "websocket-experimental")]
    pub struct WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        inner: fastmcp_client::WebSocketClient<IO>,
    }

    #[cfg(feature = "websocket-experimental")]
    impl<IO> WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        fn from_inner(inner: fastmcp_client::WebSocketClient<IO>) -> Self {
            Self { inner }
        }

        /// Returns the session pinned to MCP 2026-07-28.
        #[must_use]
        pub const fn session(&self) -> &fastmcp_client::ClientSession {
            self.inner.session()
        }

        /// Transfers an idle, negotiated connection into a modern proxy route.
        /// Fetch its catalog with `catalog_typed_with_cx` before installing it
        /// through `ServerBuilder::as_proxy_typed`.
        #[cfg(feature = "proxy")]
        pub fn into_proxy(self, configuration_generation: u64) -> McpResult<crate::ProxyClient>
        where
            IO: Send + 'static,
        {
            crate::ProxyClient::from_websocket(self.inner, configuration_generation)
        }

        /// Reports live bilateral Apps activation on this caller-upgraded stream.
        #[cfg(feature = "apps")]
        #[must_use]
        pub fn mcp_apps_active(&self) -> bool {
            self.inner.mcp_apps_active()
        }

        /// Starts a closed Apps Host whose reused core methods, MRTR rounds
        /// and explicitly approved Tasks share this modern WebSocket client.
        /// The caller supplies the separate View carrier and any effect policy
        /// through the returned Host's with_effects method.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host<T>(
            &mut self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
        ) -> Result<McpAppsWireHost<T, McpAppsWebSocketClientWirePolicy<'_, IO>>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            IO: Send + 'static,
        {
            self.inner.mcp_apps_wire_host(transport, configuration)
        }

        /// Starts an activated Apps Host with explicit embedder forwarding.
        /// Construction grants no model, renderer or server-access consent.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host_with_policy<T, P>(
            &self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
            policy: P,
        ) -> Result<McpAppsWireHost<T, P>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            P: McpAppsWireHostPolicy,
        {
            self.inner
                .mcp_apps_wire_host_with_policy(transport, configuration, policy)
        }

        /// Returns the sealed modern era.
        #[must_use]
        pub const fn selected_protocol_era(
            &self,
        ) -> fastmcp_protocol::protocol_policy::ProtocolEra {
            self.inner.selected_protocol_era()
        }

        /// Whether the connection has entered terminal shutdown.
        #[must_use]
        pub const fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }

        /// Whether request, subscription, retirement, or callback ownership remains.
        ///
        /// Callers transferring an idle connection via [`Self::into_proxy`] can
        /// check this predicate first; `false` indicates no local protocol work
        /// remains bound to this owner.
        #[must_use]
        pub fn has_pending_protocol_work(&self) -> bool {
            self.inner.has_pending_protocol_work()
        }

        /// Reports whether complete catalog/resource results are cached locally.
        #[must_use]
        pub const fn final_result_cache_enabled(&self) -> bool {
            self.inner.final_result_cache_enabled()
        }

        /// Enables or disables caching without extending retained entries' TTLs.
        pub fn set_final_result_cache_enabled(&mut self, enabled: bool) {
            self.inner.set_final_result_cache_enabled(enabled);
        }

        /// Returns bounded cache counters without parameter or identity labels.
        #[must_use]
        pub const fn final_result_cache_stats(&self) -> crate::FinalCacheStats {
            self.inner.final_result_cache_stats()
        }

        /// Drains the bounded TTL diagnostics from catalog and resource results.
        #[must_use]
        pub fn take_final_cache_ttl_diagnostics(&mut self) -> Vec<FinalCacheTtlDiagnostic> {
            self.inner.take_final_cache_ttl_diagnostics()
        }

        /// Erases this connection's cached results and fences outstanding fills.
        pub fn clear_final_result_cache(&mut self) {
            self.inner.clear_final_result_cache();
        }

        /// Binds an evaluated outbound trace-context policy decision to this
        /// upgraded modern WebSocket peer. Discovery never propagates telemetry,
        /// and nonempty propagation disables final result caching.
        pub fn set_outbound_trace_context(
            &mut self,
            decision: Option<OutboundTraceDecision>,
        ) -> McpResult<()> {
            self.inner.set_outbound_trace_context(decision)
        }

        /// Returns the active outbound trace-context decision for this peer.
        #[must_use]
        pub fn outbound_trace_context(&self) -> Option<&OutboundTraceDecision> {
            self.inner.outbound_trace_context()
        }

        /// Returns bilaterally negotiated final extensions after discovery.
        #[must_use]
        pub fn negotiated_extensions(&self) -> Option<&NegotiatedExtensionSet> {
            self.inner.session().negotiated_extensions()
        }

        /// Structurally closes the connection through the caller Cx.
        pub async fn close(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.close(cx).await
        }

        /// Sends one request admitted by the pinned modern era.
        pub async fn request_with_raw_result(
            &mut self,
            cx: &Cx,
            method: impl Into<String>,
            params: Option<serde_json::Value>,
        ) -> McpResult<crate::WebSocketResponse>
        where
            IO: Send + 'static,
        {
            self.inner.request_with_raw_result(cx, method, params).await
        }

        /// Sends one typed modern core request under caller-owned cancellation.
        ///
        /// Returns `input_required` for manual review without invoking installed
        /// reverse handlers or issuing a continuation automatically. Keep this
        /// connection open and submit explicit `inputResponses` and
        /// `requestState` through the same client; the native server cancels
        /// retained input state when its original connection closes.
        /// Continuations bypass the result cache and are never replayed.
        pub async fn request_final_core_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<FinalCoreResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_core_with_cancellation(cx, cancellation, method, parameters)
                .await
        }

        /// Completes a prompt or resource-template argument through the
        /// pinned MCP 2026-07-28 WebSocket connection.
        pub async fn complete(
            &mut self,
            cx: &Cx,
            params: CompletionParams,
        ) -> McpResult<FinalCompletionResult>
        where
            IO: Send + 'static,
        {
            match self.inner.complete(cx, params).await? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final completion/complete result",
                )),
            }
        }

        /// Completes a prompt or resource-template argument under a
        /// caller-owned cancellation domain.
        pub async fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CompletionParams,
        ) -> McpResult<FinalCompletionResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .complete_with_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final completion/complete result",
                )),
            }
        }

        /// Completes a prompt or resource-template argument and admits
        /// request-scoped `notifications/progress` for the supplied marker.
        pub async fn complete_with_progress_marker(
            &mut self,
            cx: &Cx,
            params: CompletionParams,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalCompletionResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .complete_with_progress_marker(cx, params, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final completion/complete result",
                )),
            }
        }

        /// Proves this modern WebSocket peer is answering with a stateless
        /// `server/discover` round-trip (MCP 2026-07-28 removed `ping`).
        pub async fn ping(&mut self, cx: &Cx) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping(cx).await
        }

        /// Sends `ping` under a caller-owned cancellation domain.
        pub async fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping_with_cancellation(cx, cancellation).await
        }

        /// Stores modern request `logLevel` metadata; never sends `logging/setLevel`.
        pub fn set_log_level(&mut self, level: LoggingLevel) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.set_log_level_typed(level)
        }

        /// Lists one exact final page of tools through the pinned WebSocket session.
        pub async fn list_tools(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<FinalListToolsResult>
        where
            IO: Send + 'static,
        {
            self.list_tools_with_params(
                cx,
                crate::ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListToolsParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of tools with include/exclude tag filters.
        pub async fn list_tools_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> McpResult<FinalListToolsResult>
        where
            IO: Send + 'static,
        {
            match self.inner.list_tools_with_params(cx, params).await? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/list result",
                )),
            }
        }

        /// Lists one exact final page of resources through the pinned WebSocket session.
        pub async fn list_resources(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourcesResult>
        where
            IO: Send + 'static,
        {
            self.list_resources_with_params(
                cx,
                crate::ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourcesParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of resources with include/exclude tag filters.
        pub async fn list_resources_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> McpResult<FinalListResourcesResult>
        where
            IO: Send + 'static,
        {
            match self.inner.list_resources_with_params(cx, params).await? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/list result",
                )),
            }
        }

        /// Lists one exact final page of resource templates through the pinned
        /// WebSocket session.
        pub async fn list_resource_templates(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            self.list_resource_templates_with_params(
                cx,
                crate::ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourceTemplatesParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of resource templates with include/exclude tag filters.
        pub async fn list_resource_templates_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<FinalListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_resource_templates_with_params(cx, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/templates/list result",
                )),
            }
        }

        /// Lists one exact final page of prompts through the pinned WebSocket session.
        pub async fn list_prompts(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> McpResult<FinalListPromptsResult>
        where
            IO: Send + 'static,
        {
            self.list_prompts_with_params(
                cx,
                crate::ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListPromptsParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of prompts with include/exclude tag filters.
        pub async fn list_prompts_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> McpResult<FinalListPromptsResult>
        where
            IO: Send + 'static,
        {
            match self.inner.list_prompts_with_params(cx, params).await? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/list result",
                )),
            }
        }

        /// Reads one resource through the pinned modern WebSocket session.
        ///
        /// Installed modern reverse handlers fulfill `input_required` locally.
        /// Without them, use [`Self::read_resource_result`] to keep a live
        /// `input_required` branch.
        pub async fn read_resource(
            &mut self,
            cx: &Cx,
            uri: &str,
        ) -> McpResult<FinalReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self.read_resource_result(cx, uri).await? {
                fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. } => {
                    Ok(result.payload)
                }
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/read result",
                )),
            }
        }

        /// Reads one resource and retains either a complete result or a live
        /// `input_required` branch on this modern WebSocket session.
        pub async fn read_resource_result(
            &mut self,
            cx: &Cx,
            uri: &str,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            IO: Send + 'static,
        {
            match self.inner.read_resource(cx, uri).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ResourcesRead { .. }
                    | fastmcp_protocol::FinalCoreResult::ResourcesReadInputRequired {
                        ..
                    }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/read result",
                )),
            }
        }

        /// Gets one prompt through the pinned modern WebSocket session.
        ///
        /// Installed modern reverse handlers fulfill `input_required` locally.
        /// Without them, use [`Self::get_prompt_result`] to keep a live
        /// `input_required` branch.
        pub async fn get_prompt(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalGetPromptResult>
        where
            IO: Send + 'static,
        {
            match self.get_prompt_result(cx, name, arguments).await? {
                fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/get result",
                )),
            }
        }

        /// Gets one prompt and retains either a complete result or a live
        /// `input_required` branch on this modern WebSocket session.
        pub async fn get_prompt_result(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            IO: Send + 'static,
        {
            match self.inner.get_prompt(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::PromptsGet { .. }
                    | fastmcp_protocol::FinalCoreResult::PromptsGetInputRequired { .. }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/get result",
                )),
            }
        }

        /// Reads one resource under a caller-owned cancellation domain.
        pub async fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<FinalReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_cancellation(cx, cancellation, uri)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/read result",
                )),
            }
        }

        /// Gets one prompt under a caller-owned cancellation domain.
        pub async fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalGetPromptResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/get result",
                )),
            }
        }

        /// Calls one tool through the pinned modern WebSocket session.
        ///
        /// When modern reverse handlers are installed, a peer `input_required`
        /// result is fulfilled locally and retried until a terminal
        /// `tools/call` result arrives. Without those handlers, use
        /// [`Self::call_tool_result`] to keep a live `input_required` branch.
        pub async fn call_tool(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCallToolResult>
        where
            IO: Send + 'static,
        {
            match self.call_tool_result(cx, name, arguments).await? {
                fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/call result",
                )),
            }
        }

        /// Calls one tool and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        ///
        /// Drain those frames with [`Self::take_progress_notifications`].
        pub async fn call_tool_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalCallToolResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/call result",
                )),
            }
        }

        /// Reads one resource and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub async fn read_resource_with_progress_marker(
            &mut self,
            cx: &Cx,
            uri: &str,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_progress_marker(cx, uri, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/read result",
                )),
            }
        }

        /// Gets one prompt and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub async fn get_prompt_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalGetPromptResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/get result",
                )),
            }
        }

        /// Calls one tool and retains either a complete result or a live
        /// `input_required` branch on this modern WebSocket session.
        pub async fn call_tool_result(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<fastmcp_protocol::FinalCoreResult>
        where
            IO: Send + 'static,
        {
            match self.inner.call_tool(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/call result",
                )),
            }
        }

        /// Lists one exact final page of tools under a caller-owned cancellation domain.
        pub async fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListToolsResult>
        where
            IO: Send + 'static,
        {
            self.list_tools_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListToolsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered tools page under a caller-owned cancellation domain.
        pub async fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<FinalListToolsResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/list result",
                )),
            }
        }

        /// Lists one exact final page of resources under a caller-owned
        /// cancellation domain.
        pub async fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourcesResult>
        where
            IO: Send + 'static,
        {
            self.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourcesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered resources page under a caller-owned cancellation domain.
        pub async fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<FinalListResourcesResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_resources_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/list result",
                )),
            }
        }

        /// Lists one exact final page of resource templates under a caller-owned
        /// cancellation domain.
        pub async fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            self.list_resource_templates_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourceTemplatesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered templates page under a caller-owned cancellation domain.
        pub async fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<FinalListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final resources/templates/list result",
                )),
            }
        }

        /// Lists one exact final page of prompts under a caller-owned
        /// cancellation domain.
        pub async fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListPromptsResult>
        where
            IO: Send + 'static,
        {
            self.list_prompts_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListPromptsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered prompts page under a caller-owned cancellation domain.
        pub async fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<FinalListPromptsResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final prompts/list result",
                )),
            }
        }

        /// Collects every tools page, preserving complete modern result members.
        ///
        /// The initial cursor must be absent. Tag filters survive every page
        /// and the single permitted cursorless rebuild. One absolute deadline
        /// covers all requests and rebuilds; errors return no partial
        /// collection.
        pub async fn list_all_tools(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(Box::pin(self.inner.list_all_tools(cx, params)).await?)
        }

        /// Collects every tools page under a request-local cancellation domain.
        pub async fn list_all_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_tools_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )
        }

        /// Collects every resource page with the bounds and consistency policy
        /// of [`Self::list_all_tools`]. The initial cursor must be absent.
        pub async fn list_all_resources(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(Box::pin(self.inner.list_all_resources(cx, params)).await?)
        }

        /// Collects every resource page under a request-local cancellation domain.
        pub async fn list_all_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_resources_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )
        }

        /// Collects every resource-template page with the bounds and
        /// consistency policy of [`Self::list_all_tools`]. The initial cursor
        /// must be absent.
        pub async fn list_all_resource_templates(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_resource_templates(cx, params)).await?,
            )
        }

        /// Collects every resource-template page under a request-local
        /// cancellation domain.
        pub async fn list_all_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_resource_templates_with_cancellation(
                    cx,
                    cancellation,
                    params,
                ))
                .await?,
            )
        }

        /// Collects every prompt page with the bounds and consistency policy
        /// of [`Self::list_all_tools`]. The initial cursor must be absent.
        pub async fn list_all_prompts(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(Box::pin(self.inner.list_all_prompts(cx, params)).await?)
        }

        /// Collects every prompt page under a request-local cancellation domain.
        pub async fn list_all_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog>
        where
            IO: Send + 'static,
        {
            CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_prompts_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )
        }

        /// Calls one tool under a caller-owned cancellation domain.
        pub async fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCallToolResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket client received a non-final tools/call result",
                )),
            }
        }

        /// Calls one Tasks-capable tool without projecting its result algebra.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome(cx, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool under a caller-owned cancellation token.
        ///
        /// Complete, Task, and input-required results remain distinct. The
        /// operation does not invoke input handlers or poll a created Task.
        /// An already admitted Task receipt survives simultaneous cancellation;
        /// adopt it with [`FinalTaskHandle::from_created`] without another call.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool and answers bounded input-required rounds
        /// through the installed modern handlers.
        ///
        /// The complete operation retains its original capabilities, deadline,
        /// and cancellation token. Without installed handlers, input-required
        /// is returned intact. An admitted Task receipt survives simultaneous
        /// cancellation; the caller owns its subsequent observation or cancellation.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_handlers(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_handlers(cx, cancellation, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool and answers bounded input-required rounds
        /// through an operation-local responder.
        ///
        /// The absolute deadline can tighten the configured timeout. Every
        /// input batch is admitted against the original capabilities before
        /// the responder runs. Complete and Task results retain their exact
        /// wire fields; this method neither polls a created Task nor replays
        /// an uncertain tool call.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalToolCallOutcome>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<MrtrInputResponses>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Calls one Tasks-capable tool while stamping the caller's progress token.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalToolCallOutcome>
        where
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_progress_marker(cx, name, arguments, progress_marker)
                .await
        }

        /// Attaches an existing Task through this modern WebSocket session.
        /// Attachment is read-only and never repeats the creating operation.
        #[cfg(feature = "tasks")]
        pub async fn attach_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalTaskHandle>
        where
            IO: Send + 'static,
        {
            self.inner
                .attach_final_task(cx, cancellation, task_id)
                .await
        }

        /// Reconciles a retained Task without changing its identity or retention.
        /// A terminal snapshot is returned without another request.
        #[cfg(feature = "tasks")]
        pub async fn poll_final_task<'handle>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<&'handle FinalTask>
        where
            IO: Send + 'static,
        {
            handle
                .poll_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Waits for a terminal Task or input request under a finite local budget.
        /// Cancelling observation neither cancels the Task nor submits input.
        #[cfg(feature = "tasks")]
        pub async fn wait_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            policy: FinalTaskWaitPolicy,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            handle
                .wait_with_websocket(cx, &mut self.inner, cancellation, policy)
                .await
        }

        /// Drives an existing Task through this client's installed input
        /// callbacks and authoritative reads. Keep the same driver across calls
        /// to retain acknowledged keys and interrupted-input custody.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            driver
                .drive_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Drives a Task from notifications, bounded authoritative reads, and
        /// installed input handlers. Keep the driver to retain its input ledger.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task_watching(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome>
        where
            IO: Send + 'static,
        {
            driver
                .drive_watching_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Watches one Task through this session's existing subscription owner.
        /// Local cancellation or dropping the watch retires its listen request
        /// without cancelling remote work or an independent catalog listener.
        #[cfg(feature = "tasks")]
        pub async fn watch_final_task<'client, 'handle>(
            &'client mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<FinalTaskStreamWatch<'client, 'handle, fastmcp_client::WebSocketClient<IO>>>
        where
            IO: Send + 'static,
        {
            handle
                .watch_with_websocket(cx, &mut self.inner, cancellation)
                .await
        }

        /// Submits explicit Task input without replaying an uncertain update.
        /// The acknowledgement preserves the handle's snapshot; use
        /// [`Self::poll_final_task`] to reconcile before waiting again.
        #[cfg(feature = "tasks")]
        pub async fn resume_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            handle
                .resume_input_with_websocket(cx, &mut self.inner, cancellation, input_responses)
                .await
        }

        /// Resolves one fresh Task input batch over this negotiated WebSocket
        /// using the installed modern reverse handlers, then submits one update.
        ///
        /// See [`fastmcp_client::WebSocketClient::resolve_task_inputs_final`]
        /// for count/payload limits, explicit host-effect authorization, and
        /// single-update semantics.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.resolve_task_inputs_final(
                cx,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// One-shot Task input resolution over this negotiated WebSocket with
        /// caller-owned cancellation.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            Box::pin(self.inner.resolve_task_inputs_final_with_cancellation(
                cx,
                cancellation,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// Reads one task through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub async fn get_task(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
        ) -> McpResult<FinalGetTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner.get_task_final(cx, task_id).await
        }

        /// Supplies responses to one input-required final task.
        #[cfg(feature = "tasks")]
        pub async fn update_task(
            &mut self,
            cx: &Cx,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner
                .update_task_final(cx, task, input_responses)
                .await
        }

        /// Requests cancellation through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub async fn cancel_task(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
        ) -> McpResult<FinalCancelTaskResult>
        where
            IO: Send + 'static,
        {
            self.inner.cancel_task_final(cx, task_id).await
        }

        /// Sends one generic final extension request after bilateral
        /// discovery admission, retaining the exact JSON result source.
        pub async fn request_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Sends one generic final extension request with request-local cancellation.
        ///
        /// Cancellation retires only this request's native upstream ID. The
        /// caller's context and independently owned work remain usable.
        pub async fn request_final_extension_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension_with_cancellation(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                )
                .await
        }

        /// Sends an admitted extension request with its request-owned server events.
        ///
        /// Only notifications admitted by the frozen descriptor and exact request
        /// ID reach the callback, before the final result. Delivery is bounded and
        /// does not extend the idle deadline. Cancellation or callback rejection
        /// retires this request while preserving unrelated work on the connection.
        pub async fn request_final_extension_with_notifications(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
            on_notification: &mut (
                     dyn FnMut(fastmcp_protocol::JsonRpcRequest) -> McpResult<()> + Send
                 ),
        ) -> McpResult<JsonValue>
        where
            IO: Send + 'static,
        {
            self.inner
                .request_final_extension_with_notifications(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                    on_notification,
                )
                .await
        }

        /// Publishes one configured extension notification with fresh settings proof.
        /// This uses the caller's runtime and does not allocate a request ID or
        /// wait for a response. An interrupted frame is never replayed.
        pub async fn notify_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .notify_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Calls a tool with an asynchronous, operation-local input responder.
        ///
        /// The responder borrows this round's input and the original caller
        /// context. Cancellation or deadline expiry drops its pending future
        /// before another continuation can be sent. The complete typed result
        /// retains its metadata and unknown members.
        pub async fn call_tool_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Reads a resource with a caller-owned asynchronous responder.
        ///
        /// Complete input admission precedes application work; the original
        /// URI, cancellation token, and absolute deadline cover every round.
        /// Metadata and unknown result members remain available to the caller.
        pub async fn read_resource_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            uri: &str,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .read_resource_with_async_mrtr_retry(cx, cancellation, deadline, uri, respond)
                .await
        }

        /// Gets a prompt with a caller-owned asynchronous responder.
        ///
        /// Invalid or late answers cannot publish a continuation, and a failed
        /// transport request is never automatically retried. The complete
        /// typed result preserves metadata and unknown members.
        pub async fn get_prompt_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .get_prompt_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Calls a Tasks-capable tool with an asynchronous input responder.
        ///
        /// Complete, Task, and input-required outcomes retain their distinct
        /// types. A Task receipt already admitted by the receiver survives
        /// cancellation in the same receive poll.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalToolCallOutcome>
        where
            F: for<'cx> FnMut(&'cx Cx, &'cx InputRequiredResult) -> MrtrResponderFuture<'cx>,
            IO: Send + 'static,
        {
            self.inner
                .call_tool_final_outcome_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Calls a tool through the pinned modern WebSocket session, following
        /// bounded MRTR continuations to its typed terminal result.
        pub async fn call_tool_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalCallToolResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_mrtr_retry(cx, deadline, name, arguments, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket MRTR tools/call received a non-terminal result",
                )),
            }
        }

        /// Reads a resource through the pinned modern WebSocket session,
        /// following bounded MRTR continuations to its typed terminal result.
        pub async fn read_resource_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            uri: &str,
            respond: F,
        ) -> McpResult<FinalReadResourceResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_mrtr_retry(cx, deadline, uri, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. } => {
                    Ok(result.payload)
                }
                _ => Err(McpError::internal_error(
                    "Modern WebSocket MRTR resources/read received a non-terminal result",
                )),
            }
        }

        /// Gets a prompt through the pinned modern WebSocket session,
        /// following bounded MRTR continuations to its typed terminal result.
        pub async fn get_prompt_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<FinalGetPromptResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_mrtr_retry(cx, deadline, name, arguments, respond)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern WebSocket MRTR prompts/get received a non-terminal result",
                )),
            }
        }

        /// Drains exact final progress notifications received while serving
        /// modern WebSocket requests.
        #[must_use]
        pub fn take_progress_notifications(&mut self) -> Vec<FinalProgressNotificationParams> {
            self.inner.take_final_progress_notifications()
        }

        /// Drains all admitted final server notifications received while
        /// serving modern WebSocket requests.
        #[must_use]
        pub fn take_server_notifications(&mut self) -> Vec<ServerNotification> {
            let mut notifications = self.inner.take_final_server_notifications();
            notifications.extend(
                self.inner
                    .take_final_progress_notifications()
                    .into_iter()
                    .map(ServerNotification::Progress),
            );
            notifications
        }

        /// Starts an incremental final catalog listener on this WebSocket
        /// client.
        ///
        /// Unlike collect-to-terminal listen, this does not occupy ingress
        /// until the stream ends. Call [`Self::next_subscription_event`] so
        /// the same client can keep issuing requests such as `tools/list`.
        pub async fn open_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_subscriptions_listener(cx, notifications)
                .await
        }

        /// Opens a catalog or resource listener with request-scoped identity
        /// and capabilities, returning an independent owner for its lifetime.
        ///
        /// Dropping the returned owner retires only this listener when native
        /// ingress next runs; other requests and Tasks listeners stay live.
        pub async fn open_owned_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
            metadata: fastmcp_protocol::FinalRequestMeta,
        ) -> McpResult<crate::WebSocketCatalogSubscriptionOwner>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_owned_subscriptions_listener(cx, notifications, metadata)
                .await
        }

        /// Drives one incremental catalog listener event without occupying
        /// ingress until the stream ends.
        pub async fn next_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioSubscriptionEvent>
        where
            IO: Send + 'static,
        {
            self.inner.next_subscription_event(cx, cancellation).await
        }

        /// Starts an incremental official Tasks listener on this WebSocket
        /// client.
        ///
        /// Catalog [`Self::open_subscriptions_listener`] refuses `taskIds`.
        /// Call [`Self::next_final_task_subscription_event`] so the same
        /// client can keep issuing `tasks/get` / `tasks/cancel` while
        /// draining status updates.
        #[cfg(feature = "tasks")]
        pub async fn open_final_task_subscription_listener(
            &mut self,
            cx: &Cx,
            notifications: SubscriptionFilter,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_final_task_subscription_listener(cx, notifications)
                .await
        }

        /// Opens one Tasks listener with request-local identity and capabilities.
        /// Dropping the returned owner retires only this listener when native
        /// ingress next runs; other requests and catalog listeners stay live.
        #[cfg(feature = "tasks")]
        pub async fn open_owned_final_task_subscription_listener(
            &mut self,
            cx: &Cx,
            notifications: SubscriptionFilter,
            metadata: fastmcp_protocol::FinalRequestMeta,
        ) -> McpResult<crate::WebSocketTaskSubscriptionOwner>
        where
            IO: Send + 'static,
        {
            self.inner
                .open_owned_final_task_subscription_listener(cx, notifications, metadata)
                .await
        }

        /// Drives one bounded Tasks receive turn, returning `None` when an
        /// idle listener yields so its connection can serve another request.
        #[cfg(feature = "tasks")]
        pub async fn poll_final_task_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<Option<StdioTaskSubscriptionEvent>>
        where
            IO: Send + 'static,
        {
            self.inner
                .poll_final_task_subscription_event(cx, cancellation)
                .await
        }

        /// Drives one incremental official Tasks listener event without
        /// occupying ingress until the stream ends.
        #[cfg(feature = "tasks")]
        pub async fn next_final_task_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioTaskSubscriptionEvent>
        where
            IO: Send + 'static,
        {
            self.inner
                .next_final_task_subscription_event(cx, cancellation)
                .await
        }
    }

    /// A complete modern catalog traversal with every admitted page intact.
    ///
    /// Pages retain their typed results, cache hints, metadata, and unknown
    /// result members. Construction publishes no partial collection on error
    /// and never exposes the legacy result algebra through this facade.
    #[derive(Debug)]
    pub struct CollectedCatalog {
        method: &'static str,
        pages: Vec<FinalCoreResult>,
        item_count: usize,
    }

    impl CollectedCatalog {
        fn from_inner(catalog: fastmcp_client::CollectedCatalog) -> McpResult<Self> {
            let method = catalog.method();
            let item_count = catalog.item_count();
            let pages = catalog
                .into_pages()
                .into_iter()
                .map(|page| match page {
                    fastmcp_protocol::CoreResult::Final(result) => Ok(result),
                    fastmcp_protocol::CoreResult::Legacy(_) => Err(McpError::internal_error(
                        format!("Modern catalog received a non-final {method} result"),
                    )),
                })
                .collect::<McpResult<Vec<_>>>()?;
            Ok(Self {
                method,
                pages,
                item_count,
            })
        }

        /// Returns the catalog method used for every page.
        #[must_use]
        pub const fn method(&self) -> &'static str {
            self.method
        }

        /// Borrows the complete modern pages in traversal order.
        #[must_use]
        pub fn pages(&self) -> &[FinalCoreResult] {
            &self.pages
        }

        /// Consumes the collection without projecting away result fields.
        #[must_use]
        pub fn into_pages(self) -> Vec<FinalCoreResult> {
            self.pages
        }

        /// Returns the number of catalog entries across all pages.
        #[must_use]
        pub const fn item_count(&self) -> usize {
            self.item_count
        }
    }

    /// Final-only facade over a connected client.
    pub struct Client {
        inner: fastmcp_client::Client,
    }

    impl Client {
        fn from_inner(inner: fastmcp_client::Client) -> Self {
            Self { inner }
        }

        /// Publishes one configured extension notification through modern stdio.
        /// Deferred discovery runs on the caller's runtime. Every notification
        /// carries fresh settings proof and consumes no request ID or waiter.
        #[cfg(unix)]
        pub async fn notify_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<()> {
            self.inner
                .notify_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Calls one configured extension while yielding on the caller's runtime.
        ///
        /// Deferred discovery, response deadlines and the sole stdio reader
        /// remain caller-owned. The frozen registry admits the method and exact
        /// result owner before publication. After publication, dropping this
        /// future cancels its execution without cancelling the connection or
        /// sibling requests.
        #[cfg(unix)]
        pub async fn request_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue> {
            self.request_final_extension_with_cancellation(
                cx,
                &McpRequestCancellation::new(),
                extension_id,
                method,
                parameters,
            )
            .await
        }

        /// Calls one configured extension under an explicit cancellation domain.
        /// The original caller context and token remain binding even when a
        /// different context services the shared connection. Cancellation after
        /// publication retains late-response ownership for this request alone.
        #[cfg(unix)]
        pub async fn request_final_extension_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> McpResult<JsonValue> {
            self.inner
                .request_final_extension_with_cx(cx, cancellation, extension_id, method, parameters)
                .await
        }

        /// Calls a configured extension and observes its request-owned events.
        /// Only descriptor-admitted, exactly correlated notifications reach
        /// the observer. Delivery is bounded to 64 events and does not extend
        /// the request deadline. Observer failure retires this request alone.
        #[cfg(unix)]
        pub async fn request_final_extension_with_notifications(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
            on_notification: &mut (
                     dyn FnMut(fastmcp_protocol::JsonRpcRequest) -> McpResult<()> + Send
                 ),
        ) -> McpResult<JsonValue> {
            self.inner
                .request_final_extension_with_notifications(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                    on_notification,
                )
                .await
        }

        /// Attaches one Task through a caller-owned modern stdio request.
        /// The retained handle is volatile and does not claim crash recovery.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn attach_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalTaskHandle> {
            self.inner
                .attach_final_task_with_cx(cx, cancellation, task_id)
                .await
        }

        /// Waits for a terminal Task or input request under one finite budget.
        /// The latest snapshot stays on `handle`; cancellation stops observation
        /// without performing input effects or cancelling the remote Task.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn wait_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            policy: FinalTaskWaitPolicy,
        ) -> McpResult<FinalTaskWaitOutcome> {
            handle
                .wait_with_stdio(cx, &mut self.inner, cancellation, policy)
                .await
        }

        /// Drives an existing Task through this client's installed input
        /// callbacks and authoritative reads. Keep the same driver across calls
        /// to retain acknowledged keys and interrupted-input custody.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn drive_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome> {
            driver
                .drive_with_stdio(cx, &mut self.inner, cancellation)
                .await
        }

        /// Drives a Task from the sole stdio reader's notifications, bounded
        /// authoritative reads, and installed input handlers. Reuse the driver
        /// to preserve answered input keys and interrupted-input custody.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn drive_final_task_watching(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> McpResult<FinalTaskWaitOutcome> {
            driver
                .drive_watching_with_stdio(cx, &mut self.inner, cancellation)
                .await
        }

        /// Watches one Task through the sole yielding stdio ingress driver.
        /// The watch exposes retained snapshots and bounded reconciliation;
        /// cancellation/drop affects only its exact subscription request.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn watch_final_task<'client, 'handle>(
            &'client mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<FinalTaskStreamWatch<'client, 'handle, fastmcp_client::Client>> {
            handle
                .watch_with_stdio(cx, &mut self.inner, cancellation)
                .await
        }

        /// Reconciles a retained Task through one yielding stdio request.
        /// Rejected reads leave the snapshot intact; terminal data needs no I/O.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn poll_final_task<'handle>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &'handle mut FinalTaskHandle,
        ) -> McpResult<&'handle FinalTask> {
            handle
                .poll_with_stdio(cx, &mut self.inner, cancellation)
                .await
        }

        /// Submits explicit Task input through the caller-owned stdio request.
        /// The acknowledgement preserves the snapshot; reconcile with
        /// [`Self::poll_final_task`] before waiting for further progress.
        #[cfg(all(feature = "tasks", unix))]
        pub async fn resume_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult> {
            handle
                .resume_input_with_stdio(cx, &mut self.inner, cancellation, input_responses)
                .await
        }

        /// Returns the pinned final protocol version.
        #[must_use]
        pub const fn protocol_version(&self) -> &'static str {
            MODERN_PROTOCOL_VERSION
        }

        /// Binds an evaluated outbound trace-context policy decision to this
        /// negotiated modern stdio peer. Setting or clearing the decision fences
        /// old cache fills, and nonempty propagation disables caching.
        pub fn set_outbound_trace_context(
            &mut self,
            decision: Option<OutboundTraceDecision>,
        ) -> McpResult<()> {
            self.inner.set_outbound_trace_context(decision)
        }

        /// Returns the active outbound trace-context decision for this peer.
        #[must_use]
        pub fn outbound_trace_context(&self) -> Option<&OutboundTraceDecision> {
            self.inner.outbound_trace_context()
        }

        /// Returns bilaterally negotiated final extensions after discovery.
        #[must_use]
        pub fn negotiated_extensions(&self) -> Option<&NegotiatedExtensionSet> {
            self.inner.negotiated_extensions()
        }

        /// Returns the active idle and absolute request timeout policy.
        #[must_use]
        pub const fn request_timeout_policy(&self) -> RequestTimeoutPolicy {
            self.inner.request_timeout_policy()
        }

        /// Replaces the timeout policy applied to subsequent ordinary requests.
        /// Rejects invalid zero/unbounded policies without mutating the active policy.
        pub fn set_request_timeout_policy(
            &mut self,
            policy: RequestTimeoutPolicy,
        ) -> McpResult<()> {
            self.inner.set_request_timeout_policy(policy)
        }

        /// Completes deferred final discovery on the caller's Unix runtime.
        ///
        /// Dropping the future retains an already published handshake and its
        /// original deadline for the next operation. Caller cancellation before
        /// publication leaves the connection untouched; cancellation after
        /// publication terminates that connection. Pipe writes and subprocess
        /// operations retain their bounded synchronous behavior.
        #[cfg(unix)]
        pub async fn ensure_initialized_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.ensure_initialized_with_cx(cx).await
        }

        /// Returns final discovery metadata without blocking the caller's Unix
        /// runtime while a deferred handshake waits for its peer.
        ///
        /// The returned value borrows the retained discovery result; this does
        /// not send another discovery request after initialization completes.
        #[cfg(unix)]
        pub async fn server_discovery_with_cx(
            &mut self,
            cx: &Cx,
        ) -> McpResult<&ServerDiscoverResult> {
            self.ensure_initialized_with_cx(cx).await?;
            self.inner.server_discovery().ok_or_else(|| {
                McpError::internal_error(
                    "ModernOnly client completed initialization without server/discover",
                )
            })
        }

        /// Returns server instructions after caller-owned final discovery.
        ///
        /// This shares the yielding initialization, cancellation, and retained
        /// handshake behavior of [Self::ensure_initialized_with_cx]. A missing
        /// value means the successfully admitted peer omitted instructions.
        #[cfg(unix)]
        pub async fn instructions_with_cx(&mut self, cx: &Cx) -> McpResult<Option<&str>> {
            self.ensure_initialized_with_cx(cx).await?;
            Ok(self.inner.instructions())
        }

        /// Returns the exact final discovery result that admitted this client.
        ///
        /// When construction deferred discovery, this performs that required
        /// modern lifecycle step before returning. The sealed modern facade
        /// can never return a legacy initialization result here.
        pub fn server_discovery(&mut self) -> McpResult<&ServerDiscoverResult> {
            self.inner.ensure_initialized()?;
            self.inner.server_discovery().ok_or_else(|| {
                McpError::internal_error(
                    "ModernOnly client completed initialization without server/discover",
                )
            })
        }

        /// Returns server instructions retained from final discovery.
        ///
        /// A missing value means the peer did not advertise instructions.
        pub fn instructions(&mut self) -> McpResult<Option<&str>> {
            self.inner.ensure_initialized()?;
            Ok(self.inner.instructions())
        }

        /// Returns whether final discovery activated the official MCP Apps extension.
        #[must_use]
        #[cfg(feature = "apps")]
        pub fn mcp_apps_active(&self) -> bool {
            self.inner.mcp_apps_active()
        }

        /// Starts one browser-agnostic Apps Host after final discovery activated Apps.
        ///
        /// The caller supplies both the View transport and the host policy;
        /// activation remains bound to this modern-only client.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_host<T, P>(
            &self,
            transport: T,
            configuration: McpAppsHostConfiguration,
            policy: P,
        ) -> Result<McpAppsHost<T, P>, McpAppsHostError>
        where
            T: McpAppsBridgeTransport,
            P: McpAppsHostPolicy,
        {
            self.inner.mcp_apps_host(transport, configuration, policy)
        }

        /// Starts the closed Apps wire bridge after final discovery activated Apps.
        ///
        /// The wrapped client remains pinned to the modern protocol era, while
        /// the underlying activation receipt rejects a missing or inactive Apps
        /// negotiation before the Host is constructed.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host<T>(
            &mut self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
        ) -> Result<McpAppsWireHost<T, McpAppsClientWirePolicy<'_>>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
        {
            self.inner.mcp_apps_wire_host(transport, configuration)
        }

        /// Starts an activated Apps wire host with the embedding's explicit
        /// effect and View-tool invocation policy.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host_with_policy<T, P>(
            &self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
            policy: P,
        ) -> Result<McpAppsWireHost<T, P>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            P: McpAppsWireHostPolicy,
        {
            self.inner
                .mcp_apps_wire_host_with_policy(transport, configuration, policy)
        }

        /// Proves this modern stdio peer is answering with a stateless
        /// `server/discover` round-trip (MCP 2026-07-28 removed `ping`).
        pub fn ping(&mut self) -> McpResult<()> {
            self.inner.ping()
        }

        /// Sends `ping` under a request-local cancellation domain.
        pub fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()> {
            self.inner.ping_with_cancellation(cx, cancellation)
        }

        /// Stores modern request `logLevel` metadata; never sends `logging/setLevel`.
        pub fn set_log_level(&mut self, level: LoggingLevel) -> McpResult<()> {
            self.inner.set_log_level_typed(level)
        }

        /// Returns whether typed final complete-result caching is enabled.
        #[must_use]
        pub const fn final_result_cache_enabled(&self) -> bool {
            self.inner.final_result_cache_enabled()
        }

        /// Enables or disables typed final complete-result caching without
        /// discarding retained entries.
        pub fn set_final_result_cache_enabled(&mut self, enabled: bool) {
            self.inner.set_final_result_cache_enabled(enabled);
        }

        /// Returns aggregate counters for this client's bounded final cache.
        #[must_use]
        pub const fn final_result_cache_stats(&self) -> FinalCacheStats {
            self.inner.final_result_cache_stats()
        }

        /// Removes all retained typed final complete results for this client.
        pub fn clear_final_result_cache(&mut self) {
            self.inner.clear_final_result_cache();
        }

        /// Drains compatibility diagnostics for final peer TTLs admitted with
        /// zero freshness.
        #[must_use]
        pub fn take_final_cache_ttl_diagnostics(&mut self) -> Vec<FinalCacheTtlDiagnostic> {
            self.inner.take_final_cache_ttl_diagnostics()
        }

        /// Checks peer liveness while yielding the caller's Unix runtime.
        #[cfg(unix)]
        pub async fn ping_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()> {
            self.inner.ping_with_cx(cx, cancellation).await
        }

        /// Lists one tools page while yielding the caller's Unix runtime.
        ///
        /// Tag filters and an optional opaque cursor are sent unchanged. The
        /// connection-local cache honors the peer's freshness and live catalog
        /// invalidations. Cancellation remains effective on a cache hit.
        /// This method does not fetch subsequent pages.
        #[cfg(unix)]
        pub async fn list_tools_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<FinalListToolsResult> {
            match self
                .inner
                .list_tools_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(FinalCoreResult::ToolsList {
                    result, ..
                }) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/list result",
                )),
            }
        }

        /// Lists one resources page with the yielding, caching, and
        /// cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_resources_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<FinalListResourcesResult> {
            match self
                .inner
                .list_resources_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(FinalCoreResult::ResourcesList {
                    result,
                    ..
                }) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/list result",
                )),
            }
        }

        /// Lists one resource-template page with the yielding, caching, and
        /// cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_resource_templates_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<FinalListResourceTemplatesResult> {
            match self
                .inner
                .list_resource_templates_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(FinalCoreResult::ResourceTemplatesList {
                    result,
                    ..
                }) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/templates/list result",
                )),
            }
        }

        /// Lists one prompts page with the yielding, caching, and
        /// cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_prompts_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<FinalListPromptsResult> {
            match self
                .inner
                .list_prompts_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(FinalCoreResult::PromptsList {
                    result,
                    ..
                }) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/list result",
                )),
            }
        }

        /// Collects every tools page on the caller's Unix runtime.
        ///
        /// One absolute budget covers discovery, all pages, and the permitted
        /// cache rebuild. Opaque cursors and complete modern results are
        /// retained, with bounded pages, entries, and bytes. An initial cursor
        /// is rejected; failure returns no partial catalog.
        ///
        /// Cancellation retires the active page. Dropping a published page
        /// queues cancellation for the next client drive, send, or close.
        /// Deferred discovery retains its connection-level cancellation rules.
        /// Subprocess creation and bounded pipe writes remain synchronous.
        #[cfg(unix)]
        pub async fn list_all_tools_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_tools_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects complete resource pages with the bounds and cancellation
        /// behavior of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_resources_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_resources_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects complete resource-template pages with the bounds and
        /// cancellation behavior of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_resource_templates_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_resource_templates_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects complete prompt pages with the bounds and cancellation
        /// behavior of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_prompts_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_prompts_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects every tools page synchronously, preserving complete modern
        /// result members. The initial cursor must be absent.
        pub fn list_all_tools(
            &mut self,
            params: crate::ListToolsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(self.inner.list_all_tools(params)?)
        }

        /// Collects every resource page synchronously with the bounds and
        /// consistency policy of [`Self::list_all_tools`].
        pub fn list_all_resources(
            &mut self,
            params: crate::ListResourcesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(self.inner.list_all_resources(params)?)
        }

        /// Collects every resource-template page synchronously with the bounds
        /// and consistency policy of [`Self::list_all_tools`].
        pub fn list_all_resource_templates(
            &mut self,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(self.inner.list_all_resource_templates(params)?)
        }

        /// Collects every prompt page synchronously with the bounds and
        /// consistency policy of [`Self::list_all_tools`].
        pub fn list_all_prompts(
            &mut self,
            params: crate::ListPromptsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(self.inner.list_all_prompts(params)?)
        }

        /// Calls a tool while yielding the caller's Unix runtime.
        ///
        /// Installed modern reverse handlers resolve input-required results
        /// under one operation-wide absolute budget. Without installed handlers,
        /// the live input-required result is returned intact. Continuations
        /// preserve the original arguments and only the latest input responses
        /// and request state. Ordinary calls do not advertise Tasks.
        ///
        /// Cancellation drops pending handler work and retires the active
        /// request; sibling requests remain usable. Dropping a published
        /// request queues cancellation for the next drive, send, or close.
        /// Discovery keeps its own cancellation rules. Callbacks must cooperate
        /// with the runtime; bounded pipe writes remain synchronous.
        #[cfg(unix)]
        pub async fn call_tool_result_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCoreResult> {
            final_stdio_mrtr_result(
                "tools/call",
                self.inner
                    .call_tool_with_cx(cx, cancellation, name, arguments)
                    .await?,
            )
        }

        /// Reads a resource with the caller-owned execution and installed
        /// reverse-handler behavior of [Self::call_tool_result_with_cx].
        #[cfg(unix)]
        pub async fn read_resource_result_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<FinalCoreResult> {
            final_stdio_mrtr_result(
                "resources/read",
                self.inner
                    .read_resource_with_cx(cx, cancellation, uri)
                    .await?,
            )
        }

        /// Gets a prompt with the caller-owned execution and installed
        /// reverse-handler behavior of [Self::call_tool_result_with_cx].
        #[cfg(unix)]
        pub async fn get_prompt_result_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalCoreResult> {
            final_stdio_mrtr_result(
                "prompts/get",
                self.inner
                    .get_prompt_with_cx(cx, cancellation, name, arguments)
                    .await?,
            )
        }

        /// Calls a tool over native stdio with an asynchronous operation-local responder.
        ///
        /// The responder may borrow the caller and input result across awaits.
        /// Advertise its capabilities before connecting. Deferred initialization,
        /// every continuation, and responder work share one cancellation domain
        /// and the earlier of the supplied and configured absolute deadlines.
        /// Installed handlers are not invoked; the full final envelope is retained.
        #[cfg(unix)]
        pub async fn call_tool_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            final_stdio_mrtr_result(
                "tools/call",
                self.inner
                    .call_tool_with_async_mrtr_retry_with_cx(
                        cx,
                        cancellation,
                        deadline,
                        name,
                        arguments,
                        respond,
                    )
                    .await?,
            )
        }

        /// Reads a resource with an asynchronous operation-local responder.
        ///
        /// Shares the caller, cancellation, and deadline contract of
        /// [Self::call_tool_with_async_mrtr_retry]. Continuations remain uncached.
        #[cfg(unix)]
        pub async fn read_resource_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            uri: &str,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            final_stdio_mrtr_result(
                "resources/read",
                self.inner
                    .read_resource_with_async_mrtr_retry_with_cx(
                        cx,
                        cancellation,
                        deadline,
                        uri,
                        respond,
                    )
                    .await?,
            )
        }

        /// Gets a prompt with an asynchronous operation-local responder.
        ///
        /// Shares the caller, cancellation, and deadline contract of
        /// [Self::call_tool_with_async_mrtr_retry] and retains final metadata
        /// and unknown members.
        #[cfg(unix)]
        pub async fn get_prompt_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            final_stdio_mrtr_result(
                "prompts/get",
                self.inner
                    .get_prompt_with_async_mrtr_retry_with_cx(
                        cx,
                        cancellation,
                        deadline,
                        name,
                        arguments,
                        respond,
                    )
                    .await?,
            )
        }

        /// Completes an argument through one yielding modern stdio request.
        #[cfg(unix)]
        pub async fn complete_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CompletionParams,
        ) -> McpResult<FinalCompletionResult> {
            let parameters = serde_json::to_value(params).map_err(|_| {
                McpError::invalid_params("Completion parameters could not be encoded")
            })?;
            match self
                .inner
                .request_core_with_cx(cx, cancellation, "completion/complete", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(FinalCoreResult::Completion {
                    result, ..
                }) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final completion/complete result",
                )),
            }
        }

        pub fn list_tools(&mut self, cursor: Option<&str>) -> McpResult<FinalListToolsResult> {
            self.list_tools_with_params(crate::ListToolsParams {
                cursor: cursor.map(ToOwned::to_owned),
                ..crate::ListToolsParams::default()
            })
        }

        /// Lists one exact final page of tools with include/exclude tag filters.
        pub fn list_tools_with_params(
            &mut self,
            params: crate::ListToolsParams,
        ) -> McpResult<FinalListToolsResult> {
            match self.inner.list_tools_typed_with_params(params)? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/list result",
                )),
            }
        }

        /// Lists one exact final page of tools under a request-local
        /// cancellation domain.
        pub fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListToolsResult> {
            self.list_tools_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListToolsParams::default()
                },
            )
        }

        /// Lists one tag-filtered tools page under a request-local cancellation domain.
        pub fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> McpResult<FinalListToolsResult> {
            match self
                .inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/list result",
                )),
            }
        }

        /// Lists one exact final page of resources under a request-local
        /// cancellation domain.
        pub fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourcesResult> {
            self.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourcesParams::default()
                },
            )
        }

        /// Lists one tag-filtered resources page under a request-local cancellation domain.
        pub fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> McpResult<FinalListResourcesResult> {
            match self.inner.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                params,
            )? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/list result",
                )),
            }
        }

        /// Lists one exact final page of resource templates under a
        /// request-local cancellation domain.
        pub fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourceTemplatesResult> {
            self.list_resource_templates_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourceTemplatesParams::default()
                },
            )
        }

        /// Lists one tag-filtered templates page under a request-local cancellation domain.
        pub fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<FinalListResourceTemplatesResult> {
            match self
                .inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/templates/list result",
                )),
            }
        }

        /// Lists one exact final page of prompts under a request-local
        /// cancellation domain.
        pub fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<FinalListPromptsResult> {
            self.list_prompts_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListPromptsParams::default()
                },
            )
        }

        /// Lists one tag-filtered prompts page under a request-local cancellation domain.
        pub fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> McpResult<FinalListPromptsResult> {
            match self
                .inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/list result",
                )),
            }
        }

        /// Calls one tool and retains the exact final content vocabulary.
        pub fn call_tool(
            &mut self,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCallToolResult> {
            self.inner.call_tool_final(name, arguments)
        }

        /// Calls one tool and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        ///
        /// Drain those frames with [`Self::take_progress_notifications`].
        pub fn call_tool_with_progress_marker(
            &mut self,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalCallToolResult> {
            match self
                .inner
                .call_tool_with_progress_marker(name, arguments, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/call result",
                )),
            }
        }

        /// Reads one resource and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub fn read_resource_with_progress_marker(
            &mut self,
            uri: &str,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalReadResourceResult> {
            match self
                .inner
                .read_resource_with_progress_marker(uri, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/read result",
                )),
            }
        }

        /// Gets one prompt and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub fn get_prompt_with_progress_marker(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalGetPromptResult> {
            match self
                .inner
                .get_prompt_with_progress_marker(name, arguments, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/get result",
                )),
            }
        }

        /// Calls one tool under a request-local cancellation domain.
        ///
        /// A cancellation observed before send makes no transport contact.
        /// Installed reverse handlers are not followed on this path.
        pub fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCallToolResult> {
            // This facade can deliver only a completed tool result. The
            // selected-era client's cancellable method also accepts Tasks.
            match self.inner.request_core_with_cancellation_without_tasks(
                cx,
                cancellation,
                "tools/call",
                serde_json::json!({"name": name, "arguments": arguments}),
                |_| {},
            )? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/call result",
                )),
            }
        }

        /// Calls one tool with the official Tasks result discriminator enabled.
        #[cfg(feature = "tasks")]
        pub fn call_tool_outcome(
            &mut self,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome> {
            self.inner.call_tool_final_outcome(name, arguments)
        }

        /// Lists one exact final page of resources without a legacy projection.
        pub fn list_resources(
            &mut self,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourcesResult> {
            self.list_resources_with_params(crate::ListResourcesParams {
                cursor: cursor.map(ToOwned::to_owned),
                ..crate::ListResourcesParams::default()
            })
        }

        /// Lists one exact final page of resources with include/exclude tag filters.
        pub fn list_resources_with_params(
            &mut self,
            params: crate::ListResourcesParams,
        ) -> McpResult<FinalListResourcesResult> {
            match self.inner.list_resources_typed_with_params(params)? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/list result",
                )),
            }
        }

        /// Lists one exact final page of resource templates.
        pub fn list_resource_templates(
            &mut self,
            cursor: Option<&str>,
        ) -> McpResult<FinalListResourceTemplatesResult> {
            self.list_resource_templates_with_params(crate::ListResourceTemplatesParams {
                cursor: cursor.map(ToOwned::to_owned),
                ..crate::ListResourceTemplatesParams::default()
            })
        }

        /// Lists one exact final page of resource templates with include/exclude tag filters.
        pub fn list_resource_templates_with_params(
            &mut self,
            params: crate::ListResourceTemplatesParams,
        ) -> McpResult<FinalListResourceTemplatesResult> {
            match self
                .inner
                .list_resource_templates_typed_with_params(params)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/templates/list result",
                )),
            }
        }

        /// Reads one resource with its exact final cache metadata and contents.
        pub fn read_resource(&mut self, uri: &str) -> McpResult<FinalReadResourceResult> {
            self.inner.read_resource_final(uri)
        }

        /// Lists one exact final page of prompts without a legacy projection.
        pub fn list_prompts(&mut self, cursor: Option<&str>) -> McpResult<FinalListPromptsResult> {
            self.list_prompts_with_params(crate::ListPromptsParams {
                cursor: cursor.map(ToOwned::to_owned),
                ..crate::ListPromptsParams::default()
            })
        }

        /// Lists one exact final page of prompts with include/exclude tag filters.
        pub fn list_prompts_with_params(
            &mut self,
            params: crate::ListPromptsParams,
        ) -> McpResult<FinalListPromptsResult> {
            match self.inner.list_prompts_typed_with_params(params)? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/list result",
                )),
            }
        }

        /// Gets one prompt with its exact final message vocabulary.
        pub fn get_prompt(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalGetPromptResult> {
            self.inner.get_prompt_final(name, arguments)
        }

        /// Calls one tool and keeps a live `input_required` branch.
        ///
        /// [`Self::call_tool`] projects only the complete payload. Use this
        /// when the caller must observe framework-issued MRTR input.
        pub fn call_tool_result(
            &mut self,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalCoreResult> {
            match self.inner.call_tool_typed(name, arguments)? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final tools/call result",
                )),
            }
        }

        /// Calls one tool on the caller's Unix runtime with live, exact progress.
        ///
        /// The callback consumes each validated update as it arrives, so updates
        /// do not accumulate in the client's retained progress queue. It must be
        /// short and nonblocking. A panic is converted to a sanitized error and
        /// cancels this request alone. The full result retains `input_required`;
        /// this single request does not automatically perform MRTR retries or
        /// advertise Tasks. After publication, cancellation and dropping the
        /// future retire only this request's ownership. Deferred discovery keeps
        /// its existing connection-level cancellation rules.
        #[cfg(unix)]
        pub async fn call_tool_result_with_progress<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
            on_progress: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&FinalProgressNotificationParams) + Send,
        {
            self.request_with_live_progress(
                cx,
                cancellation,
                "tools/call",
                serde_json::json!({"name": name, "arguments": arguments}),
                on_progress,
            )
            .await
        }

        /// Reads one resource with live progress and the complete final result
        /// algebra. See [`Self::call_tool_result_with_progress`] for callback,
        /// cancellation, and single-request semantics.
        #[cfg(unix)]
        pub async fn read_resource_result_with_progress<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
            on_progress: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&FinalProgressNotificationParams) + Send,
        {
            self.request_with_live_progress(
                cx,
                cancellation,
                "resources/read",
                serde_json::json!({"uri": uri}),
                on_progress,
            )
            .await
        }

        /// Gets one prompt with live progress and the complete final result
        /// algebra. See [`Self::call_tool_result_with_progress`] for callback,
        /// cancellation, and single-request semantics.
        #[cfg(unix)]
        pub async fn get_prompt_result_with_progress<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            on_progress: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&FinalProgressNotificationParams) + Send,
        {
            self.request_with_live_progress(
                cx,
                cancellation,
                "prompts/get",
                serde_json::json!({"name": name, "arguments": arguments}),
                on_progress,
            )
            .await
        }

        /// Completes an argument with live exact progress on the caller's runtime.
        /// The client generates the progress token. See
        /// [`Self::call_tool_result_with_progress`] for callback semantics.
        #[cfg(unix)]
        pub async fn complete_with_progress<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CompletionParams,
            on_progress: F,
        ) -> McpResult<FinalCompletionResult>
        where
            F: FnMut(&FinalProgressNotificationParams) + Send,
        {
            let parameters = serde_json::to_value(params).map_err(|_| {
                McpError::invalid_params("Completion parameters could not be encoded")
            })?;
            match self
                .request_with_live_progress(
                    cx,
                    cancellation,
                    "completion/complete",
                    parameters,
                    on_progress,
                )
                .await?
            {
                FinalCoreResult::Completion { result, .. } => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final completion/complete result",
                )),
            }
        }

        #[cfg(unix)]
        async fn request_with_live_progress<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: &str,
            parameters: JsonValue,
            on_progress: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&FinalProgressNotificationParams) + Send,
        {
            match self
                .inner
                .request_core_with_progress_with_cx(
                    cx,
                    cancellation,
                    method,
                    parameters,
                    on_progress,
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(result) => Ok(result),
                fastmcp_protocol::CoreResult::Legacy(_) => Err(McpError::internal_error(
                    "Modern client received a legacy result",
                )),
            }
        }

        /// Reads one resource and keeps a live `input_required` branch.
        pub fn read_resource_result(&mut self, uri: &str) -> McpResult<FinalCoreResult> {
            match self.inner.read_resource_typed(uri)? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ResourcesRead { .. }
                    | fastmcp_protocol::FinalCoreResult::ResourcesReadInputRequired {
                        ..
                    }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/read result",
                )),
            }
        }

        /// Reads one resource under a request-local cancellation domain.
        pub fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<FinalReadResourceResult> {
            match self
                .inner
                .read_resource_with_cancellation(cx, cancellation, uri)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final resources/read result",
                )),
            }
        }

        /// Gets one prompt and keeps a live `input_required` branch.
        pub fn get_prompt_result(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalCoreResult> {
            match self.inner.get_prompt_typed(name, arguments)? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::PromptsGet { .. }
                    | fastmcp_protocol::FinalCoreResult::PromptsGetInputRequired { .. }),
                ) => Ok(result),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/get result",
                )),
            }
        }

        /// Gets one prompt under a request-local cancellation domain.
        pub fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<FinalGetPromptResult> {
            match self
                .inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final prompts/get result",
                )),
            }
        }

        /// Calls one tool through final-only stdio until a terminal final result arrives.
        ///
        /// The existing client driver bounds continuation rounds and total
        /// input responses using the connection's timeout policy. The responder
        /// runs once per admitted `input_required` result; intermediate results
        /// never escape this final-only facade.
        pub fn call_tool_with_mrtr_retry<F>(
            &mut self,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            final_stdio_mrtr_result(
                "tools/call",
                self.inner
                    .call_tool_with_mrtr_retry(name, arguments, respond)?,
            )
        }

        /// Reads one resource through final-only stdio until a terminal final result arrives.
        ///
        /// See [`Self::call_tool_with_mrtr_retry`] for the shared bounded
        /// continuation and responder semantics.
        pub fn read_resource_with_mrtr_retry<F>(
            &mut self,
            uri: &str,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            final_stdio_mrtr_result(
                "resources/read",
                self.inner.read_resource_with_mrtr_retry(uri, respond)?,
            )
        }

        /// Gets one prompt through final-only stdio until a terminal final result arrives.
        ///
        /// See [`Self::call_tool_with_mrtr_retry`] for the shared bounded
        /// continuation and responder semantics.
        pub fn get_prompt_with_mrtr_retry<F>(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            respond: F,
        ) -> McpResult<FinalCoreResult>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            final_stdio_mrtr_result(
                "prompts/get",
                self.inner
                    .get_prompt_with_mrtr_retry(name, arguments, respond)?,
            )
        }

        /// Completes a prompt or resource-template argument using final context.
        pub fn complete(&mut self, params: CompletionParams) -> McpResult<FinalCompletionResult> {
            match self.inner.complete(params)? {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final completion/complete result",
                )),
            }
        }

        /// Completes a prompt or resource-template argument and admits
        /// request-scoped `notifications/progress` for the supplied marker.
        pub fn complete_with_progress_marker(
            &mut self,
            params: CompletionParams,
            progress_marker: ProgressMarker,
        ) -> McpResult<FinalCompletionResult> {
            match self
                .inner
                .complete_with_progress_marker(params, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final completion/complete result",
                )),
            }
        }

        /// Completes a prompt or resource-template argument under a
        /// request-local cancellation domain.
        pub fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CompletionParams,
        ) -> McpResult<FinalCompletionResult> {
            match self
                .inner
                .complete_with_cancellation(cx, cancellation, params, |_| {})?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(McpError::internal_error(
                    "Modern client received a non-final completion/complete result",
                )),
            }
        }

        /// Opens a catalog listener while yielding during deferred discovery.
        ///
        /// Once opened, the client owns the listener between event waits and
        /// ordinary requests. Call [Self::next_subscription_event_with_cx] to
        /// drain it without occupying the caller's worker until termination.
        #[cfg(unix)]
        pub async fn open_subscriptions_listener_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            notifications: impl Into<SubscriptionListenRequest>,
        ) -> McpResult<()> {
            self.inner
                .open_subscriptions_listener_with_cx(cx, cancellation, notifications)
                .await
        }

        /// Waits for one catalog event on the caller's Unix runtime.
        ///
        /// Dropping this wait preserves the listener, queued events, and partial
        /// frame for resumption. Explicit cancellation retires only the listener;
        /// a failed cancellation write retains its owner and error.
        #[cfg(unix)]
        pub async fn next_subscription_event_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioSubscriptionEvent> {
            self.inner
                .next_subscription_event_with_cx(cx, cancellation)
                .await
        }

        /// Calls a Tasks-capable tool on the caller's Unix runtime.
        ///
        /// Complete, task, and input-required outcomes remain distinct.
        /// Input-required is returned without automatic effects or replay.
        /// An admitted task result survives caller cancellation so its task ID
        /// is not lost. A task handle does not imply crash-durable storage.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn call_tool_outcome_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome> {
            self.inner
                .call_tool_final_outcome_with_cx(cx, cancellation, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool and answers input-required rounds with
        /// the installed modern handlers on the caller's Unix runtime.
        ///
        /// The original cancellation domain and absolute timeout cover discovery,
        /// requests, and callbacks. Without installed handlers, input-required
        /// remains a distinct outcome. An admitted Task receipt keeps its Task ID
        /// even when cancellation becomes visible in the same receive poll.
        /// This operation does not poll or cancel the returned Task.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn call_tool_outcome_with_handlers(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<FinalToolCallOutcome> {
            self.inner
                .call_tool_final_outcome_with_handlers_with_cx(cx, cancellation, name, arguments)
                .await
        }

        /// Calls a Tasks-capable tool with an operation-local input responder.
        ///
        /// The earlier of `deadline` and the configured absolute timeout applies
        /// to every round. Input batches are admitted before callbacks run, and
        /// their response keys must match exactly. Each continuation retains the
        /// original arguments, metadata, and Tasks capability advertisement.
        /// Complete, Task, and unhandled input-required outcomes stay distinct.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn call_tool_outcome_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalToolCallOutcome>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            self.inner
                .call_tool_final_outcome_with_mrtr_retry_with_cx(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Calls a Tasks-capable tool with a caller-owned asynchronous responder.
        ///
        /// The callback may borrow this round's input batch and caller context.
        /// Cancellation, deadline expiry, or dropping the operation drops a
        /// pending responder before it can publish another continuation. An
        /// already-admitted Task receipt remains available to the caller.
        /// The operation never starts automatic Task polling or transport replay.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn call_tool_outcome_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            respond: F,
        ) -> McpResult<FinalToolCallOutcome>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            self.inner
                .call_tool_final_outcome_with_async_mrtr_retry_with_cx(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    respond,
                )
                .await
        }

        /// Reads one task while yielding between bounded stdio receive turns.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn get_task_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalGetTaskResult> {
            self.inner
                .get_task_final_with_cx(cx, cancellation, task_id)
                .await
        }

        /// Validates and supplies responses to a retained input-required task
        /// on the caller's runtime. Invalid input is rejected before sending.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn update_task_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult> {
            self.inner
                .update_task_final_with_cx(cx, cancellation, task, input_responses)
                .await
        }

        /// Requests task cancellation while yielding the caller's runtime.
        /// Success acknowledges the request, rather than task termination.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn cancel_task_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalCancelTaskResult> {
            self.inner
                .cancel_task_final_with_cx(cx, cancellation, task_id)
                .await
        }

        /// Resolves one fresh Task input batch through the yielding Unix stdio
        /// request owner using installed modern reverse handlers, then submits
        /// one update.
        ///
        /// See [`fastmcp_client::Client::resolve_task_inputs_final`] for
        /// count/payload limits, explicit host-effect authorization, and
        /// single-update semantics.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn resolve_task_inputs(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult> {
            Box::pin(self.inner.resolve_task_inputs_final(
                cx,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// One-shot Task input resolution over yielding Unix stdio with
        /// caller-owned cancellation.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn resolve_task_inputs_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> McpResult<FinalUpdateTaskResult> {
            Box::pin(self.inner.resolve_task_inputs_final_with_cancellation(
                cx,
                cancellation,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// Opens an official Tasks listener while yielding deferred discovery.
        /// The client retains the listener between waits and task-control calls.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn open_final_task_subscription_listener_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            notifications: SubscriptionFilter,
        ) -> McpResult<()> {
            self.inner
                .open_final_task_subscription_listener_with_cx(cx, cancellation, notifications)
                .await
        }

        /// Waits for one Tasks event while yielding the caller's Unix runtime.
        /// Dropping the wait preserves the listener for resumption; explicit
        /// cancellation retires only that listener.
        #[cfg(all(unix, feature = "tasks"))]
        pub async fn next_final_task_subscription_event_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioTaskSubscriptionEvent> {
            self.inner
                .next_final_task_subscription_event_with_cx(cx, cancellation)
                .await
        }

        /// Opens and collects one typed final subscriptions listener.
        pub fn listen_subscriptions(
            &mut self,
            notifications: impl Into<SubscriptionListenRequest>,
        ) -> McpResult<SubscriptionListenCollector> {
            self.inner.listen_subscriptions_typed(notifications)
        }

        /// Starts an incremental final catalog listener on this stdio client.
        ///
        /// Unlike [`Self::listen_subscriptions`], this does not collect the
        /// stream to terminal. Call [`Self::next_subscription_event`] so the
        /// same client can keep issuing requests such as `tools/call`.
        pub fn open_subscriptions_listener(
            &mut self,
            notifications: impl Into<SubscriptionListenRequest>,
        ) -> McpResult<()> {
            self.inner.open_subscriptions_listener(notifications)
        }

        /// Starts an incremental official Tasks listener on this stdio client.
        ///
        /// Catalog `open_subscriptions_listener` refuses `taskIds`. Call
        /// [`Self::next_final_task_subscription_event`] so the same client can
        /// keep issuing `tasks/get` / `tasks/cancel` while draining updates.
        #[cfg(feature = "tasks")]
        pub fn open_final_task_subscription_listener(
            &mut self,
            notifications: SubscriptionFilter,
        ) -> McpResult<()> {
            self.inner
                .open_final_task_subscription_listener(notifications)
        }

        /// Commits upstream cancellation before retiring the live catalog
        /// listener on this stdio client. A missing listener is a no-op.
        pub fn cancel_live_catalog_subscription(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.cancel_live_catalog_subscription(cx)
        }

        /// Commits upstream cancellation before retiring the live Tasks
        /// listener on this stdio client. A missing listener is a no-op.
        #[cfg(feature = "tasks")]
        pub fn cancel_live_final_task_subscription(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.cancel_live_final_task_subscription(cx)
        }

        /// Drives one incremental catalog listener event without occupying
        /// ingress until the stream ends.
        pub fn next_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioSubscriptionEvent> {
            self.inner.next_subscription_event(cx, cancellation)
        }

        /// Takes a ready incremental catalog event, or drives one bounded
        /// stdio receive turn without retaining the facade's ingress lock.
        pub fn try_next_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<Option<StdioSubscriptionEvent>> {
            self.inner.try_next_subscription_event(cx, cancellation)
        }

        /// Drives one incremental official Tasks listener event.
        #[cfg(feature = "tasks")]
        pub fn next_final_task_subscription_event(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<StdioTaskSubscriptionEvent> {
            self.inner
                .next_final_task_subscription_event(cx, cancellation)
        }

        /// Drains exact final progress notifications, preserving JSON number lexemes.
        #[must_use]
        pub fn take_progress_notifications(&mut self) -> Vec<FinalProgressNotificationParams> {
            self.inner.take_final_progress_notifications()
        }

        /// Drains every admitted final server notification received outside a
        /// request-owned subscription listener.
        ///
        /// The component client keeps progress in a distinct typed queue to
        /// preserve its exact numeric representation. Reconstituting the
        /// [`ServerNotification::Progress`] branch here gives facade callers
        /// one exhaustive final server-notification surface.
        #[must_use]
        pub fn take_server_notifications(&mut self) -> Vec<ServerNotification> {
            let mut notifications = self.inner.take_final_server_notifications();
            notifications.extend(
                self.inner
                    .take_final_progress_notifications()
                    .into_iter()
                    .map(ServerNotification::Progress),
            );
            notifications
        }

        /// Sends the typed final wire cancellation notification for one
        /// client-owned live request.
        ///
        /// The inner client verifies ownership and atomically tombstones the
        /// request before committing the fixed final notification. This
        /// facade exposes no arbitrary notification writer and therefore
        /// cannot cross into the legacy protocol era.
        pub fn cancel_request(
            &mut self,
            request_id: RequestId,
            reason: Option<String>,
        ) -> McpResult<()> {
            self.inner.cancel_request(request_id, reason)
        }

        /// Reads one task through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub fn get_task(&mut self, task_id: FinalTaskId) -> McpResult<FinalGetTaskResult> {
            self.inner.get_task_final(task_id)
        }

        /// Supplies responses to one input-required final task.
        #[cfg(feature = "tasks")]
        pub fn update_task(
            &mut self,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult> {
            self.inner.update_task_final(task, input_responses)
        }

        /// Requests cancellation through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub fn cancel_task(&mut self, task_id: FinalTaskId) -> McpResult<FinalCancelTaskResult> {
            self.inner.cancel_task_final(task_id)
        }

        /// Reads one task synchronously under a request-local cancellation domain.
        #[cfg(feature = "tasks")]
        pub fn get_task_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalGetTaskResult> {
            self.inner
                .get_task_final_with_cancellation(cx, cancellation, task_id)
        }

        /// Supplies responses to one input-required final task synchronously
        /// under a request-local cancellation domain.
        #[cfg(feature = "tasks")]
        pub fn update_task_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult> {
            self.inner
                .update_task_final_with_cancellation(cx, cancellation, task, input_responses)
        }

        /// Requests task cancellation synchronously under a request-local
        /// cancellation domain.
        #[cfg(feature = "tasks")]
        pub fn cancel_task_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
        ) -> McpResult<FinalCancelTaskResult> {
            self.inner
                .cancel_task_final_with_cancellation(cx, cancellation, task_id)
        }

        /// Closes the owned final client connection.
        pub fn close(&mut self) -> McpResult<()> {
            self.inner.close()
        }

        /// Closes the final client while yielding during bounded subprocess
        /// and callback cleanup on the caller's runtime. Caller cancellation
        /// does not abandon owned subprocess resources during cleanup.
        pub async fn close_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.close_with_cx(cx).await
        }
    }

    /// Failure while connecting the facade's immutable modern HTTP client.
    #[derive(Debug)]
    pub enum HttpClientConnectError {
        /// The supplied endpoint cannot form the facade's fixed modern plan.
        Plan(fastmcp_protocol::protocol_policy::HttpEndpointBundleError),
        /// The final `server/discover` lifecycle or HTTP transport failed.
        Connect(HttpClientError),
        /// A legacy selection contradicts the facade's fixed `ModernOnly` plan.
        UnexpectedLegacySelection,
    }

    impl std::fmt::Display for HttpClientConnectError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Plan(error) => error.fmt(formatter),
                Self::Connect(error) => error.fmt(formatter),
                Self::UnexpectedLegacySelection => {
                    formatter.write_str("ModernOnly HTTP connection selected legacy")
                }
            }
        }
    }

    impl std::error::Error for HttpClientConnectError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Plan(error) => Some(error),
                Self::Connect(error) => Some(error),
                Self::UnexpectedLegacySelection => None,
            }
        }
    }

    /// Final-only HTTP client whose protocol plan is fixed by this facade.
    ///
    /// This wrapper intentionally has no unrestricted request dispatcher, no
    /// protocol-plan setter, and no accessor for its underlying HTTP client.
    /// Its typed HTTP methods return only final result vocabulary. Explicitly
    /// configured extension requests remain bound to their frozen descriptors
    /// and current bilateral negotiation.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::{legacy_2024, modern};
    ///
    /// fn cannot_downgrade(client: modern::HttpClient) {
    ///     let _: legacy_2024::HttpClient = client;
    /// }
    /// ```
    pub struct HttpClient {
        inner: fastmcp_client::HttpClient,
    }

    impl HttpClient {
        fn from_inner(inner: fastmcp_client::HttpClient) -> Result<Self, HttpClientConnectError> {
            if inner.selected_protocol_era()
                == fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026
            {
                Ok(Self { inner })
            } else {
                Err(HttpClientConnectError::UnexpectedLegacySelection)
            }
        }

        /// Connects to one canonical final HTTP endpoint with a fixed
        /// `ModernOnly` plan. Callers cannot supply a plan or legacy routes.
        pub async fn connect(
            cx: &Cx,
            endpoint: CanonicalHttpUrl,
            client_info: ClientInfo,
            client_capabilities: ClientCapabilities,
        ) -> Result<Self, HttpClientConnectError> {
            Box::pin(
                ClientBuilder::new()
                    .client_info(client_info.name, client_info.version)
                    .capabilities(client_capabilities)
                    .connect_http_with_cx(cx, endpoint),
            )
            .await
        }

        /// Returns the exact final discovery response that admitted this connection.
        #[must_use]
        pub fn server_discovery(&self) -> ServerDiscoverResult {
            self.inner.server_discovery().expect(
                "the modern facade only retains an HTTP client admitted by final server/discover",
            )
        }

        /// Returns server instructions retained from final discovery, if any.
        #[must_use]
        pub fn instructions(&self) -> Option<&str> {
            self.inner.instructions()
        }

        /// Returns bilaterally negotiated final extensions after discovery.
        #[must_use]
        pub fn negotiated_extensions(&self) -> Option<NegotiatedExtensionSet> {
            self.inner.negotiated_extensions()
        }

        /// Installs an explicit outbound trace-context policy decision for the
        /// negotiated modern POST origin. Trace-bearing responses bypass this
        /// client's result cache.
        pub fn set_outbound_trace_context(
            &mut self,
            decision: Option<OutboundTraceDecision>,
        ) -> McpResult<()> {
            self.inner.set_outbound_trace_context(decision)
        }

        /// Returns the active outbound trace-context decision for this origin.
        #[must_use]
        pub fn outbound_trace_context(&self) -> Option<&OutboundTraceDecision> {
            self.inner.outbound_trace_context()
        }

        /// Calls one explicitly configured, bilaterally negotiated extension.
        ///
        /// The request's frozen registry admits its method and result variant.
        /// This cannot invoke an unregistered method, borrow another extension's
        /// result discriminator, or dispatch a legacy/core method through an
        /// extension handle. Payload-only object results remain unchanged.
        pub async fn request_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> Result<JsonValue, HttpClientError> {
            self.inner
                .request_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Calls one negotiated extension under a request-local cancellation
        /// domain. Cancellation covers the HTTP response headers and JSON/SSE
        /// body, closes only this request's connection, and leaves the client
        /// and caller context available for independent work.
        pub async fn request_final_extension_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> Result<JsonValue, HttpClientError> {
            self.inner
                .request_final_extension_with_cancellation(
                    cx,
                    cancellation,
                    extension_id,
                    method,
                    parameters,
                )
                .await
        }

        /// Publishes one configured extension notification with fresh settings proof.
        /// The HTTP exchange must acknowledge notification acceptance without
        /// a JSON-RPC response. No request ID or response waiter is allocated.
        pub async fn notify_final_extension(
            &mut self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
        ) -> Result<(), HttpClientError> {
            self.inner
                .notify_final_extension(cx, extension_id, method, parameters)
                .await
        }

        /// Prepares one independently owned core HTTP request without sending it.
        ///
        /// Each returned handle uses this client's request-ID allocator,
        /// negotiated capabilities, identity, logging policy, and timeout bounds.
        /// Driving [`ModernHttpRequestExecution::next_event`] sends its single POST
        /// and yields typed progress, notifications, and the terminal result.
        /// Several handles can be driven concurrently without borrowing the client;
        /// cancelling one leaves its siblings and the caller's context untouched.
        /// Dropping this client retires every outstanding handle.
        ///
        /// The caller owns event consumption and any `input_required` continuation.
        /// These streaming requests do not populate the client's result cache or
        /// invoke its automatic MRTR resolvers. Subscriptions and official Tasks
        /// retain their dedicated APIs.
        pub fn execute_core(
            &self,
            cx: &Cx,
            method: impl AsRef<str>,
            parameters: serde_json::Value,
            limits: SseLimits,
        ) -> Result<ModernHttpRequestExecution, HttpClientError> {
            self.inner.execute_core(cx, method, parameters, limits)
        }

        /// Prepares an owned core request with per-execution response deadlines.
        ///
        /// Idle and absolute deadlines remain capped by the client configuration
        /// and the original caller budget. Dropping a pending event future does
        /// not restart the request or reset its response deadline.
        pub fn execute_core_with_timeout_policy(
            &self,
            cx: &Cx,
            method: impl AsRef<str>,
            parameters: serde_json::Value,
            limits: SseLimits,
            timeout_policy: RequestTimeoutPolicy,
        ) -> Result<ModernHttpRequestExecution, HttpClientError> {
            self.inner.execute_core_with_timeout_policy(
                cx,
                method,
                parameters,
                limits,
                timeout_policy,
            )
        }

        /// Prepares one independently owned negotiated extension HTTP request.
        ///
        /// The handle retains its exact method/result authority, cancellation,
        /// progress and source-preserving terminal. Core and extension executions
        /// share client admission bounds and IDs while owning independent POSTs.
        pub fn execute_final_extension(
            &self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
            limits: SseLimits,
        ) -> Result<ModernHttpExtensionExecution, HttpClientError> {
            self.inner
                .execute_final_extension(cx, extension_id, method, parameters, limits)
        }

        /// Prepares an extension execution with stricter idle/absolute bounds.
        /// The configured client policy and caller lifetime remain ceilings.
        pub fn execute_final_extension_with_timeout_policy(
            &self,
            cx: &Cx,
            extension_id: &fastmcp_protocol::ExtensionId,
            method: &str,
            parameters: JsonValue,
            limits: SseLimits,
            timeout_policy: RequestTimeoutPolicy,
        ) -> Result<ModernHttpExtensionExecution, HttpClientError> {
            self.inner.execute_final_extension_with_timeout_policy(
                cx,
                extension_id,
                method,
                parameters,
                limits,
                timeout_policy,
            )
        }

        /// Retires all outstanding owned requests and returns the number cancelled.
        ///
        /// This also retires prepared requests that have never been polled. It
        /// leaves the client available for new requests and does not cancel `Cx`.
        pub fn cancel_pending_executions(&self) -> usize {
            self.inner.cancel_pending_executions()
        }

        /// Returns whether final discovery activated the official MCP Apps extension.
        #[must_use]
        #[cfg(feature = "apps")]
        pub fn mcp_apps_active(&self) -> bool {
            self.inner.mcp_apps_active()
        }

        /// Starts one browser-agnostic Apps Host after final discovery activated Apps.
        ///
        /// The caller supplies both the View transport and the host policy;
        /// activation remains bound to this modern HTTP client.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_host<T, P>(
            &self,
            transport: T,
            configuration: McpAppsHostConfiguration,
            policy: P,
        ) -> Result<McpAppsHost<T, P>, McpAppsHostError>
        where
            T: McpAppsBridgeTransport,
            P: McpAppsHostPolicy,
        {
            self.inner.mcp_apps_host(transport, configuration, policy)
        }

        /// Starts the closed Apps wire bridge after final discovery activated Apps.
        ///
        /// This wrapper can only contain a modern HTTP connection. The
        /// underlying activation receipt still rejects missing or inactive Apps
        /// negotiation before constructing the Host.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host<T>(
            &mut self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
        ) -> Result<McpAppsWireHost<T, McpAppsHttpClientWirePolicy<'_>>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
        {
            self.inner.mcp_apps_wire_host(transport, configuration)
        }

        /// Starts an activated Apps wire host with the embedding's explicit
        /// effect and View-tool invocation policy.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_wire_host_with_policy<T, P>(
            &self,
            transport: T,
            configuration: McpAppsWireHostConfiguration,
            policy: P,
        ) -> Result<McpAppsWireHost<T, P>, McpAppsHostError>
        where
            T: McpAppsWireBridgeTransport,
            P: McpAppsWireHostPolicy,
        {
            self.inner
                .mcp_apps_wire_host_with_policy(transport, configuration, policy)
        }

        /// Attaches a durable final Task and retains its latest admitted snapshot.
        ///
        /// Follow-up handle operations remain bound to this modern-only client,
        /// preserving its negotiated connection and private request-ID allocator.
        #[cfg(feature = "tasks")]
        pub async fn attach_final_task(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
        ) -> Result<FinalTaskHandle, HttpClientError> {
            self.inner.attach_final_task(cx, task_id).await
        }

        /// Polls a task handle through `tasks/get` and updates its snapshot.
        #[cfg(feature = "tasks")]
        pub async fn poll_final_task<'handle>(
            &mut self,
            cx: &Cx,
            handle: &'handle mut FinalTaskHandle,
        ) -> Result<&'handle FinalTask, HttpClientError> {
            handle.poll(cx, &mut self.inner).await
        }

        /// Waits for completion or an input request without opening a subscription.
        /// Each server polling suggestion is a minimum, and the original budget
        /// bounds both waits and in-flight requests. Inspect `handle.task()` for
        /// the exact retained result or outstanding input requests on return.
        #[cfg(feature = "tasks")]
        pub async fn wait_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &fastmcp_core::McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            policy: FinalTaskWaitPolicy,
        ) -> Result<FinalTaskWaitOutcome, HttpClientError> {
            handle.wait(cx, &mut self.inner, cancellation, policy).await
        }

        /// Observes an existing Task across transient native HTTP connection failures.
        /// Each retry uses one of the original wait policy's polls; cancellation,
        /// deadline and Task retention remain in force throughout backoff.
        #[cfg(feature = "tasks")]
        pub async fn wait_final_task_with_recovery(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            handle: &mut FinalTaskHandle,
            policy: FinalTaskWaitPolicy,
            maximum_retries: u8,
        ) -> Result<FinalTaskWaitOutcome, HttpClientError> {
            handle
                .wait_with_http_recovery(cx, &mut self.inner, cancellation, policy, maximum_retries)
                .await
        }

        /// Drives an existing Task through this client's installed input
        /// callbacks and authoritative reads. Keep the same driver across calls
        /// to retain acknowledged keys and interrupted-input custody.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
        ) -> Result<FinalTaskWaitOutcome, HttpClientError> {
            driver.drive(cx, &mut self.inner, cancellation).await
        }

        /// Drives a Task from its HTTP subscription and bounded reconciliation
        /// reads, invoking installed input handlers at most once per input key.
        #[cfg(feature = "tasks")]
        pub async fn drive_final_task_watching(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            driver: &mut FinalTaskDriver,
            limits: SseLimits,
        ) -> Result<FinalTaskWaitOutcome, HttpClientError> {
            Box::pin(driver.drive_watching(cx, &mut self.inner, cancellation, limits)).await
        }

        /// Supplies input for an `input_required` task handle.
        ///
        /// The empty `tasks/update` acknowledgement does not replace the
        /// handle's snapshot; call [`Self::poll_final_task`] or
        /// [`Self::watch_final_task`] to observe its next state.
        #[cfg(feature = "tasks")]
        pub async fn resume_final_task(
            &mut self,
            cx: &Cx,
            handle: &mut FinalTaskHandle,
            input_responses: FinalTaskInputResponses,
        ) -> Result<FinalUpdateTaskResult, HttpClientError> {
            handle
                .resume_input(cx, &mut self.inner, input_responses)
                .await
        }

        /// Resolves one fresh Task input batch over modern HTTP using this
        /// client's installed modern reverse handlers, then submits one update.
        ///
        /// See [`fastmcp_client::HttpClient::resolve_task_inputs_final`] for
        /// count/payload limits, explicit host-effect authorization, and
        /// single-update semantics.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs(
            &mut self,
            cx: &Cx,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> Result<FinalUpdateTaskResult, HttpClientError> {
            Box::pin(self.inner.resolve_task_inputs_final(
                cx,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// One-shot Task input resolution over modern HTTP with caller-owned
        /// cancellation.
        #[cfg(feature = "tasks")]
        pub async fn resolve_task_inputs_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
            max_inputs: usize,
            max_payload_bytes: usize,
        ) -> Result<FinalUpdateTaskResult, HttpClientError> {
            Box::pin(self.inner.resolve_task_inputs_final_with_cancellation(
                cx,
                cancellation,
                task_id,
                max_inputs,
                max_payload_bytes,
            ))
            .await
        }

        /// Requests cancellation for the exact task owned by a handle.
        ///
        /// The acknowledgement does not replace the handle's snapshot; poll
        /// or watch it to observe the resulting terminal state.
        #[cfg(feature = "tasks")]
        pub async fn cancel_final_task(
            &mut self,
            cx: &Cx,
            handle: &FinalTaskHandle,
        ) -> Result<FinalCancelTaskResult, HttpClientError> {
            handle.cancel(cx, &mut self.inner).await
        }

        /// Opens one caller-driven final task watch for this handle.
        #[cfg(feature = "tasks")]
        pub async fn watch_final_task<'client, 'handle>(
            &'client mut self,
            cx: &Cx,
            handle: &'handle mut FinalTaskHandle,
            limits: SseLimits,
        ) -> Result<FinalTaskWatch<'client, 'handle>, HttpClientError> {
            handle.watch(cx, &mut self.inner, limits).await
        }

        /// Calls one final tool and retains its official Tasks outcome branch.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            name: &str,
            arguments: JsonValue,
            maximum_response_bytes: usize,
        ) -> Result<FinalToolCallOutcome, HttpClientError> {
            self.inner
                .connection()
                .call_tool_final_outcome(cx, request_id, name, arguments, maximum_response_bytes)
                .await
                .map_err(HttpClientError::Connection)
        }

        /// Calls one Tasks-capable tool under a caller-owned cancellation
        /// domain without invoking installed input handlers or polling a
        /// created Task.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> Result<FinalToolCallOutcome, HttpClientError> {
            Box::pin(self.inner.call_tool_final_outcome_with_cancellation(
                cx,
                cancellation,
                name,
                arguments,
            ))
            .await
        }

        /// Calls a Tasks-capable tool and answers input rounds with the installed handlers.
        ///
        /// Without installed handlers, an input-required result is returned intact.
        /// The deadline bounds the entire interaction. A received Task is returned
        /// to the caller without automatic polling, cancellation, or tool replay.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_handlers(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
        ) -> Result<FinalToolCallOutcome, HttpClientError> {
            self.inner
                .call_tool_final_outcome_with_handlers(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                )
                .await
        }

        /// Calls a Tasks-capable tool with an operation-local input responder.
        ///
        /// Each continuation retains the original arguments, metadata, and
        /// negotiated capabilities and uses a fresh request ID. Complete,
        /// input-required, and Task outcomes retain their full result envelopes.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalToolCallOutcome, HttpClientError>
        where
            F: FnMut(&crate::InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            self.inner
                .call_tool_final_outcome_with_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Awaits input on the caller's runtime before continuing a Tasks-capable call.
        ///
        /// One cancellation token and absolute deadline cover transport and input
        /// handling. Once a Task receipt is admitted, simultaneous cancellation
        /// does not hide it; adopt the returned Task without repeating the call.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalToolCallOutcome, HttpClientError>
        where
            F: for<'a> FnMut(
                &'a Cx,
                &'a crate::InputRequiredResult,
            ) -> crate::MrtrResponderFuture<'a>,
        {
            self.inner
                .call_tool_final_outcome_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Calls one Tasks-capable tool while stamping the caller's progress token.
        ///
        /// Stateless modern HTTP create still returns JSON `Task`. This method
        /// completes from that body instead of requiring an SSE stream.
        #[cfg(feature = "tasks")]
        pub async fn call_tool_outcome_with_progress_marker(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
            maximum_response_bytes: usize,
        ) -> Result<FinalToolCallOutcome, HttpClientError> {
            self.inner
                .connection()
                .call_tool_final_outcome_with_progress_marker(
                    cx,
                    request_id,
                    name,
                    arguments,
                    &progress_marker,
                    maximum_response_bytes,
                )
                .await
                .map_err(HttpClientError::Connection)
        }

        /// Calls one tool and retains the exact final content vocabulary.
        ///
        /// When modern reverse handlers are installed, a peer `input_required`
        /// result is fulfilled locally and retried until a terminal
        /// `tools/call` result arrives. Without those handlers, use
        /// [`Self::call_tool_result`] to keep a live `input_required` branch.
        pub async fn call_tool(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> Result<FinalCallToolResult, HttpClientError> {
            match self.call_tool_result(cx, name, arguments).await? {
                fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. } => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Calls one tool and retains either a complete result or a live
        /// `input_required` branch.
        ///
        /// Installed modern reverse handlers still fulfill `input_required`
        /// locally. Without them, a bind_http `ctx.final_sampling` tool returns
        /// the typed `ToolsCallInputRequired` result instead of a cancelled or
        /// unexpected-result error.
        pub async fn call_tool_result(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self.inner.call_tool(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Calls one tool with reviewed `Mcp-Param-*` mirrors and at most one
        /// safe retry after a pre-dispatch header refusal. See
        /// [`fastmcp_client::HttpClient::call_tool_with_parameter_headers`].
        pub async fn call_tool_with_parameter_headers(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            reviewed: &ReviewedToolHeaders,
            review: &dyn Fn(&http_headers::ParameterHeaderBinding) -> bool,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .call_tool_with_parameter_headers(cx, name, arguments, reviewed, review)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Calls the reviewed tool with `Mcp-Param-*` mirrors, following
        /// installed modern reverse handlers and permitting at most one bounded
        /// catalog-refresh retry on a canonical HTTP 400 HeaderMismatch refusal.
        pub async fn call_tool_with_reviewed_headers(
            &mut self,
            cx: &Cx,
            arguments: JsonValue,
            reviewed: &ReviewedToolHeaders,
            review: &dyn Fn(&http_headers::ParameterHeaderBinding) -> bool,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .call_tool_with_reviewed_headers(cx, arguments, reviewed, review)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Multi-round reviewed parameter-header tool call under an explicit
        /// caller-owned cancellation domain.
        pub async fn call_tool_with_reviewed_headers_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            arguments: JsonValue,
            reviewed: &ReviewedToolHeaders,
            review: &dyn Fn(&http_headers::ParameterHeaderBinding) -> bool,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .call_tool_with_reviewed_headers_and_cancellation(
                    cx,
                    cancellation,
                    arguments,
                    reviewed,
                    review,
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Calls one tool and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        ///
        /// Drain those frames with [`Self::take_progress_notifications`].
        pub async fn call_tool_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> Result<FinalCallToolResult, HttpClientError> {
            match self
                .inner
                .call_tool_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Reads one resource and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub async fn read_resource_with_progress_marker(
            &mut self,
            cx: &Cx,
            uri: &str,
            progress_marker: ProgressMarker,
        ) -> Result<FinalReadResourceResult, HttpClientError> {
            match self
                .inner
                .read_resource_with_progress_marker(cx, uri, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("resources/read")),
            }
        }

        /// Gets one prompt and admits request-scoped `notifications/progress`
        /// for the supplied progress marker.
        pub async fn get_prompt_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: ProgressMarker,
        ) -> Result<FinalGetPromptResult, HttpClientError> {
            match self
                .inner
                .get_prompt_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("prompts/get")),
            }
        }

        /// Lists one page of tools under a caller-owned cancellation domain.
        pub async fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> Result<FinalListToolsResult, HttpClientError> {
            self.list_tools_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListToolsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered tools page under a caller-owned cancellation domain.
        pub async fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> Result<FinalListToolsResult, HttpClientError> {
            match self
                .inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("tools/list")),
            }
        }

        /// Lists one page of resources under a caller-owned cancellation domain.
        pub async fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> Result<FinalListResourcesResult, HttpClientError> {
            self.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourcesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered resources page under a caller-owned cancellation domain.
        pub async fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> Result<FinalListResourcesResult, HttpClientError> {
            match self
                .inner
                .list_resources_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("resources/list")),
            }
        }

        /// Lists one page of resource templates under a caller-owned
        /// cancellation domain.
        pub async fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> Result<FinalListResourceTemplatesResult, HttpClientError> {
            self.list_resource_templates_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourceTemplatesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered templates page under a caller-owned cancellation domain.
        pub async fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> Result<FinalListResourceTemplatesResult, HttpClientError> {
            match self
                .inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("resources/templates/list")),
            }
        }

        /// Lists one page of prompts under a caller-owned cancellation domain.
        pub async fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> Result<FinalListPromptsResult, HttpClientError> {
            self.list_prompts_with_params_and_cancellation(
                cx,
                cancellation,
                crate::ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListPromptsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered prompts page under a caller-owned cancellation domain.
        pub async fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> Result<FinalListPromptsResult, HttpClientError> {
            match self
                .inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("prompts/list")),
            }
        }

        /// Collects every tools page, preserving complete modern result members.
        ///
        /// The initial cursor must be absent. Tag filters survive every page
        /// and the single permitted cursorless rebuild. One absolute deadline
        /// covers all requests and rebuilds, with ceilings of 1,024 pages,
        /// 100,000 entries, 64 MiB of encoded results, and 4 KiB per cursor.
        /// Errors return no partial collection. The local cache consistency
        /// policy does not establish a server snapshot across pages.
        pub async fn list_all_tools(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_tools(cx, params)).await?,
            )?)
        }

        /// Collects every tools page under one request-local cancellation domain.
        ///
        /// The bounds and cache policy of [`Self::list_all_tools`] apply to the
        /// complete traversal. Cancellation also interrupts a pending HTTP
        /// response and takes precedence over a ready cache hit. It stops this
        /// collection while leaving the client, caller context, and independently
        /// owned executions available for further work.
        pub async fn list_all_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListToolsParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_tools_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )?)
        }

        /// Collects complete resource pages with the bounds and cache policy of
        /// [`Self::list_all_tools`]. The initial cursor must be absent.
        pub async fn list_all_resources(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_resources(cx, params)).await?,
            )?)
        }

        /// Collects resource pages with the cancellation and bounds of
        /// [`Self::list_all_tools_with_cancellation`].
        pub async fn list_all_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourcesParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_resources_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )?)
        }

        /// Collects complete resource-template pages with the bounds and cache
        /// policy of [`Self::list_all_tools`]. The initial cursor must be absent.
        pub async fn list_all_resource_templates(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_resource_templates(cx, params)).await?,
            )?)
        }

        /// Collects resource-template pages with the cancellation and bounds of
        /// [`Self::list_all_tools_with_cancellation`].
        pub async fn list_all_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListResourceTemplatesParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_resource_templates_with_cancellation(
                    cx,
                    cancellation,
                    params,
                ))
                .await?,
            )?)
        }

        /// Collects complete prompt pages with the bounds and cache policy of
        /// [`Self::list_all_tools`]. The initial cursor must be absent.
        pub async fn list_all_prompts(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(self.inner.list_all_prompts(cx, params)).await?,
            )?)
        }

        /// Collects prompt pages with the cancellation and bounds of
        /// [`Self::list_all_tools_with_cancellation`].
        pub async fn list_all_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: crate::ListPromptsParams,
        ) -> Result<CollectedCatalog, HttpClientError> {
            Ok(CollectedCatalog::from_inner(
                Box::pin(
                    self.inner
                        .list_all_prompts_with_cancellation(cx, cancellation, params),
                )
                .await?,
            )?)
        }

        /// Calls one tool under a caller-owned cancellation domain.
        pub async fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> Result<FinalCallToolResult, HttpClientError> {
            match self
                .call_tool_result_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ToolsCall { result, .. } => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Calls one tool under a caller-owned cancellation domain and retains
        /// either a complete result or a live `input_required` branch.
        pub async fn call_tool_result_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .call_tool_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ToolsCall { .. }
                    | fastmcp_protocol::FinalCoreResult::ToolsCallInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("tools/call")),
            }
        }

        /// Proves this modern HTTP peer is answering with a stateless
        /// `server/discover` round-trip (MCP 2026-07-28 removed `ping`).
        pub async fn ping(&mut self, cx: &Cx) -> Result<(), HttpClientError> {
            self.inner.ping(cx).await
        }

        /// Sends `ping` under a caller-owned cancellation domain.
        pub async fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> Result<(), HttpClientError> {
            self.inner.ping_with_cancellation(cx, cancellation).await
        }

        /// Stores modern request `logLevel` metadata; never sends `logging/setLevel`.
        pub fn set_log_level(&mut self, level: LoggingLevel) -> Result<(), HttpClientError> {
            self.inner.set_log_level_typed(level)
        }

        /// Returns the modern request `logLevel` stored by [`Self::set_log_level`].
        #[must_use]
        pub fn log_level(&self) -> Option<LoggingLevel> {
            self.inner.log_level()
        }

        /// Returns whether typed final complete-result caching is enabled.
        #[must_use]
        pub const fn final_result_cache_enabled(&self) -> bool {
            self.inner.final_result_cache_enabled()
        }

        /// Enables or disables typed final complete-result caching without
        /// discarding retained entries.
        pub fn set_final_result_cache_enabled(&mut self, enabled: bool) {
            self.inner.set_final_result_cache_enabled(enabled);
        }

        /// Returns aggregate counters for this HTTP client's bounded final cache.
        #[must_use]
        pub const fn final_result_cache_stats(&self) -> FinalCacheStats {
            self.inner.final_result_cache_stats()
        }

        /// Removes all retained typed final complete results for this HTTP client.
        pub fn clear_final_result_cache(&mut self) {
            self.inner.clear_final_result_cache();
        }

        /// Drains compatibility diagnostics for final peer TTLs admitted with
        /// zero freshness.
        #[must_use]
        pub fn take_final_cache_ttl_diagnostics(&mut self) -> Vec<FinalCacheTtlDiagnostic> {
            self.inner.take_final_cache_ttl_diagnostics()
        }

        /// Drains exact final progress notifications received on request-owned
        /// modern HTTP SSE bodies.
        #[must_use]
        pub fn take_progress_notifications(&mut self) -> Vec<FinalProgressNotificationParams> {
            self.inner.take_final_progress_notifications()
        }

        /// Drains admitted final server notifications received on request-owned
        /// modern HTTP SSE bodies.
        ///
        /// Progress is kept in a distinct typed queue so exact JSON number
        /// lexemes survive. Reconstituting [`ServerNotification::Progress`]
        /// here gives facade callers one exhaustive surface.
        #[must_use]
        pub fn take_server_notifications(&mut self) -> Vec<ServerNotification> {
            let mut notifications = self.inner.take_final_server_notifications();
            notifications.extend(
                self.inner
                    .take_final_progress_notifications()
                    .into_iter()
                    .map(ServerNotification::Progress),
            );
            notifications
        }

        /// Lists one exact final page of tools through the policy-bound HTTP client.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::modern::{
        ///     Cx, FinalListResourcesResult, HttpClient, HttpClientError,
        /// };
        ///
        /// async fn wrong_result_type(
        ///     client: &mut HttpClient,
        ///     cx: &Cx,
        /// ) -> Result<FinalListResourcesResult, HttpClientError> {
        ///     client.list_tools(cx, None).await
        /// }
        /// ```
        pub async fn list_tools(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> Result<FinalListToolsResult, HttpClientError> {
            self.list_tools_with_params(
                cx,
                crate::ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListToolsParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of tools with include/exclude tag filters.
        pub async fn list_tools_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListToolsParams,
        ) -> Result<FinalListToolsResult, HttpClientError> {
            match self
                .inner
                .request_final_core(
                    cx,
                    "tools/list",
                    final_list_parameters_from(
                        params.cursor.as_deref(),
                        params.include_tags.as_ref(),
                        params.exclude_tags.as_ref(),
                    ),
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("tools/list")),
            }
        }

        /// Lists one exact final page of resources through the policy-bound HTTP client.
        pub async fn list_resources(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> Result<FinalListResourcesResult, HttpClientError> {
            self.list_resources_with_params(
                cx,
                crate::ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourcesParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of resources with include/exclude tag filters.
        pub async fn list_resources_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourcesParams,
        ) -> Result<FinalListResourcesResult, HttpClientError> {
            match self
                .inner
                .request_final_core(
                    cx,
                    "resources/list",
                    final_list_parameters_from(
                        params.cursor.as_deref(),
                        params.include_tags.as_ref(),
                        params.exclude_tags.as_ref(),
                    ),
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourcesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("resources/list")),
            }
        }

        /// Lists one exact final page of resource templates through the policy-bound HTTP client.
        pub async fn list_resource_templates(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> Result<FinalListResourceTemplatesResult, HttpClientError> {
            self.list_resource_templates_with_params(
                cx,
                crate::ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListResourceTemplatesParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of resource templates with include/exclude tag filters.
        pub async fn list_resource_templates_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListResourceTemplatesParams,
        ) -> Result<FinalListResourceTemplatesResult, HttpClientError> {
            match self
                .inner
                .request_final_core(
                    cx,
                    "resources/templates/list",
                    final_list_parameters_from(
                        params.cursor.as_deref(),
                        params.include_tags.as_ref(),
                        params.exclude_tags.as_ref(),
                    ),
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ResourceTemplatesList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("resources/templates/list")),
            }
        }

        /// Lists one exact final page of prompts through the policy-bound HTTP client.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::modern::{Cx, FinalListToolsResult, HttpClient, HttpClientError};
        ///
        /// async fn wrong_result_type(
        ///     client: &mut HttpClient,
        ///     cx: &Cx,
        /// ) -> Result<FinalListToolsResult, HttpClientError> {
        ///     client.list_prompts(cx, None).await
        /// }
        /// ```
        pub async fn list_prompts(
            &mut self,
            cx: &Cx,
            cursor: Option<&str>,
        ) -> Result<FinalListPromptsResult, HttpClientError> {
            self.list_prompts_with_params(
                cx,
                crate::ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..crate::ListPromptsParams::default()
                },
            )
            .await
        }

        /// Lists one exact final page of prompts with include/exclude tag filters.
        pub async fn list_prompts_with_params(
            &mut self,
            cx: &Cx,
            params: crate::ListPromptsParams,
        ) -> Result<FinalListPromptsResult, HttpClientError> {
            match self
                .inner
                .request_final_core(
                    cx,
                    "prompts/list",
                    final_list_parameters_from(
                        params.cursor.as_deref(),
                        params.include_tags.as_ref(),
                        params.exclude_tags.as_ref(),
                    ),
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::PromptsList { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("prompts/list")),
            }
        }

        /// Reads one resource and retains its exact final cache metadata and contents.
        ///
        /// Installed modern reverse handlers fulfill `input_required` locally.
        /// Without them, use [`Self::read_resource_result`] to keep a live
        /// `input_required` branch.
        pub async fn read_resource(
            &mut self,
            cx: &Cx,
            uri: &str,
        ) -> Result<FinalReadResourceResult, HttpClientError> {
            match self.read_resource_result(cx, uri).await? {
                fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. } => {
                    Ok(result.payload)
                }
                _ => Err(unexpected_modern_http_result("resources/read")),
            }
        }

        /// Reads one resource and retains either a complete result or a live
        /// `input_required` branch.
        pub async fn read_resource_result(
            &mut self,
            cx: &Cx,
            uri: &str,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self.inner.read_resource(cx, uri).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ResourcesRead { .. }
                    | fastmcp_protocol::FinalCoreResult::ResourcesReadInputRequired {
                        ..
                    }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("resources/read")),
            }
        }

        /// Gets one prompt and accepts only its terminal complete final result.
        ///
        /// Use [`Self::get_prompt_with_mrtr_retry`] when the peer can return
        /// `input_required` continuations.
        ///
        /// ```compile_fail
        /// use std::collections::HashMap;
        ///
        /// use fastmcp_rust::modern::{
        ///     Cx, FinalReadResourceResult, HttpClient, HttpClientError,
        /// };
        ///
        /// async fn wrong_result_type(
        ///     client: &mut HttpClient,
        ///     cx: &Cx,
        /// ) -> Result<FinalReadResourceResult, HttpClientError> {
        ///     client.get_prompt(cx, "report", HashMap::new()).await
        /// }
        /// ```
        pub async fn get_prompt(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> Result<FinalGetPromptResult, HttpClientError> {
            match self.get_prompt_result(cx, name, arguments).await? {
                fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. } => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("prompts/get")),
            }
        }

        /// Gets one prompt and retains either a complete result or a live
        /// `input_required` branch.
        pub async fn get_prompt_result(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self.inner.get_prompt(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::PromptsGet { .. }
                    | fastmcp_protocol::FinalCoreResult::PromptsGetInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("prompts/get")),
            }
        }

        /// Reads one resource under a caller-owned cancellation domain.
        pub async fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> Result<FinalReadResourceResult, HttpClientError> {
            match self
                .read_resource_result_with_cancellation(cx, cancellation, uri)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::ResourcesRead { result, .. } => {
                    Ok(result.payload)
                }
                _ => Err(unexpected_modern_http_result("resources/read")),
            }
        }

        /// Reads one resource under a caller-owned cancellation domain and
        /// retains either a complete result or a live `input_required` branch.
        pub async fn read_resource_result_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .read_resource_with_cancellation(cx, cancellation, uri)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::ResourcesRead { .. }
                    | fastmcp_protocol::FinalCoreResult::ResourcesReadInputRequired {
                        ..
                    }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("resources/read")),
            }
        }

        /// Gets one prompt under a caller-owned cancellation domain.
        pub async fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> Result<FinalGetPromptResult, HttpClientError> {
            match self
                .get_prompt_result_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::FinalCoreResult::PromptsGet { result, .. } => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("prompts/get")),
            }
        }

        /// Gets one prompt under a caller-owned cancellation domain and retains
        /// either a complete result or a live `input_required` branch.
        pub async fn get_prompt_result_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> Result<fastmcp_protocol::FinalCoreResult, HttpClientError> {
            match self
                .inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    result @ (fastmcp_protocol::FinalCoreResult::PromptsGet { .. }
                    | fastmcp_protocol::FinalCoreResult::PromptsGetInputRequired { .. }),
                ) => Ok(result),
                _ => Err(unexpected_modern_http_result("prompts/get")),
            }
        }

        /// Completes a prompt or resource-template argument using final context.
        pub async fn complete(
            &mut self,
            cx: &Cx,
            params: CompletionParams,
        ) -> Result<FinalCompletionResult, HttpClientError> {
            let parameters = serde_json::to_value(params).map_err(|error| {
                HttpClientError::CoreResult(McpError::internal_error(format!(
                    "final HTTP completion parameters could not serialize: {error}"
                )))
            })?;
            match self
                .inner
                .request_final_core(cx, "completion/complete", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("completion/complete")),
            }
        }

        /// Completes a prompt or resource-template argument and admits
        /// request-scoped `notifications/progress` for the supplied marker.
        pub async fn complete_with_progress_marker(
            &mut self,
            cx: &Cx,
            params: CompletionParams,
            progress_marker: ProgressMarker,
        ) -> Result<FinalCompletionResult, HttpClientError> {
            match self
                .inner
                .complete_with_progress_marker(cx, params, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("completion/complete")),
            }
        }

        /// Completes a prompt or resource-template argument under a
        /// caller-owned cancellation domain.
        pub async fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CompletionParams,
        ) -> Result<FinalCompletionResult, HttpClientError> {
            match self
                .inner
                .complete_with_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::Completion { result, .. },
                ) => Ok(result.payload),
                _ => Err(unexpected_modern_http_result("completion/complete")),
            }
        }

        /// Sends one supported final core request under a caller-owned
        /// cancellation domain.
        ///
        /// Ordinary `tools/call` and `tools/list` callers can cancel the HTTP
        /// exchange, including the wait for response headers, without enabling
        /// the Apps feature.
        pub async fn request_final_core_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: impl AsRef<str>,
            parameters: JsonValue,
        ) -> Result<fastmcp_protocol::CoreResult, HttpClientError> {
            self.inner
                .request_final_core_with_cancellation(cx, cancellation, method, parameters)
                .await
        }

        /// Calls a tool through modern HTTP until one terminal final result arrives.
        ///
        /// `deadline` bounds the initial request and every continuation. The
        /// responder runs once per admitted `input_required` result, and this
        /// method never returns an intermediate input-required result.
        pub async fn call_tool_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            self.inner
                .call_tool_with_mrtr_retry(
                    cx,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Reads a resource through modern HTTP until one terminal final result arrives.
        ///
        /// See [`Self::call_tool_with_mrtr_retry`] for the shared
        /// deadline and responder semantics.
        pub async fn read_resource_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            uri: &str,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            self.inner
                .read_resource_with_mrtr_retry(
                    cx,
                    deadline,
                    uri,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Gets a prompt through modern HTTP until one terminal final result arrives.
        ///
        /// See [`Self::call_tool_with_mrtr_retry`] for the shared
        /// deadline and responder semantics.
        pub async fn get_prompt_with_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: FnMut(&InputRequiredResult) -> McpResult<MrtrInputResponses>,
        {
            self.inner
                .get_prompt_with_mrtr_retry(
                    cx,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Calls a tool through modern HTTP with a caller-owned asynchronous
        /// responder for every admitted input-required round.
        ///
        /// The responder may borrow the caller context and input batch while
        /// awaiting user approval or another asynchronous operation. Advertise
        /// its capabilities before connecting the client.
        ///
        /// The earlier of `deadline` and the configured absolute timeout bounds
        /// every request and callback together. Cancellation or dropping this
        /// future drops a pending responder before another continuation is sent.
        /// Continuations use fresh request IDs and preserve the original method,
        /// arguments and metadata. This operation never requests Tasks.
        ///
        /// The returned terminal result retains its complete envelope, including
        /// metadata and admitted open members.
        pub async fn call_tool_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: JsonValue,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            self.inner
                .call_tool_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Reads a resource through modern HTTP with a caller-owned
        /// asynchronous responder.
        ///
        /// See [`Self::call_tool_with_async_mrtr_retry`] for the shared deadline,
        /// cancellation and continuation semantics. The terminal result retains
        /// its cache hints, metadata and admitted open members.
        pub async fn read_resource_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            uri: &str,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            self.inner
                .read_resource_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    uri,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Gets a prompt through modern HTTP with a caller-owned
        /// asynchronous responder.
        ///
        /// See [`Self::call_tool_with_async_mrtr_retry`] for the shared deadline,
        /// cancellation and continuation semantics. The original prompt name
        /// and arguments are preserved on every continuation.
        pub async fn get_prompt_with_async_mrtr_retry<F>(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            deadline: std::time::Instant,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            sse_limits: SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<FinalCoreResult, HttpClientError>
        where
            F: for<'a> FnMut(&'a Cx, &'a InputRequiredResult) -> MrtrResponderFuture<'a>,
        {
            self.inner
                .get_prompt_with_async_mrtr_retry(
                    cx,
                    cancellation,
                    deadline,
                    name,
                    arguments,
                    sse_limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        /// Opens a live final subscriptions listener.
        ///
        /// The listener owns this client's final-result cache borrow until it is
        /// dropped or collected, so accepted catalog and resource notifications
        /// invalidate cached results before [`HttpSubscriptionListener::next_event`]
        /// yields them.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::modern::{Cx, HttpClient, HttpClientError, SseLimits, SubscriptionFilter};
        ///
        /// async fn cannot_request_while_listener_owns_the_cache(
        ///     client: &mut HttpClient,
        ///     cx: &Cx,
        ///     filter: SubscriptionFilter,
        ///     limits: SseLimits,
        /// ) -> Result<(), HttpClientError> {
        ///     let mut listener = client.open_subscriptions_listener(cx, filter, limits).await?;
        ///     let _ = client.list_tools(cx, None).await?;
        ///     let _ = listener.next_event(cx).await?;
        ///     Ok(())
        /// }
        /// ```
        pub async fn open_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
            limits: SseLimits,
        ) -> Result<HttpSubscriptionListener<'_>, HttpClientError> {
            self.inner
                .open_subscriptions_listener(cx, notifications, limits)
                .await
        }

        /// Creates a caller-owned catalog observer with bounded, explicit
        /// recovery. Each replacement receives a fresh ACK and reports its
        /// observation gap; the original lifetime cannot be renewed.
        pub fn watch_subscriptions_recovering(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
            limits: SseLimits,
            policy: HttpSubscriptionRecoveryPolicy,
        ) -> Result<HttpSubscriptionWatch, HttpSubscriptionRecoveryError> {
            self.inner
                .watch_subscriptions_recovering(cx, notifications, limits, policy)
        }

        /// Drives a recovering observer without exposing the sealed connection.
        pub async fn next_recovering_subscription_event(
            &mut self,
            cx: &Cx,
            watch: &mut HttpSubscriptionWatch,
        ) -> Result<Option<HttpSubscriptionWatchEvent>, HttpSubscriptionRecoveryError> {
            watch.next_event(cx, &mut self.inner).await
        }

        /// Starts an incremental HTTP catalog listener on this client.
        ///
        /// Catalog listen refuses `taskIds`. Use
        /// [`Self::open_final_task_subscription_listener`] for official Tasks
        /// status updates.
        pub async fn start_subscriptions_listener(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
            limits: SseLimits,
        ) -> Result<(), HttpClientError> {
            self.inner
                .start_subscriptions_listener(cx, notifications, limits)
                .await
        }

        /// Starts an incremental official Tasks listener on this HTTP client.
        ///
        /// Catalog [`Self::start_subscriptions_listener`] refuses `taskIds`.
        /// Call [`Self::next_final_task_subscription_event`] so the same
        /// client can keep issuing `tasks/get` / `tasks/cancel` while
        /// draining status updates.
        #[cfg(feature = "tasks")]
        pub async fn open_final_task_subscription_listener(
            &mut self,
            cx: &Cx,
            notifications: SubscriptionFilter,
            limits: SseLimits,
        ) -> Result<(), HttpClientError> {
            self.inner
                .open_final_task_subscription_listener(cx, notifications, limits)
                .await
        }

        /// Drives one incremental official Tasks listener event.
        #[cfg(feature = "tasks")]
        pub async fn next_final_task_subscription_event(
            &mut self,
            cx: &Cx,
        ) -> Result<StdioTaskSubscriptionEvent, HttpClientError> {
            self.inner.next_final_task_subscription_event(cx).await
        }

        /// Drives one incremental HTTP catalog listener event.
        pub async fn next_http_subscription_event(
            &mut self,
            cx: &Cx,
        ) -> Result<Option<ModernHttpSubscriptionListenEvent>, HttpClientError> {
            self.inner.next_http_subscription_event(cx).await
        }

        /// Returns the request ID owned by the active incremental catalog
        /// listener started by [`Self::start_subscriptions_listener`].
        #[must_use]
        pub fn active_http_subscription_request_id(&self) -> Option<&RequestId> {
            self.inner.active_http_subscription_request_id()
        }

        /// Returns the request ID owned by the active incremental Tasks
        /// listener started by [`Self::open_final_task_subscription_listener`].
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn active_final_task_subscription_request_id(&self) -> Option<&RequestId> {
            self.inner.active_final_task_subscription_request_id()
        }

        /// Cancels the incremental HTTP catalog or Tasks listener owned by
        /// `request_id`, returning `true` when a matching listener was retired.
        ///
        /// Performs no network write, preserves sibling listeners and ordinary
        /// requests, and discards buffered events from the retired response.
        pub fn cancel_http_subscription(&mut self, request_id: &RequestId) -> bool {
            self.inner.cancel_http_subscription(request_id)
        }

        /// Opens and collects one typed final subscriptions listener.
        pub async fn listen_subscriptions(
            &mut self,
            cx: &Cx,
            notifications: impl Into<SubscriptionListenRequest>,
            limits: fastmcp_client::sse::SseLimits,
        ) -> Result<ModernHttpSubscriptionListenCollector, HttpClientError> {
            self.inner
                .listen_subscriptions_typed(cx, notifications, limits)
                .await
        }

        /// Reads one task through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub async fn get_task(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            task_id: FinalTaskId,
            maximum_response_bytes: usize,
        ) -> Result<FinalGetTaskResult, HttpClientError> {
            self.inner
                .connection()
                .get_task_final(cx, request_id, task_id, maximum_response_bytes)
                .await
                .map_err(HttpClientError::Connection)
        }

        /// Supplies responses to one input-required final task.
        #[cfg(feature = "tasks")]
        pub async fn update_task(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            task: &FinalTask,
            input_responses: FinalTaskInputResponses,
            maximum_response_bytes: usize,
        ) -> Result<FinalUpdateTaskResult, HttpClientError> {
            self.inner
                .connection()
                .update_task_final(
                    cx,
                    request_id,
                    task,
                    input_responses,
                    maximum_response_bytes,
                )
                .await
                .map_err(HttpClientError::Connection)
        }

        /// Requests cancellation through the official final Tasks extension.
        #[cfg(feature = "tasks")]
        pub async fn cancel_task(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            task_id: FinalTaskId,
            maximum_response_bytes: usize,
        ) -> Result<FinalCancelTaskResult, HttpClientError> {
            self.inner
                .connection()
                .cancel_task_final(cx, request_id, task_id, maximum_response_bytes)
                .await
                .map_err(HttpClientError::Connection)
        }
    }

    fn final_list_parameters_from(
        cursor: Option<&str>,
        include_tags: Option<&Vec<String>>,
        exclude_tags: Option<&Vec<String>>,
    ) -> JsonValue {
        let mut members = serde_json::Map::new();
        if let Some(cursor) = cursor {
            members.insert("cursor".to_owned(), serde_json::json!(cursor));
        }
        if let Some(include_tags) = include_tags {
            members.insert("includeTags".to_owned(), serde_json::json!(include_tags));
        }
        if let Some(exclude_tags) = exclude_tags {
            members.insert("excludeTags".to_owned(), serde_json::json!(exclude_tags));
        }
        serde_json::Value::Object(members)
    }

    fn final_stdio_mrtr_result(
        method: &'static str,
        result: fastmcp_protocol::CoreResult,
    ) -> McpResult<FinalCoreResult> {
        match result {
            fastmcp_protocol::CoreResult::Final(result) => Ok(result),
            fastmcp_protocol::CoreResult::Legacy(_) => Err(McpError::internal_error(format!(
                "ModernOnly stdio client received a non-final {method} result"
            ))),
        }
    }

    fn unexpected_modern_http_result(method: &'static str) -> HttpClientError {
        HttpClientError::CoreResult(McpError::internal_error(format!(
            "ModernOnly HTTP client received a non-final {method} result"
        )))
    }

    fn modern_http_plan(
        endpoint: CanonicalHttpUrl,
    ) -> Result<
        fastmcp_client::ClientProtocolPlan,
        fastmcp_protocol::protocol_policy::HttpEndpointBundleError,
    > {
        fastmcp_client::ClientProtocolPlan::http(
            fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
            Some(endpoint),
            None,
            None,
            "fastmcp-rust-modern-facade".to_owned(),
            "fastmcp-rust-modern-facade".to_owned(),
            "modern-http".to_owned(),
            0,
            0,
            0,
        )
    }

    /// Final-only facade over the underlying server builder.
    pub struct ServerBuilder {
        inner: fastmcp_server::ServerBuilder,
    }

    impl ServerBuilder {
        /// Creates a builder pinned to MCP 2026-07-28.
        #[must_use]
        pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
            Self {
                inner: fastmcp_server::ServerBuilder::try_new_with_fixed_protocol_policy(
                    name,
                    version,
                    fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly,
                )
                .expect("ModernOnly is available in every facade feature profile"),
            }
        }

        /// Returns the sole policy admitted by this facade.
        #[must_use]
        pub const fn protocol_policy(&self) -> ModernOnly {
            ModernOnly
        }

        /// Sets duplicate-registration behavior without changing the modern-only policy.
        #[must_use]
        pub fn on_duplicate(self, behavior: DuplicateBehavior) -> Self {
            Self {
                inner: self.inner.on_duplicate(behavior),
            }
        }

        /// Sets logging behavior without changing the modern-only policy.
        #[must_use]
        pub fn logging(self, config: LoggingConfig) -> Self {
            Self {
                inner: self.inner.logging(config),
            }
        }

        /// Sets the minimum server log level without changing the modern-only policy.
        #[must_use]
        pub fn log_level(self, level: logging::Level) -> Self {
            Self {
                inner: self.inner.log_level(level),
            }
        }

        /// Sets the server log level filter without changing the modern-only policy.
        #[must_use]
        pub fn log_level_filter(self, filter: logging::LevelFilter) -> Self {
            Self {
                inner: self.inner.log_level_filter(filter),
            }
        }

        /// Sets whether to include timestamps in server log output.
        #[must_use]
        pub fn log_timestamps(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_timestamps(show),
            }
        }

        /// Sets whether to include target/module paths in server log output.
        #[must_use]
        pub fn log_targets(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_targets(show),
            }
        }

        /// Sets whether to include source file and line numbers in server log output.
        #[must_use]
        pub fn log_file_line(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_file_line(show),
            }
        }

        /// Installs an authentication provider without changing the modern-only policy.
        #[must_use]
        pub fn auth_provider<P: AuthProvider + 'static>(self, provider: P) -> Self {
            Self {
                inner: self.inner.auth_provider(provider),
            }
        }

        /// Disables statistics collection.
        #[must_use]
        pub fn without_stats(self) -> Self {
            Self {
                inner: self.inner.without_stats(),
            }
        }

        /// Sets the server-owned request deadline in seconds.
        #[must_use]
        pub fn request_timeout(self, seconds: u64) -> Self {
            Self {
                inner: self.inner.request_timeout(seconds),
            }
        }

        /// Bounds modern subscriptions across the server and per verified principal.
        /// Defaults are 64 overall and 32 per principal, including opening and
        /// draining owners. Anonymous listeners share one principal partition.
        pub fn subscription_capacity(
            self,
            max_streams: usize,
            max_streams_per_principal: usize,
        ) -> McpResult<Self> {
            self.inner
                .subscription_capacity(max_streams, max_streams_per_principal)
                .map(|inner| Self { inner })
        }

        /// Bounds retained interactive continuations across the server and per
        /// verified owner. Anonymous and unverified callers share one partition.
        /// Byte limits charge payload and control data, not allocator overhead.
        pub fn mrtr_retention_capacity(
            self,
            max_states_per_owner: usize,
            max_payload_bytes: usize,
            max_payload_bytes_per_owner: usize,
        ) -> McpResult<Self> {
            self.inner
                .mrtr_retention_capacity(
                    max_states_per_owner,
                    max_payload_bytes,
                    max_payload_bytes_per_owner,
                )
                .map(|inner| Self { inner })
        }

        /// Sets the final catalog page size.
        #[must_use]
        pub fn list_page_size(self, page_size: usize) -> Self {
            Self {
                inner: self.inner.list_page_size(page_size),
            }
        }

        /// Enables or disables internal-error detail masking.
        #[must_use]
        pub fn mask_error_details(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.mask_error_details(enabled),
            }
        }

        /// Selects internal-error masking from the launch environment.
        #[must_use]
        pub fn auto_mask_errors(self) -> Self {
            Self {
                inner: self.inner.auto_mask_errors(),
            }
        }

        /// Returns whether internal-error detail masking is currently enabled.
        #[must_use]
        pub fn is_error_masking_enabled(&self) -> bool {
            self.inner.is_error_masking_enabled()
        }

        /// Enables or disables strict tool-input validation.
        #[must_use]
        pub fn strict_input_validation(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.strict_input_validation(enabled),
            }
        }

        /// Returns whether strict tool-input validation is currently enabled.
        #[must_use]
        pub fn is_strict_input_validation_enabled(&self) -> bool {
            self.inner.is_strict_input_validation_enabled()
        }

        /// Configures HTTP listener paths, connection capacity, diagnostic
        /// routes (`health_path`, `readiness_path`), and I/O bounds.
        #[must_use]
        pub fn http_config(self, config: crate::HttpServerConfig) -> Self {
            Self {
                inner: self.inner.http_config(config),
            }
        }

        /// Installs the configured OAuth authorization, token, and revocation
        /// routes on the native HTTP listener.
        ///
        /// This forwards only OAuth route configuration; it makes no OIDC or
        /// JWKS capability claim.
        #[must_use]
        pub fn oauth_http_routes(self, routes: crate::oauth::OAuthHttpRoutes) -> Self {
            Self {
                inner: self.inner.oauth_http_routes(routes),
            }
        }

        /// Installs era-neutral middleware without exposing a legacy dispatcher.
        #[must_use]
        pub fn middleware<M: Middleware + 'static>(self, middleware: M) -> Self {
            Self {
                inner: self.inner.middleware(middleware),
            }
        }

        /// Registers response caching middleware without exposing a legacy dispatcher.
        #[must_use]
        pub fn response_caching(self, caching: ResponseCachingMiddleware) -> Self {
            Self {
                inner: self.inner.response_caching(caching),
            }
        }

        /// Registers token-bucket rate limiting middleware without exposing a legacy dispatcher.
        #[must_use]
        pub fn rate_limiting(self, rate_limiting: RateLimitingMiddleware) -> Self {
            Self {
                inner: self.inner.rate_limiting(rate_limiting),
            }
        }

        /// Runs once when the bound HTTP listener begins serving.
        #[must_use]
        pub fn on_startup<F, E>(self, hook: F) -> Self
        where
            F: FnOnce() -> Result<(), E> + Send + 'static,
            E: std::error::Error + Send + Sync + 'static,
        {
            Self {
                inner: self.inner.on_startup(hook),
            }
        }

        /// Runs once when the bound HTTP listener shuts down cooperatively.
        #[must_use]
        pub fn on_shutdown<F>(self, hook: F) -> Self
        where
            F: FnOnce() + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown(hook),
            }
        }

        /// Registers asynchronous startup owned by the native serving context.
        #[must_use]
        pub fn on_startup_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_startup_async(hook),
            }
        }

        /// Registers asynchronous cleanup after native request and Task settlement.
        #[must_use]
        pub fn on_shutdown_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown_async(hook),
            }
        }

        /// Registers an exact-final proxy catalog without exposing a legacy route.
        #[cfg(feature = "proxy")]
        pub fn proxy(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026 {
                return Err(McpError::invalid_request(
                    "ModernOnly facade rejects an exact-2024 proxy catalog",
                ));
            }
            self.inner
                .proxy(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed proxy from this facade's sealed final client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy(self, prefix: &str, client: Client) -> McpResult<Self> {
            self.inner
                .as_proxy(prefix, client.inner)
                .map(|inner| Self { inner })
        }

        /// Discovers the final stdio catalog and limits forwarding to one verified owner.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_for_owner(
            self,
            prefix: &str,
            client: Client,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_for_owner(prefix, client.inner, owner)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed final proxy with a trusted finite Task retention contract.
        #[cfg(all(feature = "proxy", feature = "tasks"))]
        pub fn as_proxy_with_task_retention(
            self,
            prefix: &str,
            client: Client,
            retention: crate::ProxyTaskRetentionPolicy,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_with_task_retention(prefix, client.inner, retention)
                .map(|inner| Self { inner })
        }

        /// Registers an unprefixed proxy from this facade's sealed final client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_raw(self, client: Client) -> McpResult<Self> {
            self.inner
                .as_proxy_raw(client.inner)
                .map(|inner| Self { inner })
        }

        /// Registers an unprefixed final proxy with a trusted finite Task retention contract.
        #[cfg(all(feature = "proxy", feature = "tasks"))]
        pub fn as_proxy_raw_with_task_retention(
            self,
            client: Client,
            retention: crate::ProxyTaskRetentionPolicy,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_raw_with_task_retention(client.inner, retention)
                .map(|inner| Self { inner })
        }

        /// Registers an exact-final typed proxy catalog without a legacy projection.
        #[cfg(feature = "proxy")]
        pub fn proxy_typed(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026 {
                return Err(McpError::invalid_request(
                    "ModernOnly facade rejects an exact-2024 typed proxy catalog",
                ));
            }
            self.inner
                .proxy_typed(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed exact-final typed proxy catalog without a legacy projection.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026 {
                return Err(McpError::invalid_request(
                    "ModernOnly facade rejects an exact-2024 typed proxy catalog",
                ));
            }
            self.inner
                .as_proxy_typed(prefix, client, catalog)
                .map(|inner| Self { inner })
        }

        /// Restricts exact-final forwarding to one verified session owner.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed_for_owner(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
            generation: u64,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026 {
                return Err(McpError::invalid_request(
                    "ModernOnly facade rejects an exact-2024 typed proxy catalog",
                ));
            }
            self.inner
                .as_proxy_typed_for_owner(prefix, client, catalog, generation, owner)
                .map(|inner| Self { inner })
        }

        /// Installs the official MCP Apps discovery marker.
        #[cfg(feature = "apps")]
        pub fn mcp_apps(self) -> Result<Self, ServerExtensionConfigurationError> {
            self.inner.mcp_apps().map(|inner| Self { inner })
        }

        /// Registers one final-only `ui://` HTML document for a negotiated MCP Apps View.
        ///
        /// This forwarding surface preserves the underlying builder's Apps
        /// opt-in requirement and excludes the document from exact-2024
        /// resource discovery and reads.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_ui_resource(self, resource: McpAppsUiResource) -> McpResult<Self> {
            self.inner
                .mcp_apps_ui_resource(resource)
                .map(|inner| Self { inner })
        }

        /// Registers one final-only tool carrying typed MCP Apps UI metadata.
        ///
        /// This requires [`Self::mcp_apps`] and a previously registered linked
        /// [`McpAppsUiResource`]. The tool is absent from exact MCP 2024-11-05
        /// discovery and dispatch.
        #[cfg(feature = "apps")]
        pub fn mcp_apps_tool<H: ToolHandler + 'static>(self, handler: H) -> McpResult<Self> {
            self.inner
                .mcp_apps_tool(handler)
                .map(|inner| Self { inner })
        }

        /// Installs a sealed typed extension before this server is frozen.
        #[cfg(feature = "extension-authoring")]
        pub fn extension(
            self,
            registration: extensions::authoring::ExtensionRegistration,
        ) -> Result<Self, ServerExtensionConfigurationError> {
            self.inner
                .extension(registration)
                .map(|inner| Self { inner })
        }

        /// Installs final-only extension handlers and discovery settings.
        pub fn extension_registry<R>(
            self,
            handlers: ExtensionHandlerRegistry,
            server_discovery: ServerExtensionDiscovery,
            resolver: R,
        ) -> Result<Self, ServerExtensionConfigurationError>
        where
            R: ExtensionSettingsCompatibilityResolver + Send + 'static,
        {
            self.inner
                .extension_registry(handlers, server_discovery, resolver)
                .map(|inner| Self { inner })
        }

        /// Installs the official final Tasks extension around application-owned state.
        #[cfg(feature = "tasks")]
        pub fn final_tasks(
            self,
            task_runtime: FinalTaskRuntime,
        ) -> Result<Self, ServerExtensionConfigurationError> {
            self.inner
                .final_tasks(task_runtime)
                .map(|inner| Self { inner })
        }

        /// Adds current original-operation and management authorization for local and proxied Tasks.
        ///
        /// Share the same immutable scope policy with secured HTTP admission.
        /// Each policy intersects and runs again before Task events; no worker
        /// execution or durable recovery authority is implied.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_access_authorizer(
            self,
            authorizer: std::sync::Arc<dyn crate::TaskAccessAuthorizer>,
        ) -> Self {
            Self {
                inner: self.inner.task_access_authorizer(authorizer),
            }
        }

        /// Authorizes process-local Task work against current application grants.
        ///
        /// Protected local Task creation requires this policy as well as
        /// [`Self::task_access_authorizer`]. Policies receive payload-free owner
        /// and original-operation metadata and must freshly check grants,
        /// expiry, and revocation without retaining the ingress context.
        /// The runtime rechecks before application work and fenced transitions.
        /// Multiple policies intersect. This does not establish durable recovery.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_execution_authorizer(
            self,
            authorizer: std::sync::Arc<dyn crate::TaskExecutionAuthorizer>,
        ) -> Self {
            Self {
                inner: self.inner.task_execution_authorizer(authorizer),
            }
        }

        /// Hosts the application's Tasks supervisor for the lifetime of each serve.
        ///
        /// Uses the default in-memory runtime or one supplied by [`Self::final_tasks`].
        /// Building validates that the runtime has no other installed Task service. Serving waits
        /// for readiness before admitting requests and settles the service on exit.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_supervisor(
            self,
            supervisor: std::sync::Arc<dyn crate::ApplicationTaskSupervisor>,
        ) -> Self {
            Self {
                inner: self.inner.task_supervisor(supervisor),
            }
        }

        /// Bounds concurrent application handoffs in the hosted Tasks service.
        ///
        /// Defaults to 32. Values from 1 through 256 are accepted; 1 requests
        /// sequential execution. Invalid values are rejected when building.
        /// Applies to [`Self::task_supervisor`] in either builder-call order.
        #[cfg(feature = "tasks")]
        #[must_use]
        pub fn task_concurrency(self, max_concurrent_handoffs: usize) -> Self {
            Self {
                inner: self.inner.task_concurrency(max_concurrent_handoffs),
            }
        }

        /// Registers one tool handler.
        #[must_use]
        pub fn tool<H: ToolHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.tool(handler),
            }
        }

        /// Registers one dynamically transformed tool handler.
        #[must_use]
        pub fn transformed_tool(self, tool: TransformedTool) -> Self {
            Self {
                inner: self.inner.transformed_tool(tool),
            }
        }

        /// Registers one resource handler.
        #[must_use]
        pub fn resource<H: ResourceHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.resource(handler),
            }
        }

        /// Registers one exact final resource template for listing and completion.
        ///
        /// Full bounded RFC 6570 syntax is accepted without installing a reader.
        /// Real template readers must separately pass reversible-route admission.
        /// The exact final metadata is retained through registration and mounting.
        #[must_use]
        pub fn resource_template(self, template: FinalResourceTemplate) -> Self {
            Self {
                inner: self.inner.final_resource_template(template),
            }
        }

        /// Registers one prompt handler.
        #[must_use]
        pub fn prompt<H: PromptHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.prompt(handler),
            }
        }

        /// Mounts another modern-only server's catalog into this builder.
        ///
        /// A nonempty prefix rewrites tool and prompt names as `{prefix}/{name}`.
        /// Resource and template URIs stay exact so they remain absolute final
        /// URIs. Pass `None` to keep every child name exact.
        #[must_use]
        pub fn mount(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self
                    .inner
                    .mount_preserving_resource_uris(server.inner, prefix),
            }
        }

        /// Mounts only tools from another modern-only server.
        #[must_use]
        pub fn mount_tools(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_tools(server.inner, prefix),
            }
        }

        /// Mounts only resources and templates from another modern-only server.
        ///
        /// A nonempty prefix is not an absolute final URI, so those entries
        /// stay off the modern catalog. Pass `None` to keep resource URIs exact.
        #[must_use]
        pub fn mount_resources(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_resources(server.inner, prefix),
            }
        }

        /// Mounts only prompts from another modern-only server.
        #[must_use]
        pub fn mount_prompts(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_prompts(server.inner, prefix),
            }
        }

        /// Registers the server-wide final `completion/complete` handler.
        #[must_use]
        pub fn completion_handler<H: CompletionHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.completion_handler(handler),
            }
        }

        /// Registers a final completion provider for one exact prompt name.
        ///
        /// The provider is reachable only after the named prompt has passed
        /// final catalog admission; it takes precedence over a server-wide
        /// completion fallback for that prompt.
        #[must_use]
        pub fn prompt_completion_handler<H: CompletionHandler + 'static>(
            self,
            prompt_name: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self.inner.prompt_completion_handler(prompt_name, handler),
            }
        }

        /// Registers a final completion provider for one exact resource-template URI.
        ///
        /// The provider is reachable only after the template has passed final
        /// catalog admission; it takes precedence over a server-wide completion
        /// fallback for that template.
        #[must_use]
        pub fn resource_template_completion_handler<H: CompletionHandler + 'static>(
            self,
            uri_template: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self
                    .inner
                    .resource_template_completion_handler(uri_template, handler),
            }
        }

        /// Sets the server instructions returned through final discovery.
        #[must_use]
        pub fn instructions(self, instructions: impl Into<String>) -> Self {
            Self {
                inner: self.inner.instructions(instructions),
            }
        }

        /// Sets the modern discovery title.
        #[must_use]
        pub fn title(self, title: impl Into<String>) -> Self {
            Self {
                inner: self.inner.title(title),
            }
        }

        /// Sets the modern discovery description.
        #[must_use]
        pub fn description(self, description: impl Into<String>) -> Self {
            Self {
                inner: self.inner.description(description),
            }
        }

        /// Sets the modern discovery website URL.
        #[must_use]
        pub fn website_url(self, website_url: impl Into<String>) -> Self {
            Self {
                inner: self.inner.website_url(website_url),
            }
        }

        /// Sets the modern discovery icon set.
        #[must_use]
        pub fn icons(self, icons: Vec<crate::RawIcon>) -> Self {
            Self {
                inner: self.inner.icons(icons),
            }
        }

        /// Sets the console configuration without changing the modern-only policy.
        #[must_use]
        pub fn with_console_config(self, config: ConsoleConfig) -> Self {
            Self {
                inner: self.inner.with_console_config(config),
            }
        }

        /// Selects a console banner style.
        #[must_use]
        pub fn with_banner(self, style: BannerStyle) -> Self {
            Self {
                inner: self.inner.with_banner(style),
            }
        }

        /// Disables the startup banner.
        #[must_use]
        pub fn without_banner(self) -> Self {
            Self {
                inner: self.inner.without_banner(),
            }
        }

        /// Sets request/response traffic logging verbosity.
        #[must_use]
        pub fn with_traffic_logging(self, verbosity: TrafficVerbosity) -> Self {
            Self {
                inner: self.inner.with_traffic_logging(verbosity),
            }
        }

        /// Forces plain-text console output without colors or styling.
        #[must_use]
        pub fn plain_mode(self) -> Self {
            Self {
                inner: self.inner.plain_mode(),
            }
        }

        /// Forces ANSI color output even when stderr is not a TTY.
        #[must_use]
        pub fn force_color(self) -> Self {
            Self {
                inner: self.inner.force_color(),
            }
        }

        /// Returns a reference to the current console configuration.
        #[must_use]
        pub fn console_config(&self) -> &ConsoleConfig {
            self.inner.console_config()
        }

        /// Builds a server with no facade-exposed legacy dispatcher.
        #[must_use]
        pub fn build(self) -> Server {
            self.try_build()
                .unwrap_or_else(|error| panic!("ModernOnly facade server build rejected: {error}"))
        }

        /// Builds a final-only server after validating the reserved launch policy.
        pub fn try_build(self) -> McpResult<Server> {
            let inner = self
                .inner
                .try_build()
                .map_err(|error| McpError::invalid_params(error.to_string()))?;
            if inner.protocol_policy()
                != fastmcp_protocol::protocol_policy::ProtocolPolicy::ModernOnly
            {
                return Err(McpError::invalid_request(
                    "ModernOnly facade server rejected a conflicting reserved launch policy",
                ));
            }
            Ok(Server { inner })
        }

        /// Builds a live modern Streamable HTTP endpoint pinned to `ModernOnly`.
        ///
        /// Supports direct session embedding via
        /// [`ServerHttpEndpoint::open_session`] and origin/scope-guarded
        /// embedding via [`ServerHttpEndpoint::handle_secured_async`].
        pub fn build_http_endpoint(self) -> Result<ServerHttpEndpoint, ServerHttpEndpointError> {
            self.try_build()
                .map_err(|error| ServerHttpEndpointError::InvalidConfiguration(error.to_string()))?
                .into_http_endpoint()
        }
    }

    /// Final-only facade over a built server.
    pub struct Server {
        inner: fastmcp_server::Server,
    }

    #[cfg(all(test, feature = "testing"))]
    impl Server {
        pub(crate) fn into_inner(self) -> fastmcp_server::Server {
            self.inner
        }
    }

    /// A bound final-only HTTP server lifecycle.
    ///
    /// The listener can only originate from a [`Server`] built by this module;
    /// its underlying dual-era listener is never exposed.
    pub struct HttpServer {
        inner: fastmcp_server::BoundHttpServer,
    }

    impl HttpServer {
        /// Retains bounded observations and connection admission for this listener.
        #[must_use]
        pub fn operator_handle(&self) -> crate::HttpOperatorHandle {
            self.inner.operator_handle()
        }

        /// Returns the address selected for this final-only listener.
        pub fn local_addr(&self) -> McpResult<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        /// Serves final HTTP requests until the caller-owned context is cancelled.
        ///
        /// The returned shutdown outcome retains any child that did not
        /// cooperate with the bounded listener drain, so the caller can settle
        /// it explicitly rather than losing ownership at shutdown.
        pub async fn serve(self, cx: &Cx) -> McpResult<HttpServerShutdown> {
            self.inner.serve(cx).await
        }
    }

    /// A bound final-only secured HTTP or native HTTPS listener.
    ///
    /// Enforces configured `Host`, browser `Origin`/CORS preflight, header/body
    /// bounds, optional native TLS, and bounded `/health` + `/ready` diagnostics
    /// with graceful draining via [`Self::operator_handle`].
    #[must_use = "serve the bound secured listener on its caller-owned context"]
    pub struct SecuredHttpServer {
        inner: fastmcp_server::http_admission::security::endpoint::listener::BoundSecuredHttpServer,
    }

    impl SecuredHttpServer {
        /// Retains bounded observations, connection admission, and graceful
        /// drain control (`begin_drain()`) for this secured listener.
        #[must_use]
        pub fn operator_handle(&self) -> crate::HttpOperatorHandle {
            self.inner.operator_handle()
        }

        /// Returns the local socket address selected for this secured listener.
        pub fn local_addr(&self) -> McpResult<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        /// Whether this bound listener requires native TLS on every accepted socket.
        #[must_use]
        pub fn is_https(&self) -> bool {
            self.inner.is_https()
        }

        /// Sets finite TLS-handshake, request-read, and response-write bounds
        /// before serving begins.
        pub fn with_io_limits(mut self, limits: SecuredHttpIoLimits) -> Self {
            self.inner = self.inner.with_io_limits(limits);
            self
        }

        /// Serves secured HTTP/HTTPS requests until caller cancellation or listener error.
        pub async fn serve(self, cx: &Cx) -> McpResult<HttpServerShutdown> {
            self.inner.serve(cx).await
        }
    }

    impl Server {
        /// Returns the sole policy admitted by this facade server.
        #[must_use]
        pub const fn protocol_policy(&self) -> ModernOnly {
            ModernOnly
        }

        /// Installs default-deny request-scope authorization ahead of
        /// application middleware and handlers on ordinary dispatch paths.
        ///
        /// Also installs original-operation and management Task authorization
        /// when local or proxied Tasks are configured. Share the same
        /// [`ScopeRequestPolicy`] with [`HttpSecurityPolicy::with_scope_authorization`]
        /// when serving secured HTTP/HTTPS. See
        /// [`fastmcp_server::Server::with_scope_authorization`] for full
        /// authentication, Task, and non-OAuth error semantics.
        pub fn with_scope_authorization(self, policy: ScopeRequestPolicy) -> McpResult<Self> {
            self.inner
                .with_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        /// Installs named-operation and method scope authorization ahead of
        /// application caches, middleware, and handlers on ordinary dispatch
        /// paths.
        ///
        /// Calling twice intersects policies. Unknown targets and insufficient
        /// grants return the same wire error. See
        /// [`fastmcp_server::Server::with_operation_scope_authorization`] for
        /// Task authorization and boundary guarantees.
        pub fn with_operation_scope_authorization(
            self,
            policy: OperationScopePolicy,
        ) -> McpResult<Self> {
            self.inner
                .with_operation_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        /// Returns final discovery metadata.
        pub fn server_discovery(&self) -> McpResult<ServerDiscoverResult> {
            self.inner.server_discovery()
        }

        /// Returns application-owned final Tasks state when configured.
        #[must_use]
        #[cfg(feature = "tasks")]
        pub fn final_task_runtime(&self) -> Option<&FinalTaskRuntime> {
            self.inner.final_task_runtime()
        }

        /// Explicit host review of one recovered Task against the current tool.
        /// See [`fastmcp_server::Server::reauthorize_file_task`] for its authority,
        /// CAS, output-schema, and restart boundaries.
        #[cfg(feature = "tasks")]
        pub fn reauthorize_file_task(
            &self,
            store: &crate::FileFinalTaskStore,
            expected: &crate::FinalTaskSnapshot,
        ) -> McpResult<Option<crate::FinalTaskSnapshot>> {
            self.inner.reauthorize_file_task(store, expected)
        }

        /// Publishes a final catalog or resource change notification.
        pub fn publish_subscription_notification(
            &self,
            notification: ServerNotification,
        ) -> McpResult<usize> {
            self.inner.publish_subscription_notification(notification)
        }

        /// Retains weak publication access after moving this server into its
        /// caller-owned HTTP/stdio lifecycle. No producer task is started.
        #[must_use]
        pub fn subscription_publisher(&self) -> crate::server::FinalSubscriptionPublisher {
            self.inner.subscription_publisher()
        }

        /// Opens one in-process `subscriptions/listen` stream.
        pub fn open_subscription_listen(
            &self,
            subscription_id: RequestId,
            notifications: SubscriptionFilter,
            notification_sender: crate::NotificationSender,
        ) -> McpResult<fastmcp_server::SubscriptionListenHandle> {
            self.inner
                .open_subscription_listen(subscription_id, notifications, notification_sender)
        }

        /// Opens a resource subscription bound to the supplied caller context.
        pub fn open_subscription_listen_in_context(
            &self,
            request_ctx: &McpContext,
            subscription_id: RequestId,
            notifications: SubscriptionFilter,
            notification_sender: crate::NotificationSender,
        ) -> McpResult<fastmcp_server::SubscriptionListenHandle> {
            self.inner.open_subscription_listen_in_context(
                request_ctx,
                subscription_id,
                notifications,
                notification_sender,
            )
        }

        /// Publishes one typed final Tasks status notification.
        #[cfg(feature = "tasks")]
        pub fn publish_task_status_notification(
            &self,
            notification: FinalTaskStatusNotification,
        ) -> McpResult<usize> {
            self.inner.publish_task_status_notification(notification)
        }

        /// Begins graceful termination for all live final subscription streams.
        #[must_use]
        pub fn terminate_subscription_streams(&self) -> usize {
            self.inner.terminate_subscription_streams()
        }

        /// Returns a point-in-time snapshot of server statistics, or `None`
        /// when statistics collection was disabled via [`ServerBuilder::without_stats`].
        #[must_use]
        pub fn stats(&self) -> Option<StatsSnapshot> {
            self.inner.stats()
        }

        /// Returns the raw server statistics collector, or `None` when disabled.
        #[must_use]
        pub fn stats_collector(&self) -> Option<&ServerStats> {
            self.inner.stats_collector()
        }

        /// Returns whether this server has registered tools.
        #[must_use]
        pub fn has_tools(&self) -> bool {
            self.inner.has_tools()
        }

        /// Returns whether this server has registered resources or templates.
        #[must_use]
        pub fn has_resources(&self) -> bool {
            self.inner.has_resources()
        }

        /// Returns whether this server has registered prompts.
        #[must_use]
        pub fn has_prompts(&self) -> bool {
            self.inner.has_prompts()
        }

        /// Returns the installed frozen extension handler registry, if configured.
        #[must_use]
        pub fn extension_handler_registry(&self) -> Option<&ExtensionHandlerRegistry> {
            self.inner.extension_handler_registry()
        }

        /// Returns the canonical descriptor receipt for the installed extension registry.
        #[must_use]
        pub fn extension_registry_receipt(&self) -> Option<&ExtensionRegistryReceipt> {
            self.inner.extension_registry_receipt()
        }

        /// Renders a Rich server statistics panel to stderr when stats are enabled.
        pub fn display_stats(&self) {
            self.inner.display_stats();
        }

        /// Returns the active server logging configuration.
        #[must_use]
        pub fn logging_config(&self) -> &LoggingConfig {
            self.inner.logging_config()
        }

        /// Returns the active server console configuration.
        #[must_use]
        pub fn console_config(&self) -> &ConsoleConfig {
            self.inner.console_config()
        }

        /// Consumes this final-only server into a live Streamable HTTP endpoint.
        ///
        /// Because this facade server is permanently pinned to `ModernOnly`,
        /// legacy MCP 2024-11-05 SSE routes are never admitted even when the
        /// `legacy-2024-11-05` feature is enabled.
        pub fn into_http_endpoint(self) -> Result<ServerHttpEndpoint, ServerHttpEndpointError> {
            #[cfg(feature = "legacy-2024-11-05")]
            {
                self.inner.into_http_endpoint("http://127.0.0.1")
            }
            #[cfg(not(feature = "legacy-2024-11-05"))]
            {
                self.inner.into_http_endpoint()
            }
        }

        /// Binds this facade-pinned server to a caller-owned final HTTP listener.
        pub async fn bind_http(self, cx: &Cx, addr: impl Into<String>) -> McpResult<HttpServer> {
            self.inner
                .bind_http(cx, addr)
                .await
                .map(|inner| HttpServer { inner })
        }

        /// Binds and serves this facade-pinned server over final HTTP.
        pub async fn serve_http(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<HttpServerShutdown> {
            self.inner.serve_http(cx, addr).await
        }

        /// Binds this final-only server to an origin-guarded secured HTTP listener.
        ///
        /// Enforces the configured public authority (`Host`), explicit browser
        /// `Origin`/CORS policy, body/header admission bounds, and bounded
        /// `/health` + `/ready` diagnostics with graceful drain control.
        pub async fn bind_secured_http(
            self,
            cx: &Cx,
            addr: impl Into<String>,
            policy: HttpSecurityPolicy,
        ) -> McpResult<SecuredHttpServer> {
            self.inner
                .bind_secured_http(cx, addr, policy)
                .await
                .map(|inner| SecuredHttpServer { inner })
        }

        /// Binds and serves this final-only server over origin-guarded secured HTTP.
        pub async fn serve_secured_http(
            self,
            cx: &Cx,
            addr: impl Into<String>,
            policy: HttpSecurityPolicy,
        ) -> McpResult<HttpServerShutdown> {
            self.inner.serve_secured_http(cx, addr, policy).await
        }

        /// Binds this final-only server behind native TLS (`asupersync::tls::TlsAcceptor`).
        ///
        /// Rejects non-HTTP/1.1 ALPN or TLS early data before binding any socket
        /// and retains one bounded diagnostic lane during saturation or drain.
        pub async fn bind_secured_https(
            self,
            cx: &Cx,
            addr: impl Into<String>,
            policy: HttpSecurityPolicy,
            acceptor: asupersync::tls::TlsAcceptor,
        ) -> McpResult<SecuredHttpServer> {
            self.inner
                .bind_secured_https(cx, addr, policy, acceptor)
                .await
                .map(|inner| SecuredHttpServer { inner })
        }

        /// Binds and serves this final-only server behind native TLS.
        pub async fn serve_secured_https(
            self,
            cx: &Cx,
            addr: impl Into<String>,
            policy: HttpSecurityPolicy,
            acceptor: asupersync::tls::TlsAcceptor,
        ) -> McpResult<HttpServerShutdown> {
            self.inner
                .serve_secured_https(cx, addr, policy, acceptor)
                .await
        }

        /// Binds this final-only server to a WebSocket listener.
        #[cfg(feature = "websocket-experimental")]
        pub async fn bind_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<BoundWebSocketServer> {
            self.inner.bind_websocket(cx, addr).await
        }

        /// Binds and serves this final-only server over WebSocket.
        #[cfg(feature = "websocket-experimental")]
        pub async fn serve_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<WebSocketServerShutdown> {
            self.inner.serve_websocket(cx, addr).await
        }

        /// Serves final MCP over one bounded in-process connection.
        ///
        /// The modern era is fixed before input. Receive, request execution,
        /// and response backpressure stay on the caller's runtime. A timer
        /// driver is required; asynchronous handlers need neither a reactor
        /// nor a blocking pool. Synchronous handlers still require the
        /// caller's blocking facility.
        ///
        /// Closing the peer's send half starts a bounded response drain. Keep
        /// its receive half alive to collect accepted results before EOF.
        pub async fn serve_memory(
            self,
            cx: &Cx,
            transport: crate::memory::MemoryTransport,
        ) -> McpResult<()> {
            self.inner.serve_memory(cx, transport).await
        }

        /// Serves final MCP over caller-owned asynchronous NDJSON I/O.
        ///
        /// The modern protocol era is fixed before input. Ingress, request
        /// execution, and egress share the caller's runtime. This returning
        /// lifecycle creates no nested runtime, thread, or detached receive pump.
        /// The reader and writer must already be nonblocking async endpoints.
        /// Synchronous tools require a caller-configured blocking facility.
        pub async fn serve_stdio_io<R, W>(self, cx: &Cx, reader: R, writer: W) -> McpResult<()>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.serve_stdio_io(cx, reader, writer).await
        }

        /// Binds native NDJSON endpoints with observations available before serving.
        ///
        /// Retain the bound server's operator handle, then call its `serve` method
        /// on the caller's runtime. Capture observes retained output without I/O.
        pub fn bind_stdio_io<R, W>(self, reader: R, writer: W) -> crate::BoundStdioServer<R, W>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.bind_stdio_io(reader, writer)
        }

        /// Runs this final-only server over stdio on the supplied caller-owned context.
        ///
        /// The facade does not create a runtime or detach the stdio pump; the
        /// provided context remains the owner of cancellation and structured
        /// shutdown.
        pub async fn run_stdio_with_cx(self, cx: &Cx) -> ! {
            self.inner.run_stdio_with_cx(cx).await
        }

        /// Runs this final-only server on a caller-owned transport until it closes.
        ///
        /// Unlike [`Self::run_stdio_with_cx`], this returning lifecycle does
        /// not terminate the process, so embedding applications retain
        /// structured shutdown and error handling.
        /// This is a synchronous loop: async callers must use their
        /// [`Cx::spawn_blocking`] pool and await its task handle, passing the
        /// blocking closure's child context into this method.
        pub fn run_transport_returning_with_cx<T>(self, cx: &Cx, transport: T) -> McpResult<()>
        where
            T: crate::Transport + Send + 'static,
        {
            self.inner.run_transport_returning_with_cx(cx, transport)
        }
    }

    /// Creates a client builder pinned to the ModernOnly stdio plan.
    #[must_use]
    pub fn client_builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Creates a server builder pinned to MCP 2026-07-28.
    #[must_use]
    pub fn server_builder(name: impl Into<String>, version: impl Into<String>) -> ServerBuilder {
        ServerBuilder::new(name, version)
    }
}

/// Exact MCP 2024-11-05 public vocabulary.
///
/// This module keeps legacy lifecycle and transport access explicit. It is
/// intentionally disjoint from [`modern`]; selecting between the two remains
/// the responsibility of the immutable policy and the transport-specific
/// negotiation layer.
///
/// ```compile_fail
/// use fastmcp_rust::legacy_2024;
///
/// let _ = legacy_2024::LegacySseHttpClient::connect;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::legacy_2024::ElicitRequestParams;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::legacy_2024::FinalTaskId;
/// ```
///
/// ```compile_fail
/// use fastmcp_rust::legacy_2024::AsyncWsClientTransport;
/// ```
#[cfg(feature = "legacy-2024-11-05")]
pub mod legacy_2024 {
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_client::WebSocketResponse;
    pub use fastmcp_client::{
        BoundedListPage, CreateMessageParams as LegacyCreateMessageParams,
        CreateMessageResult as LegacyCreateMessageResult, HttpClientError, ListPageLimits,
        ListRootsParams as LegacyListRootsParams, ListRootsResult as LegacyListRootsResult,
        RequestTimeoutPolicy, RequestTimeoutSource, ReverseRequest, ReverseRequestCancellation,
        ReverseRequestFuture, ReverseRequestHandlers as LegacyReverseRequestHandlers,
        RootsRequestHandler as LegacyRootsRequestHandler,
        SamplingRequestHandler as LegacySamplingRequestHandler,
    };
    pub use fastmcp_core::{
        CanonicalHttpUrl, ClientRoot, Cx, McpContext, McpError, McpOutcome, McpRequestCancellation,
        McpResult, RootsProvider, logging,
    };
    pub use fastmcp_derive::{JsonSchema, prompt, resource, tool};
    pub use fastmcp_protocol::common_types::JsonInteger;
    pub use fastmcp_protocol::protocol_policy::{
        HttpEndpointBundleError, LEGACY_PROTOCOL_VERSION, LegacyAdapterReceiptIssuer,
        LegacyClientAdapterInstalledReceipt, LegacyReceiptBinding,
        LegacyServerAdapterInstalledReceipt as PolicyServerAdapterInstalledReceipt,
    };
    pub use fastmcp_protocol::{
        CallToolParams, CallToolResult, CancellationSender, CancellationWireCodecError,
        CancellationWireMessage, CancelledParams, ClientCapabilities, ClientInfo, CompletionValues,
        CompletionsCapability, CreateMessageParams, CreateMessageResult, GetPromptParams,
        GetPromptResult, Icon, IncludeContext, InitializeParams, InitializeResult, JsonRpcMessage,
        JsonRpcRequest, JsonRpcResponse, LegacyCompletionArgument, LegacyCompletionParams,
        LegacyCompletionReference, LegacyCompletionResult, LegacyContent, LegacyCoreRequest,
        LegacyCoreResult, LegacyEmptyResult, LegacyMetadata, LegacyOpaqueMetadata,
        LegacyPromptMessage, LegacyResourceContent, ListPromptsParams, ListPromptsResult,
        ListResourceTemplatesParams, ListResourceTemplatesResult, ListResourcesParams,
        ListResourcesResult, ListRootsParams, ListRootsResult, ListToolsParams, ListToolsResult,
        LogLevel, LogMessageParams, LoggingCapability, PROTOCOL_VERSION, ProgressMarker,
        ProgressParams, Prompt, PromptArgument, PromptsCapability, ReadResourceParams,
        ReadResourceResult, RequestId, RequestMeta, Resource, ResourceContent, ResourceTemplate,
        ResourceUpdatedNotificationParams, ResourcesCapability, Root, RootsCapability,
        SamplingCapability, SamplingContent, SamplingMessage, ServerCapabilities, ServerInfo,
        SetLogLevelParams, SubscribeResourceParams, Tool, ToolAnnotations, ToolsCapability,
        UnsubscribeResourceParams,
    };
    pub use fastmcp_server::caching::ResponseCachingMiddleware;
    pub use fastmcp_server::http_admission::security::scope_policy::request::ScopeRequestPolicy;
    pub use fastmcp_server::http_admission::security::scope_policy::request::operation::OperationScopePolicy;
    pub use fastmcp_server::legacy_2024::{
        LEGACY_2024_MAX_ADAPTER_RESERVATIONS, Legacy2024AdapterError, Legacy2024Handler,
        Legacy2024HandlerError, Legacy2024Lifecycle, Legacy2024LiveServerLifecycle,
        Legacy2024Outbound, Legacy2024ServerAdapter, Legacy2024ServerConfig, Legacy2024ServerInfo,
        Legacy2024StateSnapshot, LegacyAuthenticatedPeerPartition, LegacyPeerBinding,
        LegacyServerAdapterInstalledReceipt,
        LegacyServerAdapterInstalledReceipt as ServerAdapterInstalledReceipt,
        legacy_2024_a_digest_preimage, legacy_2024_b_digest_preimage,
    };
    pub use fastmcp_server::oauth::OAuthHttpRoutes;
    pub use fastmcp_server::rate_limiting::RateLimitingMiddleware;
    pub use fastmcp_server::transform::TransformedTool;
    pub use fastmcp_server::{
        AuthProvider, BannerStyle, BoundStdioServer, CompletionHandler, ConsoleConfig,
        DuplicateBehavior, HttpNonquiescentShutdown, HttpOperatorHandle, HttpServerConfig,
        HttpServerShutdown, HttpShutdownSettlement, LoggingConfig, Middleware, PromptHandler,
        ResourceHandler, ServerHttpEndpoint, ServerHttpEndpointError, ServerLaunchPolicyError,
        ServerStats, StatsSnapshot, ToolErrorKind, ToolExecutionMode, ToolHandler,
        TrafficVerbosity, UriParams,
    };
    #[cfg(feature = "websocket-experimental")]
    pub use fastmcp_server::{
        BoundWebSocketServer, WebSocketNonquiescentShutdown, WebSocketServerShutdown,
    };
    #[cfg(feature = "proxy")]
    pub use fastmcp_server::{ProxyCatalog, ProxyClient, ProxyTypedCatalog};
    pub use fastmcp_transport::Transport;
    pub use fastmcp_transport::memory::MemoryTransport;
    pub use fastmcp_transport::sse::{
        LegacySseClientTransport, LegacySseMessagePost, LegacySsePostSink, LegacySseServerTransport,
    };
    pub use serde_json::{self, Map as JsonMap, Value as JsonValue, json};

    /// The only protocol policy representable through the exact-2024 facade.
    ///
    /// This is deliberately not the root [`crate::ProtocolPolicy`]: the latter
    /// also represents Auto and modern-only negotiation, neither of which can
    /// be constructed in this namespace.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProtocolPolicy {
        /// Exact MCP 2024-11-05 only.
        LegacyOnly,
    }

    /// The exact client-originated legacy notification exposed by this
    /// facade.
    ///
    /// `notifications/roots/list_changed` is capability-gated by the
    /// client's advertised `roots.listChanged` value. Its sealed HTTP
    /// operation is available on [`HttpClient::roots_list_changed`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ClientNotification {
        /// `notifications/roots/list_changed`.
        RootsListChanged,
    }

    impl ClientNotification {
        /// Returns the exact legacy method literal.
        #[must_use]
        pub const fn method(self) -> &'static str {
            match self {
                Self::RootsListChanged => methods::NOTIFICATIONS_ROOTS_LIST_CHANGED,
            }
        }

        /// Encodes this notification without exposing a generic wire writer.
        #[must_use]
        pub fn encode(self) -> JsonRpcRequest {
            JsonRpcRequest::notification(self.method(), None)
        }
    }

    /// Typed exact-2024 notifications that a server may originate.
    ///
    /// The enum deliberately excludes `notifications/roots/list_changed`:
    /// that method is client-to-server only in the pinned 2024 schema.
    #[derive(Debug, Clone)]
    pub enum ServerNotification {
        /// `notifications/cancelled`.
        Cancelled(CancelledParams),
        /// `notifications/progress`.
        Progress(ProgressParams),
        /// `notifications/message`.
        Message(LogMessageParams),
        /// `notifications/prompts/list_changed`.
        PromptsListChanged,
        /// `notifications/resources/list_changed`.
        ResourcesListChanged,
        /// `notifications/resources/updated`.
        ResourceUpdated(ResourceUpdatedNotificationParams),
        /// `notifications/tools/list_changed`.
        ToolsListChanged,
    }

    impl ServerNotification {
        /// Decodes one exact legacy server notification from an admitted
        /// JSON-RPC notification envelope.
        ///
        /// The pinned legacy envelope parser validates the JSON-RPC shape and
        /// method parameters before this direction-specific projection.
        pub fn decode(request: &JsonRpcRequest) -> McpResult<Self> {
            let wire = serde_json::to_value(request).map_err(|error| {
                McpError::internal_error(format!(
                    "Legacy notification could not be represented: {error}"
                ))
            })?;
            let envelope = fastmcp_protocol::methods::decode_legacy_2024_11_05_envelope(wire)
                .map_err(|error| {
                    McpError::invalid_params(format!(
                        "Invalid MCP 2024-11-05 notification: {error}"
                    ))
                })?;
            let fastmcp_protocol::methods::Legacy2024Envelope::Notification { method, params } =
                envelope
            else {
                return Err(McpError::invalid_params(
                    "MCP 2024-11-05 server notification requires a notification envelope",
                ));
            };

            match method.name {
                methods::NOTIFICATIONS_CANCELLED => {
                    decode_legacy_server_notification_params(params, method.name)
                        .map(Self::Cancelled)
                }
                methods::NOTIFICATIONS_PROGRESS => {
                    decode_legacy_server_notification_params(params, method.name)
                        .map(Self::Progress)
                }
                methods::NOTIFICATIONS_MESSAGE => {
                    decode_legacy_server_notification_params(params, method.name).map(Self::Message)
                }
                methods::NOTIFICATIONS_PROMPTS_LIST_CHANGED => Ok(Self::PromptsListChanged),
                methods::NOTIFICATIONS_RESOURCES_LIST_CHANGED => Ok(Self::ResourcesListChanged),
                methods::NOTIFICATIONS_RESOURCES_UPDATED => {
                    decode_legacy_server_notification_params(params, method.name)
                        .map(Self::ResourceUpdated)
                }
                methods::NOTIFICATIONS_TOOLS_LIST_CHANGED => Ok(Self::ToolsListChanged),
                _ => Err(McpError::invalid_params(
                    "notification direction is not server-to-client in exact MCP 2024-11-05",
                )),
            }
        }

        /// Returns the exact legacy method literal.
        #[must_use]
        pub const fn method(&self) -> &'static str {
            match self {
                Self::Cancelled(_) => methods::NOTIFICATIONS_CANCELLED,
                Self::Progress(_) => methods::NOTIFICATIONS_PROGRESS,
                Self::Message(_) => methods::NOTIFICATIONS_MESSAGE,
                Self::PromptsListChanged => methods::NOTIFICATIONS_PROMPTS_LIST_CHANGED,
                Self::ResourcesListChanged => methods::NOTIFICATIONS_RESOURCES_LIST_CHANGED,
                Self::ResourceUpdated(_) => methods::NOTIFICATIONS_RESOURCES_UPDATED,
                Self::ToolsListChanged => methods::NOTIFICATIONS_TOOLS_LIST_CHANGED,
            }
        }
    }

    fn decode_legacy_server_notification_params<T>(
        params: Option<serde_json::Value>,
        method: &str,
    ) -> McpResult<T>
    where
        T: serde::de::DeserializeOwned,
    {
        let params = params.ok_or_else(|| {
            McpError::invalid_params(format!(
                "MCP 2024-11-05 {method} requires notification parameters"
            ))
        })?;
        serde_json::from_value(params).map_err(|_| {
            McpError::invalid_params(format!(
                "MCP 2024-11-05 {method} notification parameters are invalid"
            ))
        })
    }

    /// Exact MCP 2024-11-05 method vocabulary.
    ///
    /// This intentionally does not re-export the mixed-era protocol methods
    /// module: final discovery and subscription constants cannot be named from
    /// the LegacyOnly facade.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::legacy_2024;
    ///
    /// let _ = legacy_2024::methods::SERVER_DISCOVER;
    /// ```
    pub mod methods {
        pub use fastmcp_protocol::methods::{
            COMPLETION_COMPLETE, INITIALIZE, LEGACY_2024_11_05_METHODS,
            LEGACY_2024_11_05_PROTOCOL_VERSION, LEGACY_2024_11_05_SCHEMA_JSON,
            LEGACY_2024_11_05_SCHEMA_SHA256, LOGGING_SET_LEVEL, Legacy2024Capability,
            Legacy2024Direction, Legacy2024Envelope, Legacy2024EnvelopeError,
            Legacy2024EnvelopeKind, Legacy2024ListChangedCapability, Legacy2024Method,
            Legacy2024ResourcesCapability, Legacy2024ResultDisposition, Legacy2024ResultKind,
            Legacy2024ServerCapabilities, Legacy2024WireError, NOTIFICATIONS_CANCELLED,
            NOTIFICATIONS_INITIALIZED, NOTIFICATIONS_MESSAGE, NOTIFICATIONS_PROGRESS,
            NOTIFICATIONS_PROMPTS_LIST_CHANGED, NOTIFICATIONS_RESOURCES_LIST_CHANGED,
            NOTIFICATIONS_RESOURCES_UPDATED, NOTIFICATIONS_ROOTS_LIST_CHANGED,
            NOTIFICATIONS_TOOLS_LIST_CHANGED, PING, PROMPTS_GET, PROMPTS_LIST, RESOURCES_LIST,
            RESOURCES_READ, RESOURCES_SUBSCRIBE, RESOURCES_TEMPLATES_LIST, RESOURCES_UNSUBSCRIBE,
            ROOTS_LIST, SAMPLING_CREATE_MESSAGE, TOOLS_CALL, TOOLS_LIST,
            classify_legacy_2024_result, decode_legacy_2024_11_05_client_capabilities,
            decode_legacy_2024_11_05_envelope, decode_legacy_2024_11_05_envelope_classified,
            decode_legacy_2024_11_05_server_capabilities, legacy_2024_11_05_method,
            legacy_2024_11_05_schema, translate_legacy_2024_result,
            validate_legacy_2024_11_05_initialize_result, validate_legacy_2024_11_05_method_params,
        };
    }

    /// Failure while constructing or connecting the exact MCP 2024-11-05 HTTP plan.
    #[derive(Debug)]
    pub enum HttpClientConnectError {
        /// The supplied SSE and message endpoints cannot form an exact legacy plan.
        Plan(fastmcp_protocol::protocol_policy::HttpEndpointBundleError),
        /// The legacy HTTP lifecycle or transport failed.
        Connect(HttpClientError),
    }

    impl std::fmt::Display for HttpClientConnectError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Plan(error) => error.fmt(formatter),
                Self::Connect(error) => error.fmt(formatter),
            }
        }
    }

    impl std::error::Error for HttpClientConnectError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Plan(error) => Some(error),
                Self::Connect(error) => Some(error),
            }
        }
    }

    /// An exact MCP 2024-11-05 server builder.
    ///
    /// It forwards only configuration and exact-2024 registration methods;
    /// callers cannot reset its policy or register a final-only component
    /// through this namespace.
    pub struct ServerBuilder {
        inner: fastmcp_server::ServerBuilder,
    }

    impl ServerBuilder {
        /// Creates a builder permanently pinned to exact MCP 2024-11-05.
        #[must_use]
        pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
            Self {
                inner: fastmcp_server::ServerBuilder::try_new_with_fixed_protocol_policy(
                    name,
                    version,
                    fastmcp_protocol::protocol_policy::ProtocolPolicy::LegacyOnly,
                )
                .expect("LegacyOnly is available while the legacy_2024 facade is compiled"),
            }
        }

        /// Returns the sole policy admitted by this builder.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::LegacyOnly
        }

        /// Sets duplicate-registration behavior.
        #[must_use]
        pub fn on_duplicate(self, behavior: DuplicateBehavior) -> Self {
            Self {
                inner: self.inner.on_duplicate(behavior),
            }
        }

        /// Sets logging behavior without changing the exact-2024 policy.
        #[must_use]
        pub fn logging(self, config: LoggingConfig) -> Self {
            Self {
                inner: self.inner.logging(config),
            }
        }

        /// Sets the minimum server log level without changing the exact-2024 policy.
        #[must_use]
        pub fn log_level(self, level: logging::Level) -> Self {
            Self {
                inner: self.inner.log_level(level),
            }
        }

        /// Sets the server log level filter without changing the exact-2024 policy.
        #[must_use]
        pub fn log_level_filter(self, filter: logging::LevelFilter) -> Self {
            Self {
                inner: self.inner.log_level_filter(filter),
            }
        }

        /// Sets whether to include timestamps in server log output.
        #[must_use]
        pub fn log_timestamps(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_timestamps(show),
            }
        }

        /// Sets whether to include target/module paths in server log output.
        #[must_use]
        pub fn log_targets(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_targets(show),
            }
        }

        /// Sets whether to include source file and line numbers in server log output.
        #[must_use]
        pub fn log_file_line(self, show: bool) -> Self {
            Self {
                inner: self.inner.log_file_line(show),
            }
        }

        /// Installs an authentication provider.
        #[must_use]
        pub fn auth_provider<P: AuthProvider + 'static>(self, provider: P) -> Self {
            Self {
                inner: self.inner.auth_provider(provider),
            }
        }

        /// Disables statistics collection.
        #[must_use]
        pub fn without_stats(self) -> Self {
            Self {
                inner: self.inner.without_stats(),
            }
        }

        /// Sets the server-owned request deadline in seconds.
        #[must_use]
        pub fn request_timeout(self, seconds: u64) -> Self {
            Self {
                inner: self.inner.request_timeout(seconds),
            }
        }

        /// Sets the bounded number of in-flight server-to-client requests.
        pub fn max_bidirectional_requests_per_connection(self, maximum: usize) -> McpResult<Self> {
            self.inner
                .max_bidirectional_requests_per_connection(maximum)
                .map(|inner| Self { inner })
        }

        /// Sets the exact-2024 catalog page size.
        #[must_use]
        pub fn list_page_size(self, page_size: usize) -> Self {
            Self {
                inner: self.inner.list_page_size(page_size),
            }
        }

        /// Enables or disables internal-error detail masking.
        #[must_use]
        pub fn mask_error_details(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.mask_error_details(enabled),
            }
        }

        /// Selects internal-error masking from the launch environment.
        #[must_use]
        pub fn auto_mask_errors(self) -> Self {
            Self {
                inner: self.inner.auto_mask_errors(),
            }
        }

        /// Returns whether internal-error detail masking is currently enabled.
        #[must_use]
        pub fn is_error_masking_enabled(&self) -> bool {
            self.inner.is_error_masking_enabled()
        }

        /// Enables or disables strict tool-input validation.
        #[must_use]
        pub fn strict_input_validation(self, enabled: bool) -> Self {
            Self {
                inner: self.inner.strict_input_validation(enabled),
            }
        }

        /// Returns whether strict tool-input validation is currently enabled.
        #[must_use]
        pub fn is_strict_input_validation_enabled(&self) -> bool {
            self.inner.is_strict_input_validation_enabled()
        }

        /// Configures HTTP listener paths, connection capacity, diagnostic
        /// routes (`health_path`, `readiness_path`), and I/O bounds.
        #[must_use]
        pub fn http_config(self, config: crate::HttpServerConfig) -> Self {
            Self {
                inner: self.inner.http_config(config),
            }
        }

        /// Installs the configured OAuth authorization, token, and revocation
        /// routes on the native HTTP listener.
        ///
        /// This forwards only OAuth route configuration; it makes no OIDC or
        /// JWKS capability claim.
        #[must_use]
        pub fn oauth_http_routes(self, routes: crate::oauth::OAuthHttpRoutes) -> Self {
            Self {
                inner: self.inner.oauth_http_routes(routes),
            }
        }

        /// Installs era-neutral middleware.
        #[must_use]
        pub fn middleware<M: Middleware + 'static>(self, middleware: M) -> Self {
            Self {
                inner: self.inner.middleware(middleware),
            }
        }

        /// Registers response caching middleware.
        #[must_use]
        pub fn response_caching(self, caching: crate::ResponseCachingMiddleware) -> Self {
            Self {
                inner: self.inner.response_caching(caching),
            }
        }

        /// Registers token-bucket rate limiting middleware.
        #[must_use]
        pub fn rate_limiting(self, rate_limiting: crate::RateLimitingMiddleware) -> Self {
            Self {
                inner: self.inner.rate_limiting(rate_limiting),
            }
        }

        /// Registers an exact-2024 proxy catalog without exposing a final route.
        #[cfg(feature = "proxy")]
        pub fn proxy(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024 {
                return Err(McpError::invalid_request(
                    "LegacyOnly facade rejects an exact-final proxy catalog",
                ));
            }
            self.inner
                .proxy(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed proxy from this facade's sealed exact-2024 client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy(self, prefix: &str, client: Client) -> McpResult<Self> {
            self.inner
                .as_proxy(prefix, client.inner)
                .map(|inner| Self { inner })
        }

        /// Discovers the exact-2024 stdio catalog and limits forwarding to one verified owner.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_for_owner(
            self,
            prefix: &str,
            client: Client,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            self.inner
                .as_proxy_for_owner(prefix, client.inner, owner)
                .map(|inner| Self { inner })
        }

        /// Registers an unprefixed proxy from this facade's sealed exact-2024 client.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_raw(self, client: Client) -> McpResult<Self> {
            self.inner
                .as_proxy_raw(client.inner)
                .map(|inner| Self { inner })
        }

        /// Registers an exact-2024 typed proxy catalog without a final projection.
        #[cfg(feature = "proxy")]
        pub fn proxy_typed(
            self,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024 {
                return Err(McpError::invalid_request(
                    "LegacyOnly facade rejects an exact-final typed proxy catalog",
                ));
            }
            self.inner
                .proxy_typed(client, catalog)
                .map(|inner| Self { inner })
        }

        /// Registers a prefixed exact-2024 typed proxy catalog without a final projection.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024 {
                return Err(McpError::invalid_request(
                    "LegacyOnly facade rejects an exact-final typed proxy catalog",
                ));
            }
            self.inner
                .as_proxy_typed(prefix, client, catalog)
                .map(|inner| Self { inner })
        }

        /// Restricts exact-2024 forwarding to one verified session owner.
        /// Discovery remains shared. Configure `auth_provider` before registration.
        #[cfg(feature = "proxy")]
        pub fn as_proxy_typed_for_owner(
            self,
            prefix: &str,
            client: crate::ProxyClient,
            catalog: crate::ProxyTypedCatalog,
            generation: u64,
            owner: crate::AuthContext,
        ) -> McpResult<Self> {
            if catalog.era()? != fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024 {
                return Err(McpError::invalid_request(
                    "LegacyOnly facade rejects an exact-final typed proxy catalog",
                ));
            }
            self.inner
                .as_proxy_typed_for_owner(prefix, client, catalog, generation, owner)
                .map(|inner| Self { inner })
        }

        /// Registers an exact-2024-only tool handler.
        #[must_use]
        pub fn tool<H: ToolHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.legacy_tool(handler),
            }
        }

        /// Registers a dynamically transformed exact-2024-only tool handler.
        #[must_use]
        pub fn transformed_tool(self, tool: crate::TransformedTool) -> Self {
            Self {
                inner: self.inner.legacy_tool(tool),
            }
        }

        /// Registers an exact-2024-only resource handler.
        #[must_use]
        pub fn resource<H: ResourceHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.legacy_resource(handler),
            }
        }

        /// Advertises resource-subscription support for registered resources.
        #[must_use]
        pub fn resource_subscriptions(self) -> Self {
            Self {
                inner: self.inner.resource_subscriptions(),
            }
        }

        /// Registers an exact-2024 resource template.
        #[must_use]
        pub fn resource_template(self, template: ResourceTemplate) -> Self {
            Self {
                inner: self.inner.legacy_resource_template(template),
            }
        }

        /// Registers an exact-2024-only prompt handler.
        #[must_use]
        pub fn prompt<H: PromptHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.legacy_prompt(handler),
            }
        }

        /// Mounts another exact-2024 server's catalog into this builder.
        ///
        /// A nonempty prefix rewrites tool, resource, and prompt names as
        /// `{prefix}/{name}`. Pass `None` to keep the child's names exact.
        #[must_use]
        pub fn mount(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount(server.inner, prefix),
            }
        }

        /// Mounts only tools from another exact-2024 server.
        #[must_use]
        pub fn mount_tools(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_tools(server.inner, prefix),
            }
        }

        /// Mounts only resources and templates from another exact-2024 server.
        #[must_use]
        pub fn mount_resources(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_resources(server.inner, prefix),
            }
        }

        /// Mounts only prompts from another exact-2024 server.
        #[must_use]
        pub fn mount_prompts(self, server: Server, prefix: Option<&str>) -> Self {
            Self {
                inner: self.inner.mount_prompts(server.inner, prefix),
            }
        }

        /// Registers the exact-2024 completion handler.
        #[must_use]
        pub fn completion_handler<H: CompletionHandler + 'static>(self, handler: H) -> Self {
            Self {
                inner: self.inner.legacy_completion_handler(handler),
            }
        }

        /// Registers an exact-2024 completion provider for one resource-template URI.
        ///
        /// Exact-2024 dispatch selects this provider before the server-wide
        /// [`Self::completion_handler`] fallback.
        #[must_use]
        pub fn resource_template_completion_handler<H: CompletionHandler + 'static>(
            self,
            uri_template: impl Into<String>,
            handler: H,
        ) -> Self {
            Self {
                inner: self
                    .inner
                    .legacy_resource_template_completion_handler(uri_template, handler),
            }
        }

        /// Sets server instructions.
        #[must_use]
        pub fn instructions(self, instructions: impl Into<String>) -> Self {
            Self {
                inner: self.inner.instructions(instructions),
            }
        }

        /// Sets the console configuration.
        #[must_use]
        pub fn with_console_config(self, config: ConsoleConfig) -> Self {
            Self {
                inner: self.inner.with_console_config(config),
            }
        }

        /// Selects a console banner style.
        #[must_use]
        pub fn with_banner(self, style: BannerStyle) -> Self {
            Self {
                inner: self.inner.with_banner(style),
            }
        }

        /// Disables the startup banner.
        #[must_use]
        pub fn without_banner(self) -> Self {
            Self {
                inner: self.inner.without_banner(),
            }
        }

        /// Sets request/response traffic logging verbosity.
        #[must_use]
        pub fn with_traffic_logging(self, verbosity: TrafficVerbosity) -> Self {
            Self {
                inner: self.inner.with_traffic_logging(verbosity),
            }
        }

        /// Forces plain-text console output without colors or styling.
        #[must_use]
        pub fn plain_mode(self) -> Self {
            Self {
                inner: self.inner.plain_mode(),
            }
        }

        /// Forces ANSI color output even when stderr is not a TTY.
        #[must_use]
        pub fn force_color(self) -> Self {
            Self {
                inner: self.inner.force_color(),
            }
        }

        /// Returns a reference to the current console configuration.
        #[must_use]
        pub fn console_config(&self) -> &ConsoleConfig {
            self.inner.console_config()
        }

        /// Runs once when the bound listener begins serving.
        #[must_use]
        pub fn on_startup<F, E>(self, hook: F) -> Self
        where
            F: FnOnce() -> Result<(), E> + Send + 'static,
            E: std::error::Error + Send + Sync + 'static,
        {
            Self {
                inner: self.inner.on_startup(hook),
            }
        }

        /// Runs once when the bound listener shuts down cooperatively.
        #[must_use]
        pub fn on_shutdown<F>(self, hook: F) -> Self
        where
            F: FnOnce() + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown(hook),
            }
        }

        /// Registers asynchronous startup owned by the native serving context.
        #[must_use]
        pub fn on_startup_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_startup_async(hook),
            }
        }

        /// Registers asynchronous cleanup after native request and Task settlement.
        #[must_use]
        pub fn on_shutdown_async<F, Fut>(self, hook: F) -> Self
        where
            F: FnOnce(crate::Cx) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = crate::McpResult<()>> + Send + 'static,
        {
            Self {
                inner: self.inner.on_shutdown_async(hook),
            }
        }

        /// Builds an exact-2024 server.
        #[must_use]
        pub fn build(self) -> Server {
            self.try_build()
                .unwrap_or_else(|error| panic!("LegacyOnly facade server build rejected: {error}"))
        }

        /// Builds an exact-2024 server after validating launch policy input.
        pub fn try_build(self) -> McpResult<Server> {
            let inner = self
                .inner
                .try_build()
                .map_err(|error| McpError::invalid_params(error.to_string()))?;
            if inner.protocol_policy()
                != fastmcp_protocol::protocol_policy::ProtocolPolicy::LegacyOnly
            {
                return Err(McpError::invalid_request(
                    "LegacyOnly facade server rejected a conflicting reserved launch policy",
                ));
            }
            Ok(Server { inner })
        }

        /// Builds a live exact-2024 HTTP+SSE endpoint with an exact legacy SSE origin.
        pub fn build_http_endpoint(
            self,
            legacy_origin: impl Into<String>,
        ) -> Result<crate::ServerHttpEndpoint, crate::ServerHttpEndpointError> {
            self.try_build()
                .map_err(|error| {
                    crate::ServerHttpEndpointError::InvalidConfiguration(error.to_string())
                })?
                .into_http_endpoint(legacy_origin)
        }
    }

    /// A server built by the exact-2024 facade.
    pub struct Server {
        inner: fastmcp_server::Server,
    }

    /// A bound exact-2024 HTTP+SSE server lifecycle.
    ///
    /// This wrapper can arise only from a [`Server`] built by the
    /// [`crate::legacy_2024`] facade. Its inner listener is intentionally private so
    /// callers cannot change the preselected `LegacyOnly` protocol policy.
    pub struct HttpServer {
        inner: fastmcp_server::BoundHttpServer,
    }

    impl HttpServer {
        /// Retains bounded observations and connection admission for this listener.
        #[must_use]
        pub fn operator_handle(&self) -> crate::HttpOperatorHandle {
            self.inner.operator_handle()
        }

        /// Returns the address selected for this exact legacy listener.
        pub fn local_addr(&self) -> McpResult<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        /// Serves only the exact MCP 2024-11-05 HTTP+SSE routes until the
        /// caller-owned context is cancelled.
        pub async fn serve(self, cx: &Cx) -> McpResult<HttpServerShutdown> {
            self.inner.serve(cx).await
        }
    }

    impl Server {
        /// Returns the sole policy admitted by this facade server.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::LegacyOnly
        }

        /// Installs default-deny request-scope authorization ahead of
        /// application middleware and handlers on exact-2024 dispatch paths.
        ///
        /// See [`fastmcp_server::Server::with_scope_authorization`] for full
        /// authentication and error semantics.
        pub fn with_scope_authorization(
            self,
            policy: crate::ScopeRequestPolicy,
        ) -> McpResult<Self> {
            self.inner
                .with_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        /// Installs named-operation and method scope authorization ahead of
        /// application caches, middleware, and handlers on exact-2024 dispatch
        /// paths.
        ///
        /// Calling twice intersects policies. See
        /// [`fastmcp_server::Server::with_operation_scope_authorization`] for
        /// unknown-target parity and boundary guarantees.
        pub fn with_operation_scope_authorization(
            self,
            policy: crate::OperationScopePolicy,
        ) -> McpResult<Self> {
            self.inner
                .with_operation_scope_authorization(policy)
                .map(|inner| Self { inner })
        }

        /// Serves exact MCP 2024-11-05 over one bounded in-process connection.
        ///
        /// Initialization, requests, reverse responses, and response
        /// backpressure share the caller's async runtime. A timer driver is
        /// required; asynchronous handlers need neither a reactor nor a
        /// blocking pool. Synchronous handlers still require the caller's
        /// blocking facility. The protocol era cannot change after selection.
        ///
        /// Closing the peer's send half starts a bounded response drain. Keep
        /// its receive half alive to collect accepted results before EOF.
        pub async fn serve_memory(
            self,
            cx: &Cx,
            transport: crate::memory::MemoryTransport,
        ) -> McpResult<()> {
            self.inner.serve_memory(cx, transport).await
        }

        /// Serves exact MCP 2024-11-05 over caller-owned asynchronous NDJSON I/O.
        ///
        /// The legacy protocol era is fixed before input. Ingress, request
        /// execution, and egress share the caller's runtime. This returning
        /// lifecycle creates no nested runtime, thread, or detached receive pump.
        /// The reader and writer must already be nonblocking async endpoints.
        /// Synchronous tools require a caller-configured blocking facility.
        pub async fn serve_stdio_io<R, W>(self, cx: &Cx, reader: R, writer: W) -> McpResult<()>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.serve_stdio_io(cx, reader, writer).await
        }

        /// Binds native NDJSON endpoints with observations available before serving.
        ///
        /// Retain the bound server's operator handle, then call its `serve` method
        /// on the caller's runtime. Capture observes retained output without I/O.
        pub fn bind_stdio_io<R, W>(self, reader: R, writer: W) -> crate::BoundStdioServer<R, W>
        where
            R: asupersync::io::AsyncRead + Unpin + Send + 'static,
            W: asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            self.inner.bind_stdio_io(reader, writer)
        }

        /// Runs this exact-2024 server over stdio on the supplied caller-owned context.
        ///
        /// The facade does not create a runtime or detach the stdio pump; the
        /// provided context remains the owner of cancellation and structured
        /// shutdown.
        pub async fn run_stdio_with_cx(self, cx: &Cx) -> ! {
            self.inner.run_stdio_with_cx(cx).await
        }

        /// Runs this exact-2024 server on a caller-owned transport until it closes.
        ///
        /// Unlike [`Self::run_stdio_with_cx`], this returning lifecycle does
        /// not terminate the process, so embedding applications retain
        /// structured shutdown and error handling.
        /// This is a synchronous loop: async callers must use their
        /// [`Cx::spawn_blocking`] pool and await its task handle, passing the
        /// blocking closure's child context into this method.
        pub fn run_transport_returning_with_cx<T>(self, cx: &Cx, transport: T) -> McpResult<()>
        where
            T: crate::Transport + Send + 'static,
        {
            self.inner.run_transport_returning_with_cx(cx, transport)
        }

        /// Returns a point-in-time snapshot of server statistics, or `None`
        /// when statistics collection was disabled via [`ServerBuilder::without_stats`].
        #[must_use]
        pub fn stats(&self) -> Option<crate::StatsSnapshot> {
            self.inner.stats()
        }

        /// Returns the raw server statistics collector, or `None` when disabled.
        #[must_use]
        pub fn stats_collector(&self) -> Option<&crate::ServerStats> {
            self.inner.stats_collector()
        }

        /// Returns the configured server identity metadata.
        #[must_use]
        pub fn info(&self) -> &ServerInfo {
            self.inner.info()
        }

        /// Returns the configured server capabilities.
        #[must_use]
        pub fn capabilities(&self) -> &ServerCapabilities {
            self.inner.capabilities()
        }

        /// Returns whether this server has registered tools.
        #[must_use]
        pub fn has_tools(&self) -> bool {
            self.inner.has_tools()
        }

        /// Returns whether this server has registered resources or templates.
        #[must_use]
        pub fn has_resources(&self) -> bool {
            self.inner.has_resources()
        }

        /// Returns whether this server has registered prompts.
        #[must_use]
        pub fn has_prompts(&self) -> bool {
            self.inner.has_prompts()
        }

        /// Renders a Rich server statistics panel to stderr when stats are enabled.
        pub fn display_stats(&self) {
            self.inner.display_stats();
        }

        /// Returns the active server logging configuration.
        #[must_use]
        pub fn logging_config(&self) -> &LoggingConfig {
            self.inner.logging_config()
        }

        /// Returns the active server console configuration.
        #[must_use]
        pub fn console_config(&self) -> &ConsoleConfig {
            self.inner.console_config()
        }

        /// Consumes this exact-2024 server into a live HTTP+SSE endpoint.
        pub fn into_http_endpoint(
            self,
            legacy_origin: impl Into<String>,
        ) -> Result<crate::ServerHttpEndpoint, crate::ServerHttpEndpointError> {
            self.inner.into_http_endpoint(legacy_origin)
        }

        /// Binds this `LegacyOnly` server to the exact 2024 HTTP+SSE route
        /// pair on a caller-owned context.
        pub async fn bind_http(self, cx: &Cx, addr: impl Into<String>) -> McpResult<HttpServer> {
            self.inner
                .bind_http(cx, addr)
                .await
                .map(|inner| HttpServer { inner })
        }

        /// Binds and serves this `LegacyOnly` server over the exact 2024
        /// HTTP+SSE transport.
        pub async fn serve_http(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<HttpServerShutdown> {
            self.inner.serve_http(cx, addr).await
        }

        /// Binds this exact-2024 server to a WebSocket listener.
        #[cfg(feature = "websocket-experimental")]
        pub async fn bind_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<BoundWebSocketServer> {
            self.inner.bind_websocket(cx, addr).await
        }

        /// Binds and serves this exact-2024 server over WebSocket.
        #[cfg(feature = "websocket-experimental")]
        pub async fn serve_websocket(
            self,
            cx: &Cx,
            addr: impl Into<String>,
        ) -> McpResult<WebSocketServerShutdown> {
            self.inner.serve_websocket(cx, addr).await
        }
    }

    /// Creates a server builder pinned to exact MCP 2024-11-05.
    #[must_use]
    pub fn server_builder(name: impl Into<String>, version: impl Into<String>) -> ServerBuilder {
        ServerBuilder::new(name, version)
    }

    /// A complete exact-2024 catalog traversal with its typed pages intact.
    ///
    /// Opaque cursors and the existing legacy result vocabulary are retained
    /// without projecting into modern result types. Failure publishes no partial
    /// collection. This preserves the fields represented by the legacy catalog
    /// types; it does not add retention of unknown catalog result members.
    #[derive(Debug)]
    pub struct CollectedCatalog {
        method: &'static str,
        pages: Vec<LegacyCoreResult>,
        item_count: usize,
    }

    impl CollectedCatalog {
        #[cfg(unix)]
        fn from_inner(catalog: fastmcp_client::CollectedCatalog) -> McpResult<Self> {
            let method = catalog.method();
            let item_count = catalog.item_count();
            let pages = catalog
                .into_pages()
                .into_iter()
                .map(|page| match page {
                    fastmcp_protocol::CoreResult::Legacy(result) => Ok(result),
                    fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                        format!("Legacy catalog received a non-legacy {method} result"),
                    )),
                })
                .collect::<McpResult<Vec<_>>>()?;
            Ok(Self {
                method,
                pages,
                item_count,
            })
        }

        /// Returns the catalog method used for every page.
        #[must_use]
        pub const fn method(&self) -> &'static str {
            self.method
        }

        /// Borrows the exact-2024 typed pages in traversal order.
        #[must_use]
        pub fn pages(&self) -> &[LegacyCoreResult] {
            &self.pages
        }

        /// Consumes the collection without flattening its pages.
        #[must_use]
        pub fn into_pages(self) -> Vec<LegacyCoreResult> {
            self.pages
        }

        /// Returns the number of catalog entries across all pages.
        #[must_use]
        pub const fn item_count(&self) -> usize {
            self.item_count
        }
    }

    /// A sealed exact-2024 stdio client.
    ///
    /// The root client now defaults to bounded `Auto` selection. This wrapper
    /// keeps both construction and callable operations in the exact legacy
    /// vocabulary, so a facade-only consumer cannot reach final methods by
    /// dereferencing an otherwise legacy-selected connection.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::{JsonValue, legacy_2024};
    ///
    /// fn cannot_call_final(client: &mut legacy_2024::Client) {
    ///     let _ = client.call_tool_final("tool", JsonValue::Null);
    /// }
    /// ```
    pub struct Client {
        inner: fastmcp_client::Client,
    }

    impl Client {
        fn from_inner(inner: fastmcp_client::Client) -> Self {
            Self { inner }
        }

        /// Opens one exact MCP 2024-11-05 stdio client with `cx`.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::legacy_2024;
        ///
        /// let _client = legacy_2024::Client::stdio("server", &[]);
        /// ```
        pub fn stdio_with_cx(cx: Cx, command: &str, args: &[&str]) -> McpResult<Self> {
            fastmcp_client::Client::stdio_with_protocol_plan_with_cx(
                cx,
                command,
                args,
                fastmcp_client::ClientProtocolPlan::stdio(
                    fastmcp_protocol::protocol_policy::ProtocolPolicy::LegacyOnly,
                ),
            )
            .map(Self::from_inner)
        }

        /// Creates a builder whose transport plan is sealed to exact legacy.
        #[must_use]
        pub fn builder() -> ClientBuilder {
            ClientBuilder::new()
        }

        /// Ensures the exact legacy initialization lifecycle has completed.
        pub fn ensure_initialized(&mut self) -> McpResult<()> {
            self.inner.ensure_initialized()
        }

        /// Completes deferred exact-2024 initialization on the caller's Unix
        /// runtime, including the required initialized notification.
        ///
        /// Dropping the future retains the published handshake and its original
        /// deadline. Caller cancellation before publication leaves the
        /// connection untouched; cancellation after publication terminates it.
        /// Pipe writes and subprocess operations remain bounded and synchronous.
        #[cfg(unix)]
        pub async fn ensure_initialized_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.ensure_initialized_with_cx(cx).await
        }

        /// Returns whether the exact legacy initialization lifecycle completed.
        #[must_use]
        pub fn is_initialized(&self) -> bool {
            self.inner.is_initialized()
        }

        /// Returns the negotiated exact MCP 2024-11-05 version.
        #[must_use]
        pub fn protocol_version(&self) -> &str {
            self.inner.protocol_version()
        }

        /// Returns the initialized server identity.
        ///
        /// This wrapper is reachable only for an exact 2024-11-05 connection,
        /// whose `initialize` result requires `serverInfo`, so the identity is
        /// always present here even though the modern surface makes it
        /// optional.
        #[must_use]
        pub fn server_info(&self) -> &ServerInfo {
            self.inner
                .server_info()
                .expect("exact 2024-11-05 initialize requires serverInfo")
        }

        /// Returns the initialized exact-2024 server capabilities.
        #[must_use]
        pub fn server_capabilities(&self) -> &ServerCapabilities {
            self.inner.server_capabilities()
        }

        /// Returns the exact-2024 initialize instructions, if the peer advertised them.
        #[must_use]
        pub fn instructions(&self) -> Option<&str> {
            self.inner.instructions()
        }

        /// Completes deferred initialization on the caller's Unix runtime and
        /// returns the admitted exact-2024 peer's instructions, when present.
        ///
        /// Cancellation and dropped-future behavior match
        /// [Self::ensure_initialized_with_cx]; this never selects a modern era.
        #[cfg(unix)]
        pub async fn instructions_with_cx(&mut self, cx: &Cx) -> McpResult<Option<&str>> {
            self.ensure_initialized_with_cx(cx).await?;
            Ok(self.inner.instructions())
        }

        /// Sends `notifications/roots/list_changed` on this exact-2024 stdio
        /// connection.
        ///
        /// This requires the client to have advertised `roots.listChanged`
        /// during initialization. The sealed facade intentionally offers no
        /// modern equivalent.
        pub fn roots_list_changed(&mut self) -> McpResult<()> {
            self.inner.roots_list_changed()
        }

        /// Direction-checks one exact legacy server notification supplied by
        /// a caller-owned ingress adapter.
        ///
        /// This is useful for stdio integrations that retain server
        /// notifications alongside ordinary request dispatch while preserving
        /// the facade's exact typed notification vocabulary.
        pub fn decode_server_notification(
            notification: &JsonRpcRequest,
        ) -> McpResult<ServerNotification> {
            ServerNotification::decode(notification)
        }

        /// Installs exact-2024 reverse request handlers.
        pub fn set_reverse_request_handlers(
            &mut self,
            handlers: LegacyReverseRequestHandlers,
        ) -> McpResult<()> {
            self.inner.set_reverse_request_handlers(handlers)
        }

        /// Sends the exact-2024 `ping` request.
        pub fn ping(&mut self) -> McpResult<()> {
            self.inner.ping()
        }

        /// Sends exact-2024 `ping` under a request-local cancellation domain.
        ///
        /// A cancellation observed before send makes no transport contact.
        pub fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()> {
            self.inner.ping_with_cancellation(cx, cancellation)
        }

        /// Pings the exact-2024 peer while yielding the caller's Unix runtime.
        ///
        /// The acknowledgement is decoded as an exact legacy result. Caller
        /// cancellation and dropped-future ownership match [Self::call_tool_with_cx].
        /// A cancellation observed before publication consumes no request ID
        /// and sends no application frame.
        #[cfg(unix)]
        pub async fn ping_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx(cx, LegacyCoreRequest::Ping)
                .await?
            {
                LegacyCoreResult::Ping(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected ping result",
                )),
            }
        }

        /// Lists one exact-2024 tools page on the caller's Unix runtime.
        ///
        /// The caller supplies the opaque cursor and tag filters. No cursor is
        /// followed and legacy pages remain uncached. Request-local cancellation
        /// and dropping a published future retire only this request; queued
        /// cancellation is serviced on the next client drive, send, or close.
        /// Deferred initialization retains its connection-level cancellation
        /// rules. Pipe writes remain bounded synchronous operations.
        #[cfg(unix)]
        pub async fn list_tools_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListToolsParams,
        ) -> McpResult<ListToolsResult> {
            match self
                .inner
                .list_tools_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy tools/list result",
                )),
            }
        }

        /// Lists one exact-2024 resource page with the cooperative execution
        /// and cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_resources_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourcesParams,
        ) -> McpResult<ListResourcesResult> {
            match self
                .inner
                .list_resources_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/list result",
                )),
            }
        }

        /// Lists one exact-2024 resource-template page with the cooperative
        /// execution and cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_resource_templates_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourceTemplatesParams,
        ) -> McpResult<ListResourceTemplatesResult> {
            match self
                .inner
                .list_resource_templates_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourceTemplatesList(
                    result,
                )) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/templates/list result",
                )),
            }
        }

        /// Lists one exact-2024 prompt page with the cooperative execution
        /// and cancellation behavior of [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_prompts_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListPromptsParams,
        ) -> McpResult<ListPromptsResult> {
            match self
                .inner
                .list_prompts_with_cx(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy prompts/list result",
                )),
            }
        }

        /// Collects every exact-2024 tools page on the caller's Unix runtime.
        ///
        /// One absolute budget covers deferred initialization and all pages.
        /// Page, entry, byte, and cursor limits are cumulative. Opaque cursors,
        /// including empty and repeated values, are passed back unchanged under
        /// those bounds. An initial cursor is rejected. Failure returns no
        /// partial catalog; cancellation and future-drop behavior match
        /// [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_tools_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListToolsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_tools_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects resource pages with the bounds and cancellation behavior
        /// of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_resources_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourcesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_resources_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects resource-template pages with the bounds and cancellation
        /// behavior of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_resource_templates_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourceTemplatesParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_resource_templates_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Collects prompt pages with the bounds and cancellation behavior
        /// of [Self::list_all_tools_with_cx].
        #[cfg(unix)]
        pub async fn list_all_prompts_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListPromptsParams,
        ) -> McpResult<CollectedCatalog> {
            CollectedCatalog::from_inner(
                self.inner
                    .list_all_prompts_with_cx(cx, cancellation, params)
                    .await?,
            )
        }

        /// Reads one resource while yielding the caller's Unix runtime.
        ///
        /// Returns the exact legacy result, including its represented metadata
        /// and open content members. Request-local cancellation, deferred
        /// initialization, and future-drop behavior match [Self::list_tools_with_cx].
        #[cfg(unix)]
        pub async fn read_resource_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<ReadResourceResult> {
            match self
                .inner
                .request_core_with_cx(cx, cancellation, "resources/read", json!({"uri": uri}))
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Gets one prompt with the exact result and cooperative execution
        /// behavior of [Self::read_resource_with_cx].
        #[cfg(unix)]
        pub async fn get_prompt_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<GetPromptResult> {
            match self
                .inner
                .request_core_with_cx(
                    cx,
                    cancellation,
                    "prompts/get",
                    json!({"name": name, "arguments": arguments}),
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Completes one exact-2024 argument while yielding the caller's Unix
        /// runtime. Legacy request metadata is preserved without adding modern
        /// completion context or protocol metadata.
        #[cfg(unix)]
        pub async fn complete_with_cx(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: LegacyCompletionParams,
        ) -> McpResult<LegacyCompletionResult> {
            let parameters = serde_json::to_value(params).map_err(|_| {
                McpError::invalid_params("Legacy completion parameters could not be encoded")
            })?;
            match self
                .inner
                .request_core_with_cx(cx, cancellation, "completion/complete", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy completion/complete result",
                )),
            }
        }

        /// Sets the exact-2024 peer's logging level on the caller's Unix runtime.
        ///
        /// The peer's acknowledgement is decoded as an exact legacy result.
        /// Caller cancellation and dropped-future ownership match
        /// [Self::call_tool_with_cx]; no modern logging metadata is introduced.
        #[cfg(unix)]
        pub async fn set_log_level_with_cx(&mut self, cx: &Cx, level: LogLevel) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx(
                    cx,
                    LegacyCoreRequest::SetLogLevel(SetLogLevelParams { level }),
                )
                .await?
            {
                LegacyCoreResult::SetLogLevel(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected logging/setLevel result",
                )),
            }
        }

        /// Starts an exact-2024 resource subscription while yielding the caller's
        /// Unix runtime. Read retained updates with [Self::take_server_notifications].
        #[cfg(unix)]
        pub async fn subscribe_resource_with_cx(&mut self, cx: &Cx, uri: &str) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx(
                    cx,
                    LegacyCoreRequest::ResourcesSubscribe(SubscribeResourceParams {
                        uri: uri.to_owned(),
                    }),
                )
                .await?
            {
                LegacyCoreResult::ResourcesSubscribe(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected resources/subscribe result",
                )),
            }
        }

        /// Ends an exact-2024 resource subscription with the cooperative
        /// execution and ownership behavior of [Self::subscribe_resource_with_cx].
        #[cfg(unix)]
        pub async fn unsubscribe_resource_with_cx(&mut self, cx: &Cx, uri: &str) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx(
                    cx,
                    LegacyCoreRequest::ResourcesUnsubscribe(UnsubscribeResourceParams {
                        uri: uri.to_owned(),
                    }),
                )
                .await?
            {
                LegacyCoreResult::ResourcesUnsubscribe(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected resources/unsubscribe result",
                )),
            }
        }

        /// Lists exact-2024 tools.
        pub fn list_tools(&mut self) -> McpResult<Vec<Tool>> {
            self.inner.list_tools()
        }

        /// Follows exact-2024 tools/list cursors with include/exclude tag filters.
        pub fn list_tools_with_params(&mut self, params: ListToolsParams) -> McpResult<Vec<Tool>> {
            self.inner.list_tools_with_params(params)
        }

        /// Lists one exact-2024 tools page without following the peer cursor.
        pub fn list_tools_page(
            &mut self,
            cursor: Option<&str>,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Tool>> {
            self.inner.list_tools_page(cursor, limits)
        }

        /// Lists one exact-2024 tools page with include/exclude tag filters.
        pub fn list_tools_page_with_params(
            &mut self,
            params: ListToolsParams,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Tool>> {
            self.inner.list_tools_page_with_params(params, limits)
        }

        /// Lists one exact-2024 tools page under a request-local cancellation domain.
        pub fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListToolsResult> {
            self.list_tools_with_params_and_cancellation(
                cx,
                cancellation,
                ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListToolsParams::default()
                },
            )
        }

        /// Lists one tag-filtered exact-2024 tools page under a request-local
        /// cancellation domain.
        pub fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListToolsParams,
        ) -> McpResult<ListToolsResult> {
            match self
                .inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy tools/list result",
                )),
            }
        }

        /// Lists one exact-2024 resources page without following the peer cursor.
        pub fn list_resources_page(
            &mut self,
            cursor: Option<&str>,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Resource>> {
            self.inner.list_resources_page(cursor, limits)
        }

        /// Lists one exact-2024 resources page with include/exclude tag filters.
        pub fn list_resources_page_with_params(
            &mut self,
            params: ListResourcesParams,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Resource>> {
            self.inner.list_resources_page_with_params(params, limits)
        }

        /// Lists one exact-2024 resources page under a request-local cancellation domain.
        pub fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListResourcesResult> {
            self.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListResourcesParams::default()
                },
            )
        }

        /// Lists one tag-filtered exact-2024 resources page under a
        /// request-local cancellation domain.
        pub fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourcesParams,
        ) -> McpResult<ListResourcesResult> {
            match self.inner.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                params,
            )? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/list result",
                )),
            }
        }

        /// Calls one exact-2024 tool without final-result projection.
        pub fn call_tool(&mut self, name: &str, arguments: JsonValue) -> McpResult<CallToolResult> {
            self.inner.call_tool_legacy(name, arguments)
        }

        /// Calls one exact-2024 tool under a request-local cancellation domain.
        ///
        /// A cancellation observed before send makes no transport contact.
        pub fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CallToolResult> {
            match self
                .inner
                .call_tool_with_cancellation(cx, cancellation, name, arguments)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsCall(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy tools/call result",
                )),
            }
        }

        /// Calls one exact-2024 tool and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        ///
        /// Drain those frames with [`Self::take_server_notifications`].
        pub fn call_tool_with_progress_marker(
            &mut self,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> McpResult<CallToolResult> {
            match self
                .inner
                .call_tool_with_progress_marker(name, arguments, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsCall(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy tools/call result",
                )),
            }
        }

        /// Calls one exact-2024 tool while cooperatively driving stdio on a
        /// caller-owned asupersync context.
        ///
        /// This Unix-only surface is the single-worker-safe counterpart to
        /// [`Self::call_tool`]. It retains the facade's sealed legacy request
        /// and result types while allowing server-initiated sampling or roots
        /// callbacks to run on `RuntimeBuilder::current_thread()`.
        #[cfg(unix)]
        pub async fn call_tool_with_cx(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CallToolResult> {
            let request = LegacyCoreRequest::ToolsCall(CallToolParams {
                name: name.to_owned(),
                arguments: Some(arguments),
                meta: None,
            });
            match self.inner.request_legacy_core_with_cx(cx, request).await? {
                LegacyCoreResult::ToolsCall(result) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected tools/call result",
                )),
            }
        }

        /// Lists exact-2024 resources.
        pub fn list_resources(&mut self) -> McpResult<Vec<Resource>> {
            self.inner.list_resources()
        }

        /// Follows exact-2024 resources/list cursors with include/exclude tag filters.
        pub fn list_resources_with_params(
            &mut self,
            params: ListResourcesParams,
        ) -> McpResult<Vec<Resource>> {
            self.inner.list_resources_with_params(params)
        }

        /// Lists exact-2024 resource templates.
        pub fn list_resource_templates(&mut self) -> McpResult<Vec<ResourceTemplate>> {
            self.inner.list_resource_templates()
        }

        /// Follows exact-2024 resources/templates/list cursors with include/exclude tag filters.
        pub fn list_resource_templates_with_params(
            &mut self,
            params: ListResourceTemplatesParams,
        ) -> McpResult<Vec<ResourceTemplate>> {
            self.inner.list_resource_templates_with_params(params)
        }

        /// Lists one exact-2024 resource-templates page without following the peer cursor.
        pub fn list_resource_templates_page(
            &mut self,
            cursor: Option<&str>,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<ResourceTemplate>> {
            self.inner.list_resource_templates_page(cursor, limits)
        }

        /// Lists one exact-2024 resource-templates page with include/exclude tag filters.
        pub fn list_resource_templates_page_with_params(
            &mut self,
            params: ListResourceTemplatesParams,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<ResourceTemplate>> {
            self.inner
                .list_resource_templates_page_with_params(params, limits)
        }

        /// Lists one exact-2024 resource-templates page under a request-local
        /// cancellation domain.
        pub fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListResourceTemplatesResult> {
            self.list_resource_templates_with_params_and_cancellation(
                cx,
                cancellation,
                ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListResourceTemplatesParams::default()
                },
            )
        }

        /// Lists one tag-filtered exact-2024 resource-templates page under a
        /// request-local cancellation domain.
        pub fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourceTemplatesParams,
        ) -> McpResult<ListResourceTemplatesResult> {
            match self
                .inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourceTemplatesList(
                    result,
                )) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/templates/list result",
                )),
            }
        }

        /// Reads one exact-2024 resource.
        pub fn read_resource(&mut self, uri: &str) -> McpResult<ReadResourceResult> {
            self.inner.read_resource_legacy(uri)
        }

        /// Reads one exact-2024 resource under a request-local cancellation domain.
        pub fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<ReadResourceResult> {
            match self
                .inner
                .read_resource_with_cancellation(cx, cancellation, uri)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Reads one exact-2024 resource and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        pub fn read_resource_with_progress_marker(
            &mut self,
            uri: &str,
            progress_marker: ProgressMarker,
        ) -> McpResult<ReadResourceResult> {
            match self
                .inner
                .read_resource_with_progress_marker(uri, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Starts an exact-2024 resource subscription.
        pub fn subscribe_resource(&mut self, uri: &str) -> McpResult<()> {
            self.inner.subscribe_resource_legacy(uri)
        }

        /// Ends an exact-2024 resource subscription.
        pub fn unsubscribe_resource(&mut self, uri: &str) -> McpResult<()> {
            self.inner.unsubscribe_resource_legacy(uri)
        }

        /// Lists exact-2024 prompts.
        pub fn list_prompts(&mut self) -> McpResult<Vec<Prompt>> {
            self.inner.list_prompts()
        }

        /// Follows exact-2024 prompts/list cursors with include/exclude tag filters.
        pub fn list_prompts_with_params(
            &mut self,
            params: ListPromptsParams,
        ) -> McpResult<Vec<Prompt>> {
            self.inner.list_prompts_with_params(params)
        }

        /// Lists one exact-2024 prompts page without following the peer cursor.
        pub fn list_prompts_page(
            &mut self,
            cursor: Option<&str>,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Prompt>> {
            self.inner.list_prompts_page(cursor, limits)
        }

        /// Lists one exact-2024 prompts page with include/exclude tag filters.
        pub fn list_prompts_page_with_params(
            &mut self,
            params: ListPromptsParams,
            limits: crate::ListPageLimits,
        ) -> McpResult<crate::BoundedListPage<Prompt>> {
            self.inner.list_prompts_page_with_params(params, limits)
        }

        /// Lists one exact-2024 prompts page under a request-local cancellation domain.
        pub fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListPromptsResult> {
            self.list_prompts_with_params_and_cancellation(
                cx,
                cancellation,
                ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListPromptsParams::default()
                },
            )
        }

        /// Lists one tag-filtered exact-2024 prompts page under a request-local
        /// cancellation domain.
        pub fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListPromptsParams,
        ) -> McpResult<ListPromptsResult> {
            match self
                .inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy prompts/list result",
                )),
            }
        }

        /// Gets one exact-2024 prompt.
        pub fn get_prompt(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<GetPromptResult> {
            self.inner.get_prompt_legacy(name, arguments)
        }

        /// Gets one exact-2024 prompt under a request-local cancellation domain.
        pub fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<GetPromptResult> {
            match self
                .inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Gets one exact-2024 prompt and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        pub fn get_prompt_with_progress_marker(
            &mut self,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: ProgressMarker,
        ) -> McpResult<GetPromptResult> {
            match self
                .inner
                .get_prompt_with_progress_marker(name, arguments, progress_marker)?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument.
        pub fn complete(
            &mut self,
            params: LegacyCompletionParams,
        ) -> McpResult<LegacyCompletionResult> {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            let result = self.inner.complete(fastmcp_client::CompletionParams {
                reference,
                argument: fastmcp_client::CompletionArgument {
                    name: params.argument.name,
                    value: params.argument.value,
                },
                context: None,
            })?;
            match result {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected completion result",
                )),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument and
        /// admits request-scoped `notifications/progress` for the supplied marker.
        ///
        /// Drain those frames with [`Self::take_server_notifications`].
        pub fn complete_with_progress_marker(
            &mut self,
            params: LegacyCompletionParams,
            progress_marker: ProgressMarker,
        ) -> McpResult<LegacyCompletionResult> {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            let result = self.inner.complete_with_progress_marker(
                fastmcp_client::CompletionParams {
                    reference,
                    argument: fastmcp_client::CompletionArgument {
                        name: params.argument.name,
                        value: params.argument.value,
                    },
                    context: None,
                },
                progress_marker,
            )?;
            match result {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected completion result",
                )),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument under
        /// a request-local cancellation domain.
        pub fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: LegacyCompletionParams,
        ) -> McpResult<LegacyCompletionResult> {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            let result = self.inner.complete_with_cancellation(
                cx,
                cancellation,
                fastmcp_client::CompletionParams {
                    reference,
                    argument: fastmcp_client::CompletionArgument {
                        name: params.argument.name,
                        value: params.argument.value,
                    },
                    context: None,
                },
                |_| {},
            )?;
            match result {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected completion result",
                )),
            }
        }

        /// Sends the exact-2024 cancellation notification for one live request.
        pub fn cancel_request(
            &mut self,
            request_id: RequestId,
            reason: Option<String>,
        ) -> McpResult<()> {
            self.inner.cancel_request(request_id, reason)
        }

        /// Sends exact-2024 `logging/setLevel`.
        pub fn set_log_level(&mut self, level: LogLevel) -> McpResult<()> {
            self.inner.set_log_level(level)
        }

        /// Pops one exact-2024 server notification retained by the stdio receive pump.
        #[must_use]
        pub fn take_notification(&mut self) -> Option<JsonRpcRequest> {
            self.inner.take_legacy_notification()
        }

        /// Pops and direction-checks one typed exact-2024 server notification.
        pub fn take_server_notification(&mut self) -> McpResult<Option<ServerNotification>> {
            self.inner
                .take_legacy_notification()
                .map(|notification| ServerNotification::decode(&notification))
                .transpose()
        }

        /// Drains and direction-checks exact-2024 server notifications retained
        /// by the stdio receive pump.
        pub fn take_server_notifications(&mut self) -> McpResult<Vec<ServerNotification>> {
            self.inner
                .take_legacy_notifications()
                .into_iter()
                .map(|notification| ServerNotification::decode(&notification))
                .collect()
        }

        /// Closes the exact legacy client and its owned subprocess resources.
        pub fn close(&mut self) -> McpResult<()> {
            self.inner.close()
        }

        /// Closes the exact legacy client while yielding during bounded
        /// subprocess and callback cleanup on the caller's runtime.
        /// Caller cancellation does not abandon owned subprocess resources.
        pub async fn close_with_cx(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.close_with_cx(cx).await
        }
    }

    #[cfg(unix)]
    impl Client {
        /// Checks exact-2024 peer liveness with an explicit cancellation token.
        ///
        /// Cancellation before publication sends no request. Once published,
        /// cancellation retires only this execution; the retained connection
        /// and unrelated requests remain usable after initialization.
        pub async fn ping_with_cx_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx_and_cancellation(
                    cx,
                    cancellation,
                    LegacyCoreRequest::Ping,
                )
                .await?
            {
                LegacyCoreResult::Ping(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected ping result",
                )),
            }
        }

        /// Calls one exact-2024 tool with a retained cancellation token.
        ///
        /// Response waits yield the caller's runtime. The original caller and
        /// token keep ownership while the future is parked or another request
        /// drives the shared connection. Tool-level errors remain typed results.
        pub async fn call_tool_with_cx_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CallToolResult> {
            match self
                .inner
                .request_legacy_core_with_cx_and_cancellation(
                    cx,
                    cancellation,
                    LegacyCoreRequest::ToolsCall(CallToolParams {
                        name: name.to_owned(),
                        arguments: Some(arguments),
                        meta: None,
                    }),
                )
                .await?
            {
                LegacyCoreResult::ToolsCall(result) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected tools/call result",
                )),
            }
        }

        /// Starts a resource subscription with explicit request cancellation.
        ///
        /// The URI is passed unchanged and the peer must return an exact empty
        /// acknowledgement. Updates received before that acknowledgement remain
        /// available through [Self::take_server_notifications].
        pub async fn subscribe_resource_with_cx_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx_and_cancellation(
                    cx,
                    cancellation,
                    LegacyCoreRequest::ResourcesSubscribe(SubscribeResourceParams {
                        uri: uri.to_owned(),
                    }),
                )
                .await?
            {
                LegacyCoreResult::ResourcesSubscribe(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected resources/subscribe result",
                )),
            }
        }

        /// Ends a resource subscription with explicit request cancellation.
        /// Cancellation before publication sends no unsubscribe request.
        pub async fn unsubscribe_resource_with_cx_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx_and_cancellation(
                    cx,
                    cancellation,
                    LegacyCoreRequest::ResourcesUnsubscribe(UnsubscribeResourceParams {
                        uri: uri.to_owned(),
                    }),
                )
                .await?
            {
                LegacyCoreResult::ResourcesUnsubscribe(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected resources/unsubscribe result",
                )),
            }
        }

        /// Sets the exact-2024 logging level with explicit request cancellation.
        ///
        /// This sends legacy logging/setLevel and requires an exact empty
        /// acknowledgement. Retained log notifications preserve their data.
        pub async fn set_log_level_with_cx_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            level: LogLevel,
        ) -> McpResult<()> {
            match self
                .inner
                .request_legacy_core_with_cx_and_cancellation(
                    cx,
                    cancellation,
                    LegacyCoreRequest::SetLogLevel(SetLogLevelParams { level }),
                )
                .await?
            {
                LegacyCoreResult::SetLogLevel(_) => Ok(()),
                _ => Err(McpError::internal_error(
                    "LegacyOnly facade received an unexpected logging/setLevel result",
                )),
            }
        }
    }

    /// A builder sealed to exact MCP 2024-11-05.
    ///
    /// This wrapper intentionally has no raw protocol-plan surface: callers
    /// that need modern or Auto negotiation must select the root, `modern`,
    /// or `auto` namespace explicitly.
    ///
    /// ```
    /// use fastmcp_rust::legacy_2024;
    ///
    /// let builder = legacy_2024::ClientBuilder::new();
    /// assert_eq!(
    ///     builder.protocol_policy(),
    ///     legacy_2024::ProtocolPolicy::LegacyOnly,
    /// );
    /// ```
    ///
    /// ```compile_fail
    /// use fastmcp_rust::legacy_2024;
    ///
    /// let _ = legacy_2024::ProtocolPolicy::ModernOnly;
    /// ```
    ///
    /// ```compile_fail
    /// use fastmcp_rust::{legacy_2024, ProtocolPolicy};
    ///
    /// let _ = legacy_2024::ClientProtocolPlan::stdio(ProtocolPolicy::ModernOnly);
    /// ```
    ///
    /// ```compile_fail
    /// use fastmcp_rust::legacy_2024;
    ///
    /// let _ = legacy_2024::ProtocolEra::Modern2026;
    /// ```
    #[derive(Clone)]
    pub struct ClientBuilder {
        inner: fastmcp_client::ClientBuilder,
    }

    impl Default for ClientBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ClientBuilder {
        fn from_inner(inner: fastmcp_client::ClientBuilder) -> Self {
            Self { inner }
        }

        /// Creates an exact-2024 stdio builder.
        #[must_use]
        pub fn new() -> Self {
            Self::from_inner(fastmcp_client::ClientBuilder::new().protocol_plan(
                fastmcp_client::ClientProtocolPlan::stdio(
                    fastmcp_protocol::protocol_policy::ProtocolPolicy::LegacyOnly,
                ),
            ))
        }

        /// Sets the legacy client identity.
        #[must_use]
        pub fn client_info(self, name: impl Into<String>, version: impl Into<String>) -> Self {
            Self::from_inner(self.inner.client_info(name, version))
        }

        /// Sets the ordinary-request timeout policy.
        #[must_use]
        pub fn request_timeout_policy(self, policy: RequestTimeoutPolicy) -> Self {
            Self::from_inner(self.inner.request_timeout_policy(policy))
        }

        /// Sets the bounded connection retry count.
        #[must_use]
        pub fn max_retries(self, retries: u32) -> Self {
            Self::from_inner(self.inner.max_retries(retries))
        }

        /// Sets the retry delay in milliseconds.
        #[must_use]
        pub fn retry_delay_ms(self, delay: u64) -> Self {
            Self::from_inner(self.inner.retry_delay_ms(delay))
        }

        /// Sets a validated bounded connection retry policy.
        pub fn connection_retry_policy(
            self,
            max_attempts: u32,
            retry_delay: std::time::Duration,
            total_elapsed: std::time::Duration,
        ) -> McpResult<Self> {
            self.inner
                .connection_retry_policy(max_attempts, retry_delay, total_elapsed)
                .map(Self::from_inner)
        }

        /// Preserves a trusted application's retry count and millisecond delay.
        #[must_use]
        pub fn application_retry_config(self, max_retries: u32, retry_delay_ms: u64) -> Self {
            Self::from_inner(
                self.inner
                    .application_retry_config(max_retries, retry_delay_ms),
            )
        }

        /// Sets the subprocess working directory.
        #[must_use]
        pub fn working_dir(self, path: impl Into<std::path::PathBuf>) -> Self {
            Self::from_inner(self.inner.working_dir(path))
        }

        /// Adds a subprocess environment variable.
        #[must_use]
        pub fn env(self, key: impl Into<String>, value: impl Into<String>) -> Self {
            Self::from_inner(self.inner.env(key, value))
        }

        /// Adds several subprocess environment variables.
        #[must_use]
        pub fn envs<I, K, V>(self, vars: I) -> Self
        where
            I: IntoIterator<Item = (K, V)>,
            K: Into<String>,
            V: Into<String>,
        {
            Self::from_inner(self.inner.envs(vars))
        }

        /// Selects whether the subprocess inherits the parent environment.
        #[must_use]
        pub fn inherit_env(self, inherit: bool) -> Self {
            Self::from_inner(self.inner.inherit_env(inherit))
        }

        /// Sets exact-2024 initialization capabilities.
        #[must_use]
        pub fn capabilities(self, capabilities: ClientCapabilities) -> Self {
            Self::from_inner(self.inner.capabilities(capabilities))
        }

        /// Sets exact-2024 reverse request handlers.
        #[must_use]
        pub fn reverse_request_handlers(self, handlers: LegacyReverseRequestHandlers) -> Self {
            Self::from_inner(self.inner.reverse_request_handlers(handlers))
        }

        /// Advertises exact-2024 sampling+roots and forwards reverse RPCs onto
        /// the inbound as_proxy request context.
        #[must_use]
        pub fn forward_inbound_legacy_reverse(self) -> Self {
            Self::from_inner(self.inner.forward_inbound_legacy_reverse())
        }

        /// Defers exact legacy initialization until the first request.
        #[must_use]
        pub fn auto_initialize(self, enabled: bool) -> Self {
            Self::from_inner(self.inner.auto_initialize(enabled))
        }

        /// Selects private process-group ownership for the legacy child.
        #[must_use]
        pub fn owned_process_group(self, enabled: bool) -> Self {
            Self::from_inner(self.inner.owned_process_group(enabled))
        }

        /// Returns the sole policy admitted by this builder.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::LegacyOnly
        }

        /// Connects the sealed exact-2024 stdio plan with `cx`.
        ///
        /// The returned facade client has already completed an immutable
        /// legacy selection; no Auto negotiation occurs in this entry point.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::legacy_2024;
        ///
        /// let _client = legacy_2024::ClientBuilder::new().connect_stdio("server", &[]);
        /// ```
        pub async fn connect_stdio_with_cx(
            self,
            cx: &Cx,
            command: &str,
            args: &[&str],
        ) -> McpResult<Client> {
            self.inner
                .connect_stdio_with_cx(cx, command, args)
                .await
                .map(Client::from_inner)
        }

        /// Negotiates an owned native async WebSocket transport under the
        /// fixed MCP 2024-11-05 policy.
        #[cfg(feature = "websocket-experimental")]
        pub async fn connect_websocket_with_cx<IO>(
            self,
            cx: &Cx,
            transport: fastmcp_transport::websocket::AsyncWsClientTransport<IO>,
        ) -> McpResult<WebSocketClient<IO>>
        where
            IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
        {
            self.inner
                .connect_websocket_with_cx(cx, transport)
                .await
                .map(WebSocketClient::from_inner)
        }

        /// Connects and initializes the sealed exact-2024 HTTP+SSE plan with `cx`.
        ///
        /// ```compile_fail
        /// use fastmcp_rust::legacy_2024;
        ///
        /// let _client = legacy_2024::ClientBuilder::new().connect_http();
        /// ```
        pub async fn connect_http_with_cx(self, cx: &Cx) -> Result<HttpClient, HttpClientError> {
            Box::pin(self.inner.connect_http_client_with_cx(cx))
                .await
                .map(HttpClient::from_inner)
        }

        /// Connects a ready exact-2024 HTTP client with `cx`.
        pub async fn connect_http_client_with_cx(
            self,
            cx: &Cx,
        ) -> Result<HttpClient, HttpClientError> {
            Box::pin(self.inner.connect_http_client_with_cx(cx))
                .await
                .map(HttpClient::from_inner)
        }
    }

    /// Exact-2024 WebSocket client constructed only by the pinned builder.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::legacy_2024;
    ///
    /// fn cannot_observe_mixed_session<IO>(client: &legacy_2024::WebSocketClient<IO>)
    /// where
    ///     IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    /// {
    ///     let _ = client.session();
    ///     let _ = client.selected_protocol_era();
    /// }
    /// ```
    #[cfg(feature = "websocket-experimental")]
    pub struct WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        inner: fastmcp_client::WebSocketClient<IO>,
    }

    #[cfg(feature = "websocket-experimental")]
    impl<IO> WebSocketClient<IO>
    where
        IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        fn from_inner(inner: fastmcp_client::WebSocketClient<IO>) -> Self {
            Self { inner }
        }

        /// Returns the only policy representable by this sealed socket.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::LegacyOnly
        }

        /// Returns the exact wire version admitted by this sealed socket.
        #[must_use]
        pub const fn protocol_version(&self) -> &'static str {
            LEGACY_PROTOCOL_VERSION
        }

        /// Returns the exact-2024 server capabilities admitted at initialize.
        #[must_use]
        pub fn server_capabilities(&self) -> &ServerCapabilities {
            self.inner.session().server_capabilities()
        }

        /// Returns the exact-2024 initialize instructions, if the peer advertised them.
        #[must_use]
        pub fn instructions(&self) -> Option<&str> {
            self.inner.session().instructions()
        }

        /// Whether the connection has entered terminal shutdown.
        #[must_use]
        pub const fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }

        /// Whether request, subscription, retirement, or callback ownership remains.
        #[must_use]
        pub fn has_pending_protocol_work(&self) -> bool {
            self.inner.has_pending_protocol_work()
        }

        /// Structurally closes the connection through the caller Cx.
        pub async fn close(&mut self, cx: &Cx) -> McpResult<()> {
            self.inner.close(cx).await
        }

        /// Sends one request admitted by the pinned exact-2024 era.
        pub async fn request_with_raw_result(
            &mut self,
            cx: &Cx,
            method: impl Into<String>,
            params: Option<serde_json::Value>,
        ) -> McpResult<crate::WebSocketResponse>
        where
            IO: Send + 'static,
        {
            self.inner.request_with_raw_result(cx, method, params).await
        }

        /// Completes one exact-2024 prompt or resource-template argument.
        ///
        /// The facade converts only the legacy parameter vocabulary and
        /// rejects any unexpected final result rather than leaking a mixed-era
        /// completion type.
        pub async fn complete(
            &mut self,
            cx: &Cx,
            params: LegacyCompletionParams,
        ) -> McpResult<LegacyCompletionResult>
        where
            IO: Send + 'static,
        {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            match self
                .inner
                .complete(
                    cx,
                    fastmcp_client::CompletionParams {
                        reference,
                        argument: fastmcp_client::CompletionArgument {
                            name: params.argument.name,
                            value: params.argument.value,
                        },
                        context: None,
                    },
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received an unexpected completion result",
                )),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument and
        /// admits request-scoped `notifications/progress` for the supplied marker.
        ///
        /// Drain those frames with [`Self::take_server_notifications`].
        pub async fn complete_with_progress_marker(
            &mut self,
            cx: &Cx,
            params: LegacyCompletionParams,
            progress_marker: ProgressMarker,
        ) -> McpResult<LegacyCompletionResult>
        where
            IO: Send + 'static,
        {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            match self
                .inner
                .complete_with_progress_marker(
                    cx,
                    fastmcp_client::CompletionParams {
                        reference,
                        argument: fastmcp_client::CompletionArgument {
                            name: params.argument.name,
                            value: params.argument.value,
                        },
                        context: None,
                    },
                    progress_marker,
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received an unexpected completion result",
                )),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument under
        /// a caller-owned cancellation domain.
        pub async fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: LegacyCompletionParams,
        ) -> McpResult<LegacyCompletionResult>
        where
            IO: Send + 'static,
        {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            match self
                .inner
                .complete_with_cancellation(
                    cx,
                    cancellation,
                    fastmcp_client::CompletionParams {
                        reference,
                        argument: fastmcp_client::CompletionArgument {
                            name: params.argument.name,
                            value: params.argument.value,
                        },
                        context: None,
                    },
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                fastmcp_protocol::CoreResult::Final(_) => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a final completion result",
                )),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received an unexpected completion result",
                )),
            }
        }

        /// Sends exact-2024 `ping` on this sealed WebSocket session.
        pub async fn ping(&mut self, cx: &Cx) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping(cx).await
        }

        /// Sends exact-2024 `ping` under a caller-owned cancellation domain.
        pub async fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.ping_with_cancellation(cx, cancellation).await
        }

        /// Lists exact-2024 tools through the pinned WebSocket session.
        pub async fn list_tools(&mut self, cx: &Cx) -> McpResult<Vec<Tool>>
        where
            IO: Send + 'static,
        {
            match self.inner.list_tools(cx, None).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsList(result)) => {
                    Ok(result.tools)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/list result",
                )),
            }
        }

        /// Lists one exact-2024 tools page under a caller-owned cancellation domain.
        pub async fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListToolsResult>
        where
            IO: Send + 'static,
        {
            self.list_tools_with_params_and_cancellation(
                cx,
                cancellation,
                ListToolsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListToolsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered exact-2024 tools page under a caller-owned
        /// cancellation domain.
        pub async fn list_tools_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListToolsParams,
        ) -> McpResult<ListToolsResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_tools_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/list result",
                )),
            }
        }

        /// Lists one exact-2024 tools page, including cursor identity.
        pub async fn list_tools_page(
            &mut self,
            cx: &Cx,
            params: ListToolsParams,
        ) -> McpResult<ListToolsResult>
        where
            IO: Send + 'static,
        {
            let parameters = serde_json::to_value(params).map_err(|error| {
                McpError::invalid_params(format!(
                    "LegacyOnly WebSocket tools/list parameters could not serialize: {error}"
                ))
            })?;
            match self
                .inner
                .list_catalog_page(cx, "tools/list", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/list result",
                )),
            }
        }

        /// Lists one exact-2024 resources page, including cursor identity.
        pub async fn list_resources_page(
            &mut self,
            cx: &Cx,
            params: ListResourcesParams,
        ) -> McpResult<ListResourcesResult>
        where
            IO: Send + 'static,
        {
            let parameters = serde_json::to_value(params).map_err(|error| {
                McpError::invalid_params(format!(
                    "LegacyOnly WebSocket resources/list parameters could not serialize: {error}"
                ))
            })?;
            match self
                .inner
                .list_catalog_page(cx, "resources/list", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/list result",
                )),
            }
        }

        /// Lists one exact-2024 prompts page, including cursor identity.
        pub async fn list_prompts_page(
            &mut self,
            cx: &Cx,
            params: ListPromptsParams,
        ) -> McpResult<ListPromptsResult>
        where
            IO: Send + 'static,
        {
            let parameters = serde_json::to_value(params).map_err(|error| {
                McpError::invalid_params(format!(
                    "LegacyOnly WebSocket prompts/list parameters could not serialize: {error}"
                ))
            })?;
            match self
                .inner
                .list_catalog_page(cx, "prompts/list", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/list result",
                )),
            }
        }

        /// Lists one exact-2024 resource-templates page, including cursor identity.
        pub async fn list_resource_templates_page(
            &mut self,
            cx: &Cx,
            params: ListResourceTemplatesParams,
        ) -> McpResult<ListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            let parameters = serde_json::to_value(params).map_err(|error| {
                McpError::invalid_params(format!(
                    "LegacyOnly WebSocket resources/templates/list parameters could not serialize: {error}"
                ))
            })?;
            match self
                .inner
                .list_catalog_page(cx, "resources/templates/list", parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourceTemplatesList(
                    result,
                )) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/templates/list result",
                )),
            }
        }

        /// Calls one exact-2024 tool through the pinned WebSocket session.
        pub async fn call_tool(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CallToolResult>
        where
            IO: Send + 'static,
        {
            match self.inner.call_tool(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsCall(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/call result",
                )),
            }
        }

        /// Calls one exact-2024 tool under a caller-owned cancellation domain.
        ///
        /// After send, requesting cancellation emits `notifications/cancelled`
        /// and retires the correlated response. Exact-2024 peers may suppress
        /// that request's terminal JSON-RPC result; this verb returns
        /// [`McpError::request_cancelled`] instead of waiting for it.
        pub async fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> McpResult<CallToolResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsCall(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/call result",
                )),
            }
        }

        /// Calls one exact-2024 tool and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        ///
        /// Drain those frames with [`Self::take_server_notifications`].
        pub async fn call_tool_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: JsonValue,
            progress_marker: ProgressMarker,
        ) -> McpResult<CallToolResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .call_tool_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ToolsCall(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy tools/call result",
                )),
            }
        }

        /// Lists exact-2024 resources through the pinned WebSocket session.
        pub async fn list_resources(&mut self, cx: &Cx) -> McpResult<Vec<Resource>>
        where
            IO: Send + 'static,
        {
            match self.inner.list_resources(cx, None).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesList(result)) => {
                    Ok(result.resources)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/list result",
                )),
            }
        }

        /// Lists one exact-2024 resources page under a caller-owned cancellation domain.
        pub async fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListResourcesResult>
        where
            IO: Send + 'static,
        {
            self.list_resources_with_params_and_cancellation(
                cx,
                cancellation,
                ListResourcesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListResourcesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered exact-2024 resources page under a
        /// caller-owned cancellation domain.
        pub async fn list_resources_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourcesParams,
        ) -> McpResult<ListResourcesResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_resources_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/list result",
                )),
            }
        }

        /// Lists exact-2024 resource templates through the pinned WebSocket session.
        pub async fn list_resource_templates(&mut self, cx: &Cx) -> McpResult<Vec<ResourceTemplate>>
        where
            IO: Send + 'static,
        {
            match self.inner.list_resource_templates(cx, None).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourceTemplatesList(
                    result,
                )) => Ok(result.resource_templates),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/templates/list result",
                )),
            }
        }

        /// Lists one exact-2024 resource-templates page under a caller-owned
        /// cancellation domain.
        pub async fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            self.list_resource_templates_with_params_and_cancellation(
                cx,
                cancellation,
                ListResourceTemplatesParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListResourceTemplatesParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered exact-2024 resource-templates page under a
        /// caller-owned cancellation domain.
        pub async fn list_resource_templates_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourceTemplatesParams,
        ) -> McpResult<ListResourceTemplatesResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_resource_templates_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourceTemplatesList(
                    result,
                )) => Ok(result),
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/templates/list result",
                )),
            }
        }

        /// Reads one exact-2024 resource through the pinned WebSocket session.
        pub async fn read_resource(&mut self, cx: &Cx, uri: &str) -> McpResult<ReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self.inner.read_resource(cx, uri).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Reads one exact-2024 resource under a caller-owned cancellation domain.
        pub async fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            uri: &str,
        ) -> McpResult<ReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_cancellation(cx, cancellation, uri)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Reads one exact-2024 resource and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        pub async fn read_resource_with_progress_marker(
            &mut self,
            cx: &Cx,
            uri: &str,
            progress_marker: ProgressMarker,
        ) -> McpResult<ReadResourceResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .read_resource_with_progress_marker(cx, uri, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::ResourcesRead(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy resources/read result",
                )),
            }
        }

        /// Lists exact-2024 prompts through the pinned WebSocket session.
        pub async fn list_prompts(&mut self, cx: &Cx) -> McpResult<Vec<Prompt>>
        where
            IO: Send + 'static,
        {
            match self.inner.list_prompts(cx, None).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsList(result)) => {
                    Ok(result.prompts)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/list result",
                )),
            }
        }

        /// Lists one exact-2024 prompts page under a caller-owned cancellation domain.
        pub async fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            cursor: Option<&str>,
        ) -> McpResult<ListPromptsResult>
        where
            IO: Send + 'static,
        {
            self.list_prompts_with_params_and_cancellation(
                cx,
                cancellation,
                ListPromptsParams {
                    cursor: cursor.map(ToOwned::to_owned),
                    ..ListPromptsParams::default()
                },
            )
            .await
        }

        /// Lists one tag-filtered exact-2024 prompts page under a caller-owned
        /// cancellation domain.
        pub async fn list_prompts_with_params_and_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListPromptsParams,
        ) -> McpResult<ListPromptsResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .list_prompts_with_params_and_cancellation(cx, cancellation, params)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsList(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/list result",
                )),
            }
        }

        /// Gets one exact-2024 prompt through the pinned WebSocket session.
        pub async fn get_prompt(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<GetPromptResult>
        where
            IO: Send + 'static,
        {
            match self.inner.get_prompt(cx, name, arguments).await? {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Gets one exact-2024 prompt under a caller-owned cancellation domain.
        pub async fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> McpResult<GetPromptResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_cancellation(cx, cancellation, name, arguments)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Gets one exact-2024 prompt and admits request-scoped
        /// `notifications/progress` for the supplied progress marker.
        pub async fn get_prompt_with_progress_marker(
            &mut self,
            cx: &Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
            progress_marker: ProgressMarker,
        ) -> McpResult<GetPromptResult>
        where
            IO: Send + 'static,
        {
            match self
                .inner
                .get_prompt_with_progress_marker(cx, name, arguments, progress_marker)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::PromptsGet(result)) => {
                    Ok(result)
                }
                _ => Err(McpError::internal_error(
                    "LegacyOnly WebSocket facade received a non-legacy prompts/get result",
                )),
            }
        }

        /// Sends exact-2024 `logging/setLevel` on this sealed WebSocket session.
        pub async fn set_log_level(&mut self, cx: &Cx, level: LogLevel) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.set_legacy_log_level(cx, level).await
        }

        /// Pops one exact-2024 server notification retained by this socket.
        #[must_use]
        pub fn take_notification(&mut self) -> Option<JsonRpcRequest> {
            self.inner.take_legacy_notification()
        }

        /// Receives one exact-2024 notification without sending an ordinary request.
        ///
        /// Returns `None` after a 20 ms idle receive turn. Cancellation or a
        /// dropped poll preserves the connection and any partial peer frame.
        /// Installed reverse handlers are driven by the same caller-owned turn;
        /// admitted reverse replies retain their separate bounded control write.
        pub async fn poll_server_notification(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> McpResult<Option<ServerNotification>>
        where
            IO: Send + 'static,
        {
            self.inner
                .poll_legacy_notification(cx, Some(cancellation))
                .await?
                .map(|notification| ServerNotification::decode(&notification))
                .transpose()
        }

        /// Pops and direction-checks one typed exact-2024 server notification.
        pub fn take_server_notification(&mut self) -> McpResult<Option<ServerNotification>> {
            self.inner
                .take_legacy_notification()
                .map(|notification| ServerNotification::decode(&notification))
                .transpose()
        }

        /// Drains and direction-checks exact-2024 server notifications retained
        /// by this socket.
        pub fn take_server_notifications(&mut self) -> McpResult<Vec<ServerNotification>> {
            self.inner
                .take_legacy_notifications()
                .into_iter()
                .map(|notification| ServerNotification::decode(&notification))
                .collect()
        }

        /// Starts one exact-2024 resource subscription on this socket.
        pub async fn subscribe_resource(&mut self, cx: &Cx, uri: &str) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.subscribe_resource(cx, uri).await
        }

        /// Ends one exact-2024 resource subscription on this socket.
        pub async fn unsubscribe_resource(&mut self, cx: &Cx, uri: &str) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.unsubscribe_resource(cx, uri).await
        }

        /// Sends `notifications/roots/list_changed` on this exact-2024 socket.
        ///
        /// This requires the client to have advertised `roots.listChanged`
        /// during initialization. The sealed facade intentionally offers no
        /// modern equivalent.
        pub async fn roots_list_changed(&mut self, cx: &Cx) -> McpResult<()>
        where
            IO: Send + 'static,
        {
            self.inner.roots_list_changed(cx).await
        }
    }

    /// A ready HTTP client produced only by a sealed exact-2024 plan.
    ///
    /// This wrapper intentionally withholds its mutable transport and generic
    /// request dispatcher. Its methods name only exact-2024 requests and
    /// reject an unexpected final result before it reaches the caller.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::legacy_2024;
    ///
    /// fn cannot_reach_transport(client: &mut legacy_2024::HttpClient) {
    ///     let _ = client.connection_mut();
    /// }
    /// ```
    pub struct HttpClient {
        inner: fastmcp_client::HttpClient,
    }

    impl HttpClient {
        fn from_inner(inner: fastmcp_client::HttpClient) -> Self {
            Self { inner }
        }

        fn unexpected_result(method: &'static str) -> HttpClientError {
            HttpClientError::CoreResult(McpError::internal_error(format!(
                "LegacyOnly facade received an unexpected result for {method}"
            )))
        }

        fn encode_params<T: serde::Serialize>(params: T) -> Result<JsonValue, HttpClientError> {
            serde_json::to_value(params).map_err(|error| {
                HttpClientError::CoreResult(McpError::invalid_params(format!(
                    "LegacyOnly facade could not encode legacy request parameters: {error}"
                )))
            })
        }

        async fn request_legacy_core(
            &mut self,
            cx: &Cx,
            method: &'static str,
            parameters: JsonValue,
        ) -> Result<LegacyCoreResult, HttpClientError> {
            match self
                .inner
                .request_final_core(cx, method, parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(result) => Ok(result),
                fastmcp_protocol::CoreResult::Final(_) => {
                    Err(HttpClientError::CoreResult(McpError::internal_error(
                        format!("LegacyOnly facade received a final result for {method}"),
                    )))
                }
            }
        }

        async fn request_legacy_core_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            method: &'static str,
            parameters: JsonValue,
        ) -> Result<LegacyCoreResult, HttpClientError> {
            match self
                .inner
                .request_final_core_with_cancellation(cx, cancellation, method, parameters)
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(result) => Ok(result),
                fastmcp_protocol::CoreResult::Final(_) => {
                    Err(HttpClientError::CoreResult(McpError::internal_error(
                        format!("LegacyOnly facade received a final result for {method}"),
                    )))
                }
            }
        }

        async fn request_legacy_empty(
            &mut self,
            cx: &Cx,
            method: &'static str,
            parameters: JsonValue,
        ) -> Result<(), HttpClientError> {
            let response = self.inner.request(cx, method, parameters).await?;
            let fastmcp_client::ClientHttpResponse::Legacy(JsonRpcMessage::Response(response)) =
                response
            else {
                return Err(Self::unexpected_result(method));
            };
            if let Some(error) = response.error {
                return Err(HttpClientError::CoreResult(McpError::invalid_request(
                    error.message,
                )));
            }
            let result = response
                .result
                .ok_or_else(|| Self::unexpected_result(method))?;
            serde_json::from_value::<LegacyEmptyResult>(result)
                .map(|_| ())
                .map_err(|_| Self::unexpected_result(method))
        }

        /// Returns the sole policy admitted by this HTTP client.
        #[must_use]
        pub const fn protocol_policy(&self) -> ProtocolPolicy {
            ProtocolPolicy::LegacyOnly
        }

        /// Returns the negotiated exact-2024 version after initialization.
        #[must_use]
        pub fn protocol_version(&self) -> Option<&str> {
            self.inner.connection().protocol_version()
        }

        /// Returns the exact legacy server identity admitted at initialization.
        ///
        /// This wrapper is reachable only for an exact 2024-11-05 connection,
        /// whose `initialize` result requires `serverInfo`, so the identity is
        /// always present here even though the modern surface makes it
        /// optional.
        #[must_use]
        pub fn server_info(&self) -> &ServerInfo {
            self.inner
                .server_info()
                .expect("exact 2024-11-05 initialize requires serverInfo")
        }

        /// Returns the exact-2024 initialize instructions, if the peer advertised them.
        #[must_use]
        pub fn instructions(&self) -> Option<&str> {
            self.inner.instructions()
        }

        /// Returns the exact-2024 server capabilities admitted at initialization.
        #[must_use]
        pub fn server_capabilities(&self) -> &ServerCapabilities {
            self.inner.legacy_server_capabilities().expect(
                "LegacyOnly facade only retains HTTP clients admitted by exact legacy initialization",
            )
        }

        /// Pops one exact-2024 server notification retained by the legacy SSE stream.
        pub fn take_notification(&mut self) -> Option<JsonRpcRequest> {
            self.inner.take_legacy_notification()
        }

        /// Pops and direction-checks one typed exact-2024 server notification
        /// retained by the legacy SSE stream.
        ///
        /// This preserves the sealed HTTP client's fixed legacy transport
        /// plan while avoiding a raw JSON-RPC envelope at the application
        /// boundary. Use [`Self::take_notification`] only when inspecting a
        /// malformed peer frame is specifically required.
        pub fn take_server_notification(&mut self) -> McpResult<Option<ServerNotification>> {
            self.inner
                .take_legacy_notification()
                .map(|notification| ServerNotification::decode(&notification))
                .transpose()
        }

        /// Sends the capability-gated exact-2024 roots-change notification.
        ///
        /// The caller must have advertised `roots.listChanged` during legacy
        /// initialization. The sealed client writes only this exact client
        /// notification; it exposes no generic notification escape hatch.
        pub async fn roots_list_changed(&mut self, cx: &Cx) -> Result<(), HttpClientError> {
            if self.inner.selected_protocol_era()
                != fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024
            {
                return Err(HttpClientError::CoreResult(McpError::method_not_found(
                    methods::NOTIFICATIONS_ROOTS_LIST_CHANGED,
                )));
            }
            if !self
                .inner
                .client_capabilities()
                .roots
                .as_ref()
                .is_some_and(|roots| roots.list_changed)
            {
                return Err(HttpClientError::CoreResult(McpError::invalid_request(
                    "MCP 2024-11-05 roots/list_changed requires advertised roots.listChanged",
                )));
            }
            self.inner
                .notify(cx, ClientNotification::RootsListChanged.method(), None)
                .await
        }

        /// Sends exact-2024 `ping`.
        pub async fn ping(&mut self, cx: &Cx) -> Result<(), HttpClientError> {
            match self
                .request_legacy_core(cx, methods::PING, serde_json::json!({}))
                .await?
            {
                LegacyCoreResult::Ping(_) => Ok(()),
                _ => Err(Self::unexpected_result(methods::PING)),
            }
        }

        /// Sends exact-2024 `ping` under a caller-owned cancellation domain.
        pub async fn ping_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
        ) -> Result<(), HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::PING,
                    serde_json::json!({}),
                )
                .await?
            {
                LegacyCoreResult::Ping(_) => Ok(()),
                _ => Err(Self::unexpected_result(methods::PING)),
            }
        }

        /// Lists one exact-2024 tools page.
        pub async fn list_tools(
            &mut self,
            cx: &Cx,
            params: ListToolsParams,
        ) -> Result<ListToolsResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::TOOLS_LIST, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::ToolsList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::TOOLS_LIST)),
            }
        }

        /// Lists one exact-2024 tools page under a caller-owned cancellation domain.
        pub async fn list_tools_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListToolsParams,
        ) -> Result<ListToolsResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::TOOLS_LIST,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ToolsList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::TOOLS_LIST)),
            }
        }

        /// Calls one exact-2024 tool.
        pub async fn call_tool(
            &mut self,
            cx: &Cx,
            params: CallToolParams,
        ) -> Result<CallToolResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::TOOLS_CALL, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::ToolsCall(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::TOOLS_CALL)),
            }
        }

        /// Calls one exact-2024 tool under a caller-owned cancellation domain.
        pub async fn call_tool_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: CallToolParams,
        ) -> Result<CallToolResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::TOOLS_CALL,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ToolsCall(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::TOOLS_CALL)),
            }
        }

        /// Lists one exact-2024 resources page.
        pub async fn list_resources(
            &mut self,
            cx: &Cx,
            params: ListResourcesParams,
        ) -> Result<ListResourcesResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::RESOURCES_LIST, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::ResourcesList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_LIST)),
            }
        }

        /// Lists one exact-2024 resources page under a caller-owned cancellation domain.
        pub async fn list_resources_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourcesParams,
        ) -> Result<ListResourcesResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::RESOURCES_LIST,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ResourcesList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_LIST)),
            }
        }

        /// Lists one exact-2024 resource-templates page.
        pub async fn list_resource_templates(
            &mut self,
            cx: &Cx,
            params: ListResourceTemplatesParams,
        ) -> Result<ListResourceTemplatesResult, HttpClientError> {
            match self
                .request_legacy_core(
                    cx,
                    methods::RESOURCES_TEMPLATES_LIST,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ResourceTemplatesList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_TEMPLATES_LIST)),
            }
        }

        /// Lists one exact-2024 resource-templates page under a caller-owned
        /// cancellation domain.
        pub async fn list_resource_templates_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListResourceTemplatesParams,
        ) -> Result<ListResourceTemplatesResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::RESOURCES_TEMPLATES_LIST,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ResourceTemplatesList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_TEMPLATES_LIST)),
            }
        }

        /// Reads one exact-2024 resource.
        pub async fn read_resource(
            &mut self,
            cx: &Cx,
            params: ReadResourceParams,
        ) -> Result<ReadResourceResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::RESOURCES_READ, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::ResourcesRead(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_READ)),
            }
        }

        /// Reads one exact-2024 resource under a caller-owned cancellation domain.
        pub async fn read_resource_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ReadResourceParams,
        ) -> Result<ReadResourceResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::RESOURCES_READ,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::ResourcesRead(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::RESOURCES_READ)),
            }
        }

        /// Starts one exact-2024 resource subscription.
        pub async fn subscribe_resource(
            &mut self,
            cx: &Cx,
            params: SubscribeResourceParams,
        ) -> Result<(), HttpClientError> {
            self.request_legacy_empty(
                cx,
                methods::RESOURCES_SUBSCRIBE,
                Self::encode_params(params)?,
            )
            .await
        }

        /// Ends one exact-2024 resource subscription.
        pub async fn unsubscribe_resource(
            &mut self,
            cx: &Cx,
            params: UnsubscribeResourceParams,
        ) -> Result<(), HttpClientError> {
            self.request_legacy_empty(
                cx,
                methods::RESOURCES_UNSUBSCRIBE,
                Self::encode_params(params)?,
            )
            .await
        }

        /// Lists one exact-2024 prompts page.
        pub async fn list_prompts(
            &mut self,
            cx: &Cx,
            params: ListPromptsParams,
        ) -> Result<ListPromptsResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::PROMPTS_LIST, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::PromptsList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::PROMPTS_LIST)),
            }
        }

        /// Lists one exact-2024 prompts page under a caller-owned cancellation domain.
        pub async fn list_prompts_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: ListPromptsParams,
        ) -> Result<ListPromptsResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::PROMPTS_LIST,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::PromptsList(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::PROMPTS_LIST)),
            }
        }

        /// Gets one exact-2024 prompt.
        pub async fn get_prompt(
            &mut self,
            cx: &Cx,
            params: GetPromptParams,
        ) -> Result<GetPromptResult, HttpClientError> {
            match self
                .request_legacy_core(cx, methods::PROMPTS_GET, Self::encode_params(params)?)
                .await?
            {
                LegacyCoreResult::PromptsGet(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::PROMPTS_GET)),
            }
        }

        /// Gets one exact-2024 prompt under a caller-owned cancellation domain.
        pub async fn get_prompt_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: GetPromptParams,
        ) -> Result<GetPromptResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::PROMPTS_GET,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::PromptsGet(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::PROMPTS_GET)),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument.
        pub async fn complete(
            &mut self,
            cx: &Cx,
            params: LegacyCompletionParams,
        ) -> Result<LegacyCompletionResult, HttpClientError> {
            match self
                .request_legacy_core(
                    cx,
                    methods::COMPLETION_COMPLETE,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::Completion(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::COMPLETION_COMPLETE)),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument and
        /// admits request-scoped `notifications/progress` for the supplied marker.
        ///
        /// Drain those frames with [`Self::take_server_notification`].
        pub async fn complete_with_progress_marker(
            &mut self,
            cx: &Cx,
            params: LegacyCompletionParams,
            progress_marker: ProgressMarker,
        ) -> Result<LegacyCompletionResult, HttpClientError> {
            let reference = match params.reference {
                LegacyCompletionReference::Prompt { name } => {
                    fastmcp_client::CompletionReference::Prompt { name }
                }
                LegacyCompletionReference::Resource { uri } => {
                    fastmcp_client::CompletionReference::Resource { uri }
                }
            };
            match self
                .inner
                .complete_with_progress_marker(
                    cx,
                    fastmcp_client::CompletionParams {
                        reference,
                        argument: fastmcp_client::CompletionArgument {
                            name: params.argument.name,
                            value: params.argument.value,
                        },
                        context: None,
                    },
                    progress_marker,
                )
                .await?
            {
                fastmcp_protocol::CoreResult::Legacy(LegacyCoreResult::Completion(result)) => {
                    Ok(result)
                }
                _ => Err(Self::unexpected_result(methods::COMPLETION_COMPLETE)),
            }
        }

        /// Completes one exact-2024 prompt or resource-template argument under
        /// a caller-owned cancellation domain.
        pub async fn complete_with_cancellation(
            &mut self,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            params: LegacyCompletionParams,
        ) -> Result<LegacyCompletionResult, HttpClientError> {
            match self
                .request_legacy_core_with_cancellation(
                    cx,
                    cancellation,
                    methods::COMPLETION_COMPLETE,
                    Self::encode_params(params)?,
                )
                .await?
            {
                LegacyCoreResult::Completion(result) => Ok(result),
                _ => Err(Self::unexpected_result(methods::COMPLETION_COMPLETE)),
            }
        }

        /// Sends exact-2024 `logging/setLevel`.
        pub async fn set_log_level(
            &mut self,
            cx: &Cx,
            level: LogLevel,
        ) -> Result<(), HttpClientError> {
            match self
                .request_legacy_core(
                    cx,
                    methods::LOGGING_SET_LEVEL,
                    Self::encode_params(SetLogLevelParams { level })?,
                )
                .await?
            {
                LegacyCoreResult::SetLogLevel(_) => Ok(()),
                _ => Err(Self::unexpected_result(methods::LOGGING_SET_LEVEL)),
            }
        }

        /// Sends the exact-2024 cancellation notification for one live request.
        pub async fn cancel_request(
            &mut self,
            cx: &Cx,
            request_id: RequestId,
            reason: Option<String>,
        ) -> Result<(), HttpClientError> {
            self.inner
                .notify(
                    cx,
                    methods::NOTIFICATIONS_CANCELLED,
                    Some(Self::encode_params(CancelledParams {
                        request_id,
                        reason,
                        meta: None,
                    })?),
                )
                .await
        }
    }

    /// Creates a client builder pinned to the exact MCP 2024-11-05 stdio plan.
    #[must_use]
    pub fn client_builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Creates a client builder pinned to exact MCP 2024-11-05 HTTP+SSE.
    ///
    /// Callers may further configure client identity, capabilities, timeouts,
    /// and legacy reverse callbacks before connecting with the component's
    /// `connect_http_client_with_cx` method.
    pub fn http_client_builder(
        sse_endpoint: CanonicalHttpUrl,
        message_post_endpoint: CanonicalHttpUrl,
    ) -> Result<ClientBuilder, fastmcp_protocol::protocol_policy::HttpEndpointBundleError> {
        legacy_http_plan(sse_endpoint, message_post_endpoint).map(|plan| {
            ClientBuilder::from_inner(fastmcp_client::ClientBuilder::new().protocol_plan(plan))
        })
    }

    /// Connects the default exact-2024 builder over its required SSE and
    /// message-post endpoints with an explicit cancellation context.
    ///
    /// ```compile_fail
    /// use fastmcp_rust::{CanonicalHttpUrl, legacy_2024};
    ///
    /// let sse = CanonicalHttpUrl::parse("https://example.com/sse")
    ///     .expect("canonical SSE endpoint");
    /// let post = CanonicalHttpUrl::parse("https://example.com/messages")
    ///     .expect("canonical message endpoint");
    /// let _client = legacy_2024::connect_http(sse, post);
    /// ```
    pub async fn connect_http_with_cx(
        cx: &Cx,
        sse_endpoint: CanonicalHttpUrl,
        message_post_endpoint: CanonicalHttpUrl,
    ) -> Result<HttpClient, HttpClientConnectError> {
        let builder = http_client_builder(sse_endpoint, message_post_endpoint)
            .map_err(HttpClientConnectError::Plan)?;
        Box::pin(builder.connect_http_client_with_cx(cx))
            .await
            .map_err(HttpClientConnectError::Connect)
    }

    fn legacy_http_plan(
        sse_endpoint: CanonicalHttpUrl,
        message_post_endpoint: CanonicalHttpUrl,
    ) -> Result<
        fastmcp_client::ClientProtocolPlan,
        fastmcp_protocol::protocol_policy::HttpEndpointBundleError,
    > {
        fastmcp_client::ClientProtocolPlan::http(
            fastmcp_protocol::protocol_policy::ProtocolPolicy::LegacyOnly,
            None,
            Some(sse_endpoint),
            Some(message_post_endpoint),
            "fastmcp-rust-legacy-2024-facade".to_owned(),
            "fastmcp-rust-legacy-2024-facade".to_owned(),
            "legacy-2024-http-sse".to_owned(),
            0,
            0,
            0,
        )
    }
}

// REL-QUAR-00 release-quarantine evidence surface. These are project process
// artifacts consumed by this crate's own contract tests, not application API,
// so they stay out of the published documentation.
/// FND-01 A closed-child source-freeze enforcement.
#[doc(hidden)]
pub mod evidence_binding;
#[doc(hidden)]
pub mod release_quarantine;
#[doc(hidden)]
pub mod release_quarantine_integration;
#[doc(hidden)]
pub mod release_quarantine_reachability;

// Testing helpers are opt-in and do not widen the production facade.
#[cfg(any(feature = "testing", feature = "testing-lab"))]
pub mod testing;

/// Prelude module for convenient imports.
///
/// ```ignore
/// use fastmcp_rust::prelude::*;
/// ```
pub mod prelude {
    #[cfg(all(feature = "proxy", feature = "websocket-experimental"))]
    pub use crate::ProxyWebSocketClient;
    #[cfg(all(feature = "websocket-experimental", feature = "tasks"))]
    pub use crate::WebSocketTaskSubscriptionOwner;
    pub use crate::{
        // Context and errors
        AccessToken,
        AdmittedFinalFormSchema,
        AdmittedSchema,
        ArgTransform,
        AsyncStdioClient,
        AsyncStdioClientBuilder,
        AsyncStdioExtensionEvent,
        AsyncStdioExtensionExecution,
        AsyncStdioRequestEvent,
        AsyncStdioRequestExecution,
        AsyncStdioSubscriptionEvent,
        AsyncStdioSubscriptionExecution,
        AuthContext,
        BoundHttpServer,
        // Client
        BoundedListPage,
        CacheTtl,
        CacheTtlConversionError,
        CancellationSender,
        CancellationWireCodecError,
        CancellationWireMessage,
        CanonicalHttpUrl,
        CatalogChangePublisher,
        Client,
        ClientBuilder,
        ClientCapabilities,
        ClientHttpConnection,
        ClientHttpConnectionError,
        ClientHttpNegotiation,
        ClientHttpNegotiationDecision,
        ClientHttpNegotiationError,
        ClientHttpNegotiationState,
        ClientHttpResponse,
        ClientInfo,
        ClientNotification,
        ClientProtocolPlan,
        ClientProtocolPlanError,
        ClientRoot,
        ClientSession,
        ClientTransportRecvHalf,
        CollectedCatalog,
        CompleteResult,
        CompletionContext,
        CompletionHandler,
        CompletionParams,
        CompletionReference,
        ConfigError,
        ConfigLoader,
        // Protocol types
        Content,
        ContentBlock,
        Cx,
        DecodedResult,
        DiscoveryCacheHints,
        DuplicateBehavior,
        ElicitAction,
        ElicitCompleteNotificationParams,
        ElicitContentValue,
        ElicitMode,
        ElicitRequestFormParams,
        ElicitRequestParams,
        ElicitRequestUrlParams,
        ElicitRequestedSchema,
        ElicitResult,
        ElicitationCapability,
        ElicitationRequiredErrorData,
        ExactNonNegativeJsonNumber,
        ExtensionDescriptor,
        ExtensionDescriptorRegistry,
        ExtensionSettings,
        ExtensionSettingsCompatibilityResolver,
        ExtensionSettingsResolution,
        FINAL_JSON_SCHEMA_DIALECT,
        FINAL_PROTOCOL_VERSION,
        Final2026Peer,
        FinalAbsoluteUri,
        FinalArguments,
        FinalCallToolResult,
        FinalCancelledNotificationParams,
        FinalCoreResultType,
        FinalCreateMessageParams,
        FinalCreateMessageResult,
        FinalEmbeddedCreateMessageParams,
        FinalEmbeddedElicitationParams,
        FinalEmbeddedElicitationResult,
        FinalEmbeddedFormElicitationParams,
        FinalEmbeddedInputKind,
        FinalEmbeddedInputRequest,
        FinalEmbeddedInputResponse,
        FinalEmbeddedRootsListParams,
        FinalEmbeddedRootsListResult,
        FinalEmbeddedUrlElicitationParams,
        FinalEmptyNotificationParams,
        FinalGetPromptResult,
        FinalInputResponseCorrelationError,
        FinalInputResponses,
        FinalLogMessageParams,
        FinalNotificationError,
        FinalProgressNotificationParams,
        FinalProtocolVersion,
        FinalReadResourceResult,
        FinalResource,
        FinalResourceUpdatedNotificationParams,
        FinalSubscriptionsAcknowledgedNotificationParams,
        FinalToolOutcome,
        FormElicitationCapability,
        HttpAdmissionLimits,
        HttpClient,
        HttpClientError,
        HttpEndpointBundle,
        HttpEndpointBundleError,
        HttpEndpointConfig,
        HttpEndpointConfigError,
        HttpError,
        HttpHandlerConfig,
        HttpMethod,
        HttpNonquiescentShutdown,
        HttpRequest,
        HttpRequestHandler,
        HttpResponse,
        HttpSecurityError,
        HttpSecurityPolicy,
        HttpServerConfig,
        HttpServerShutdown,
        HttpShutdownSettlement,
        HttpStatus,
        HttpSubscriptionListener,
        HttpSubscriptionRecoveryError,
        HttpSubscriptionRecoveryPolicy,
        HttpSubscriptionWatch,
        HttpSubscriptionWatchEvent,
        // Server
        InboundRequestContext,
        InboundRequestTransport,
        JsonInteger,
        JsonMap,
        JsonSchema,
        JsonValue,
        ListPageLimits,
        LoggingConfig,
        McpCatalogKind,
        McpConfig,
        McpContext,
        McpError,
        McpLogLevel,
        McpOutcome,
        McpResult,
        MemoryClient,
        MemoryClientBuilder,
        MemoryExtensionEvent,
        MemoryExtensionExecution,
        MemoryRecvHalf,
        MemoryRequestEvent,
        MemoryRequestExecution,
        MemorySendHalf,
        MemorySubscriptionEvent,
        MemorySubscriptionExecution,
        Middleware,
        MiddlewareDecision,
        ModernElicitationRequestHandler,
        ModernHttpClient,
        ModernHttpClientError,
        ModernHttpConnectOutcome,
        ModernHttpExecutor,
        ModernHttpExecutorError,
        ModernHttpExtensionEvent,
        ModernHttpExtensionExecution,
        ModernHttpFinalCoreEvent,
        ModernHttpFinalCoreListenError,
        ModernHttpRequest,
        ModernHttpRequestControl,
        ModernHttpRequestExecution,
        ModernHttpResponseKind,
        ModernHttpResponseMetadata,
        ModernHttpResponseStream,
        ModernHttpSubscriptionListenCollector,
        ModernHttpSubscriptionListenError,
        ModernHttpSubscriptionListenEvent,
        ModernHttpSubscriptionListener,
        ModernHttpSubscriptionTermination,
        ModernRootsRequestHandler,
        ModernSamplingRequestHandler,
        NegotiatedExtensionSet,
        OperationScopePolicy,
        OperationScopePolicyError,
        OperationScopeRejection,
        // Outcome types (4-valued result)
        Outcome,
        OutcomeExt,
        ProgressCallback,
        ProgressMarker,
        Prompt,
        PromptArgument,
        PromptMessage,
        ProtocolEra,
        ProtocolPolicy,
        ProtocolVersion,
        RateLimitingMiddleware,
        RejectingExtensionNegotiationResolver,
        RequestAdmissionError,
        RequestId,
        RequestTimeoutPolicy,
        RequestTimeoutSource,
        RequiredScopes,
        Resource,
        ResourceContent,
        ResponseCachingMiddleware,
        ResultExt,
        ResultMeta,
        ReversibleResourceTemplate,
        Role,
        Root,
        RootsCapability,
        RootsProvider,
        RootsRequestHandler,
        SamplingCapability,
        SamplingRequestHandler,
        SchemaAdmissionError,
        SchemaRegistryError,
        SchemaRegistryLimits,
        SchemaResourceRegistry,
        ScopeImplicationPolicy,
        ScopePolicyAuthProvider,
        ScopePolicyError,
        ScopeRequestPolicy,
        ScopeRequestPolicyError,
        ScopeRequestRejection,
        ScopedOperation,
        SecuredHttpIoLimits,
        ServerBehavior,
        ServerBehaviorRegistry,
        ServerConfig,
        ServerDiscoverRequest,
        ServerDiscoverResult,
        ServerHttpEndpoint,
        ServerHttpEndpointError,
        ServerHttpEndpointResponse,
        ServerHttpRequestCancellation,
        ServerHttpSession,
        ServerHttpSseResponse,
        ServerNotification,
        SlidingWindowRateLimitingMiddleware,
        SseAuthorizationError,
        SseEndOfStream,
        SseEvent,
        SseLimits,
        SseParseError,
        SseRevalidationPolicy,
        StaticTokenVerifier,
        StdioSubscriptionEvent,
        StreamableHttpRequestIngress,
        StreamableHttpRequestResponseMessage,
        StreamableHttpRequestResponseSender,
        SubscriptionFilter,
        SubscriptionListenCollector,
        SubscriptionListenHandle,
        SubscriptionTimeoutPolicy,
        TemplateValue,
        TemplateValues,
        TokenAuthProvider,
        TokenVerifier,
        Tool,
        TransformedTool,
        TransformedToolBuilder,
        TransportRecvHalf,
        TransportSendHalf,
        TwoPhaseTransport,
        UriTemplate,
        UriTemplateError,
        UriTemplateExpansionLimits,
        UrlElicitationCapability,
        ValidationError,
        ValidationResult,
        admit_final_form_schema,
        admit_final_schema,
        cancelled,
        err,
        modern,
        ok,
        // Macros
        prompt,
        providers::FilesystemProvider,
        resource,
        schema,
        tool,
        validate_final_core_result,
    };
    #[cfg(feature = "tasks")]
    pub use crate::{
        ApplicationTaskSupervisor, AuthorizedTaskServiceRunner, DEFAULT_IN_MEMORY_FINAL_TASKS,
        FileFinalTaskStore, FileFinalTaskStoreConfig, FileTaskReauthorizationPage, FinalTask,
        FinalTaskAcceptedInput, FinalTaskAccessMetadata, FinalTaskApplicationControlAdmission,
        FinalTaskCallToolResult, FinalTaskCreationAdmission, FinalTaskExecutionBudget,
        FinalTaskExecutionLimits, FinalTaskHandle, FinalTaskId, FinalTaskInitialWork,
        FinalTaskInputResponses, FinalTaskNotificationEmitter, FinalTaskOperation,
        FinalTaskRequestControlAdmission, FinalTaskRetentionAdmission, FinalTaskRetentionAuthority,
        FinalTaskRetentionDeadline, FinalTaskRuntime, FinalTaskRuntimeConfig, FinalTaskSnapshot,
        FinalTaskStatusNotification, FinalTaskStore, FinalTaskStoreFuture, FinalTaskSubmission,
        FinalTaskSubmissionError, FinalTaskSubmissionEvent, FinalTaskSubmissionState,
        FinalTaskSupervisorFuture, FinalTaskSupervisorHandoff, FinalTaskWatch, FinalTaskWatchEvent,
        FinalTaskWorkDescriptor, FinalTaskWorkerAdmission, FinalToolCallOutcome,
        FinalUpdateTaskResult, InMemoryFinalTaskStore, OFFICIAL_TASKS_RESULT_DISCRIMINATOR,
        OfficialTasksNegotiationResolver, TASK_UPDATE, TaskAccessAction, TaskAccessAuthorizer,
        TaskExecutionAuthorizer, TaskRetentionAdministrator, TaskRetentionAuditPage,
        TaskRetentionAuthorization, TaskRetentionPolicy, TaskRetentionReason, TaskRetentionReceipt,
        TaskRetentionReclamation, TaskRetentionTarget, TasksNegotiationResolver,
        official_tasks_descriptor, official_tasks_empty_settings,
        register_official_tasks_extension, tasks_extension,
    };
    pub use crate::{
        BaggageForwardingLimits, OutboundTraceDecision, OutboundTracePolicy, TraceContext,
        TraceContextError, TraceContextRecovery, TraceEndpoint, TracePolicyDiagnostic,
        TracePolicyError, TracePolicyOutcome, TracePropagationRule, TraceTransport,
    };
    #[cfg(feature = "websocket-experimental")]
    pub use crate::{
        BoundWebSocketServer, WebSocketCatalogSubscriptionOwner, WebSocketClient,
        WebSocketNonquiescentShutdown, WebSocketResponse, WebSocketServerShutdown,
    };
    pub use crate::{
        CachePartitionKey, ClientCapabilityInfo, ClientImplementationInfo,
        ContextNotificationSender, DEFAULT_FINAL_CACHE_CAPACITY, DEFAULT_FINAL_CACHE_MAX_BYTES,
        ElicitationAction, ElicitationMode, ElicitationRequest, ElicitationResponse,
        ElicitationSender, FinalCacheGeneration, FinalCacheInsert, FinalCacheKey, FinalCacheLookup,
        FinalCacheMiss, FinalCacheResultSet, FinalCacheStats, FinalCacheTtlDiagnostic,
        FinalResourceReadCacheHintProvenance, FinalResultCache, FinalToolSchemaAuthority,
        JsonRpcAdmissionError, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse,
        MAX_FINAL_CACHE_CAPACITY, MAX_FINAL_CACHE_MAX_BYTES, MAX_PROMPT_GET_DEPTH,
        MAX_RESOURCE_READ_DEPTH, MAX_TOOL_CALL_DEPTH, McpContextLeaseGuard, McpRequestCancellation,
        NoOpElicitationSender, NoOpNotificationSender, NoOpSamplingSender, PendingRequests,
        ProgressReporter, PromptCaller, PromptGetResult, PromptHandler, PromptMessageItem,
        PromptMessageRole, ReceivedTransportFrame, Request, RequestExecution, RequestExecutor,
        RequestSender, ResourceContentItem, ResourceHandler, ResourceReadResult, ResourceReader,
        ReverseRequest, ReverseRequestCancellation, ReverseRequestFuture, ReverseRequestHandlers,
        SamplingIncludeContext, SamplingMessageContent, SamplingModelHint,
        SamplingModelPreferences, SamplingRequest, SamplingRequestMessage, SamplingResponse,
        SamplingRole, SamplingSender, SamplingStopReason, ServerCapabilityInfo,
        StdioRequestExecution, StdioRequestExecutor, ToolCallResult, ToolCaller, ToolContentItem,
        ToolHandler, Transport, TransportElicitationSender, TransportRootsProvider,
        TransportSamplingSender, UriParams, decode_strict_jsonrpc_message,
    };
    #[cfg(feature = "legacy-2024-11-05")]
    pub use crate::{
        DualEraHttpEndpoint, DualEraHttpEndpointConfig, DualEraHttpEndpointError,
        DualEraHttpLegacySseResponse,
    };
    #[cfg(feature = "proxy")]
    pub use crate::{
        FinalProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyCatalog,
        ProxyCatalogCacheHint, ProxyClient, ProxyFinalCatalog, ProxyHttpUpstreamConfig,
        ProxyMemoryClient, ProxyProgressCallback, ProxyPromptCatalog, ProxyResourceCatalog,
        ProxyResourceTemplateCatalog, ProxyToolCatalog, ProxyTypedCatalog, ProxyUpstreamAdapter,
        ProxyUpstreamBinding, ProxyUpstreamBindingRegistry,
    };
    #[cfg(feature = "tasks")]
    pub use crate::{
        FinalTaskCancellationHandle, FinalTaskCancellationState, FinalTaskDrivePolicy,
        FinalTaskDriver, FinalTaskStreamWatch,
    };
    #[cfg(feature = "apps")]
    pub use crate::{
        MAX_MCP_APPS_CSP_DOMAIN_BYTES, MAX_MCP_APPS_CSP_DOMAINS_PER_DIRECTIVE,
        MAX_MCP_APPS_TOOL_VISIBILITY_ENTRIES, MAX_MCP_APPS_UI_METADATA_MEMBERS,
        MCP_APPS_DEPRECATED_RESOURCE_URI_METADATA_KEY, MCP_APPS_UI_METADATA_KEY,
        McpAppsClientSettings, McpAppsCspDirective, McpAppsCspMode, McpAppsCspSource,
        McpAppsDisplayMode, McpAppsLifecycleError, McpAppsMetadataError,
        McpAppsNegotiationResolver, McpAppsResourceBinding, McpAppsResourceBindingError,
        McpAppsResourceCsp, McpAppsResourceMetadata, McpAppsResourcePermission,
        McpAppsResourcePermissions, McpAppsResourceRead, McpAppsResultProjectionError,
        McpAppsSandboxHostPolicy, McpAppsSandboxPermission, McpAppsSandboxPolicy,
        McpAppsSandboxPolicyError, McpAppsToolMetadata, McpAppsToolResult, McpAppsToolVisibility,
        McpAppsViewLifecycle, project_final_core_tools_call_result,
    };
    #[cfg(all(feature = "proxy", feature = "tasks"))]
    pub use crate::{
        ProxyFinalTaskListener, ProxyFinalTaskListenerEvent, ProxyTaskCleanupOutcome,
        ProxyTaskLimits, ProxyTaskOrphanAudit, ProxyTaskOrphanReason, ProxyTaskRetentionPolicy,
    };
    pub use crate::{
        ResourceSubscriptionMatcher, ResourceSubscriptionRelations, SubscriptionListenRequest,
    };
    #[cfg(unix)]
    pub use crate::{
        StdioInterruptedRequest, StdioProcessExit, StdioRecovery, StdioRestartError,
        StdioRestartPolicy, StdioSubscriptionRecovery, SupervisedStdioClient,
    };
    #[cfg(feature = "legacy-2024-11-05")]
    pub use crate::{auto, legacy_2024};
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Content, Cx, McpContext, McpResult, PromptHandler, PromptMessage, RequestTimeoutPolicy,
        RequestTimeoutSource, ResourceHandler, SubscriptionTimeoutPolicy, ToolHandler, prompt,
        resource, tool,
    };

    #[cfg(feature = "tasks")]
    #[test]
    fn facade_builders_expose_current_task_access_policy() {
        let _: fn(
            super::modern::ServerBuilder,
            std::sync::Arc<dyn super::TaskAccessAuthorizer>,
        ) -> super::modern::ServerBuilder = super::modern::ServerBuilder::task_access_authorizer;
        #[cfg(feature = "legacy-2024-11-05")]
        let _: fn(
            super::auto::ServerBuilder,
            std::sync::Arc<dyn super::TaskAccessAuthorizer>,
        ) -> super::auto::ServerBuilder = super::auto::ServerBuilder::task_access_authorizer;
        let _: fn(
            super::modern::ServerBuilder,
            std::sync::Arc<dyn super::TaskExecutionAuthorizer>,
        ) -> super::modern::ServerBuilder = super::modern::ServerBuilder::task_execution_authorizer;
        #[cfg(feature = "legacy-2024-11-05")]
        let _: fn(
            super::auto::ServerBuilder,
            std::sync::Arc<dyn super::TaskExecutionAuthorizer>,
        ) -> super::auto::ServerBuilder = super::auto::ServerBuilder::task_execution_authorizer;
    }

    #[tool]
    async fn facade_private_core_generated_tool(
        ctx: &McpContext,
        value: String,
    ) -> McpResult<String> {
        asupersync::runtime::yield_now().await;
        ctx.checkpoint()?;
        Ok(value)
    }

    #[resource(uri = "test://facade-private-core")]
    fn facade_private_core_generated_resource(ctx: &McpContext) -> McpResult<String> {
        ctx.checkpoint()?;
        Ok("resource".to_owned())
    }

    #[prompt]
    fn facade_private_core_generated_prompt(
        ctx: &McpContext,
        name: String,
    ) -> McpResult<Vec<PromptMessage>> {
        ctx.checkpoint()?;
        let _ = name;
        Ok(Vec::new())
    }

    #[test]
    fn facade_private_core_generated_resource_and_prompt_compile() {
        let resource = FacadePrivateCoreGeneratedResourceResource;
        let prompt = FacadePrivateCoreGeneratedPromptPrompt;

        assert_eq!(resource.definition().uri, "test://facade-private-core");
        assert_eq!(
            prompt.definition().name,
            "facade_private_core_generated_prompt"
        );
    }

    /// A templated resource written only against the facade: overriding
    /// `ResourceHandler::read_with_uri` requires naming its `UriParams`
    /// parameter type through the public surface (GitHub #75).
    struct FacadeTemplatedResource;

    impl ResourceHandler for FacadeTemplatedResource {
        fn definition(&self) -> fastmcp_protocol::Resource {
            fastmcp_protocol::Resource {
                uri: "test://facade/items/{id}".to_owned(),
                name: "facade-templated".to_owned(),
                description: None,
                mime_type: Some("text/plain".to_owned()),
                icon: None,
                version: None,
                tags: Vec::new(),
            }
        }

        fn read(&self, _ctx: &McpContext) -> McpResult<Vec<fastmcp_protocol::ResourceContent>> {
            Ok(Vec::new())
        }

        fn read_with_uri(
            &self,
            _ctx: &McpContext,
            uri: &str,
            params: &super::prelude::UriParams,
        ) -> McpResult<Vec<fastmcp_protocol::ResourceContent>> {
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_owned(),
                mime_type: Some("text/plain".to_owned()),
                text: params.get("id").cloned(),
                blob: None,
            }])
        }
    }

    #[test]
    fn uri_params_is_reexported_on_every_resource_handler_surface() {
        // Every facade path that exports `ResourceHandler` also names the
        // parameter type of its `read_with_uri` hook, and they are one type.
        let from_prelude: super::prelude::UriParams =
            super::prelude::UriParams::from([("id".to_owned(), "42".to_owned())]);
        let from_root: &super::UriParams = &from_prelude;
        let from_modern: &super::modern::UriParams = from_root;
        let from_server: &super::server::UriParams = from_modern;
        #[cfg(feature = "legacy-2024-11-05")]
        let from_server: &super::legacy_2024::UriParams = from_server;
        let _: &fastmcp_server::UriParams = from_server;

        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("caller-owned runtime must build");
        runtime.block_on(async {
            let cx = Cx::current().expect("caller runtime must provide Cx");
            let context = McpContext::new(cx, 7);
            let contents = FacadeTemplatedResource
                .read_with_uri(&context, "test://facade/items/42", from_server)
                .expect("templated read succeeds");
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].uri, "test://facade/items/42");
            assert_eq!(contents[0].text.as_deref(), Some("42"));
        });
    }

    #[test]
    fn facade_private_core_generated_tool_runs_with_caller_cx() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("caller-owned runtime must build");

        runtime.block_on(async {
            let cx = Cx::current().expect("caller runtime must provide Cx");
            let context = McpContext::new(cx, 7);
            let result = FacadePrivateCoreGeneratedTool
                .call_async(&context, serde_json::json!({"value": "from-cx"}))
                .await;

            match result {
                super::Outcome::Ok(contents) => {
                    assert_eq!(contents.len(), 1);
                    assert!(matches!(
                        contents.as_slice(),
                        [Content::Text { text }] if text == "from-cx"
                    ));
                }
                other => panic!("generated handler did not complete successfully: {other:?}"),
            }
        });
    }

    #[cfg(feature = "websocket-experimental")]
    use asupersync::io::AsyncWriteExt;
    #[cfg(feature = "websocket-experimental")]
    use asupersync::test_utils::run_test;
    #[cfg(feature = "websocket-experimental")]
    use std::collections::BTreeMap;
    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    use std::collections::{HashMap, VecDeque};
    #[cfg(feature = "websocket-experimental")]
    use std::net::SocketAddr;
    #[cfg(feature = "websocket-experimental")]
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[cfg(feature = "websocket-experimental")]
    fn facade_async_websocket_pair() -> (
        asupersync::net::tcp::VirtualTcpStream,
        asupersync::net::tcp::VirtualTcpStream,
    ) {
        let client_addr: SocketAddr = "127.0.0.1:46101".parse().expect("client address");
        let server_addr: SocketAddr = "127.0.0.1:46102".parse().expect("server address");
        asupersync::net::tcp::VirtualTcpStream::pair(client_addr, server_addr)
    }

    #[cfg(feature = "websocket-experimental")]
    async fn write_facade_server_text_frame(
        peer: &mut asupersync::net::tcp::VirtualTcpStream,
        source: &str,
    ) {
        let payload = source.as_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        if payload.len() <= 125 {
            frame.push(u8::try_from(payload.len()).expect("small WebSocket payload"));
        } else {
            frame.push(126);
            frame.extend_from_slice(
                &u16::try_from(payload.len())
                    .expect("bounded test WebSocket payload")
                    .to_be_bytes(),
            );
        }
        frame.extend_from_slice(payload);
        peer.write_all(&frame)
            .await
            .expect("write raw server WebSocket text frame");
    }

    #[cfg(feature = "websocket-experimental")]
    fn facade_websocket_extension_configuration() -> (
        super::ExtensionId,
        super::ExtensionDescriptorRegistry,
        super::ClientExtensionDiscovery,
    ) {
        let extension_id =
            super::ExtensionId::parse("com.example/facade").expect("facade extension ID is valid");
        let mut registry = super::ExtensionDescriptorRegistry::new();
        registry
            .register(super::ExtensionDescriptor {
                id: extension_id.clone(),
                client_settings: super::ExtensionSettingsSchema {
                    schema_id: "facade-client-settings-v1".to_owned(),
                    codec_id: "facade-client-codec-v1".to_owned(),
                },
                server_settings: super::ExtensionSettingsSchema {
                    schema_id: "facade-server-settings-v1".to_owned(),
                    codec_id: "facade-server-codec-v1".to_owned(),
                },
                resolver: super::ExtensionNegotiationResolver {
                    id: "facade-settings-v1".to_owned(),
                    version: 1,
                    fallback: super::ExtensionFallbackPolicy::RejectOneSided,
                },
                method: Some(super::ExtensionMethodDescriptor {
                    name: "example/facadeEcho".to_owned(),
                    direction: super::ExtensionDirection::ClientToServer,
                    http_era_disposition: Some(super::ExtensionHttpEraDisposition::ModernExclusive),
                    legacy_fallback: false,
                }),
                notification: None,
                result_discriminator: None,
                routing_headers: Vec::new(),
                stdio_correlation: None,
            })
            .expect("facade extension descriptor is valid");
        let settings = super::ExtensionSettings::new(serde_json::json!({"mode": "facade"}))
            .expect("facade extension settings are an object");
        (
            extension_id.clone(),
            registry,
            super::ClientExtensionDiscovery {
                extensions: BTreeMap::from([(extension_id, settings)]),
            },
        )
    }

    #[cfg(feature = "websocket-experimental")]
    #[allow(clippy::unnecessary_wraps)]
    fn accept_facade_websocket_extension_settings(
        _descriptor: &super::ExtensionDescriptor,
        client: &super::ExtensionSettings,
        _server: &super::ExtensionSettings,
    ) -> Result<super::ExtensionSettings, super::ExtensionNegotiationError> {
        Ok(client.clone())
    }

    #[test]
    fn facade_reexports_client_timeout_types() {
        let policy = RequestTimeoutPolicy::new(Duration::from_secs(2), Duration::from_secs(5))
            .expect("facade timeout policy must validate");

        assert_eq!(policy.idle_timeout(), Duration::from_secs(2));
        assert_eq!(policy.absolute_timeout(), Duration::from_secs(5));
        assert_ne!(RequestTimeoutSource::Idle, RequestTimeoutSource::Absolute);
    }

    #[test]
    fn http_03_b_facade_reexports_subscription_timeout_policy_positive() {
        let policy =
            SubscriptionTimeoutPolicy::new(Duration::from_secs(30), Duration::from_hours(1))
                .expect("facade subscription timeout policy must validate");
        assert_eq!(policy.idle_timeout(), Duration::from_secs(30));
        assert_eq!(policy.absolute_timeout(), Duration::from_hours(1));

        let modern_policy = super::modern::SubscriptionTimeoutPolicy::default();
        assert_eq!(modern_policy, SubscriptionTimeoutPolicy::default());
        let client_policy = super::client::SubscriptionTimeoutPolicy::default();
        assert_eq!(client_policy, SubscriptionTimeoutPolicy::default());
        let prelude_policy = super::prelude::SubscriptionTimeoutPolicy::default();
        assert_eq!(prelude_policy, SubscriptionTimeoutPolicy::default());
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_websocket_clients_drain_peer_cache_ttl_diagnostics() {
        run_test(|| async {
            let cx = super::Cx::current().unwrap();
            for auto in [false, true] {
                let (io, mut peer) = facade_async_websocket_pair();
                for response in [
                    r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"ttl-peer","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
                    r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[],"cacheScope":"private"}}"#,
                ] {
                    write_facade_server_text_frame(&mut peer, response).await;
                }
                let transport = super::AsyncWsClientTransport::from_upgraded(io);
                let diagnostics = if auto {
                    let mut transport = Some(transport);
                    let mut client = super::auto::client_builder()
                        .connect_websocket_auto_with_cx(&cx, move |_| {
                            let transport = transport.take();
                            async move {
                                transport.ok_or_else(|| {
                                    super::McpError::internal_error("Unexpected fallback")
                                })
                            }
                        })
                        .await
                        .unwrap();
                    let tools = client.list_tools(&cx, None).await.unwrap();
                    assert!(tools.encode().unwrap().contains("\"ttlMs\":0"));
                    let events = client.take_final_cache_ttl_diagnostics();
                    assert!(client.take_final_cache_ttl_diagnostics().is_empty());
                    client.close(&cx).await.unwrap();
                    events
                } else {
                    let mut client = super::modern::ClientBuilder::new()
                        .connect_websocket_with_cx(&cx, transport)
                        .await
                        .unwrap();
                    let tools = client.list_tools(&cx, None).await.unwrap();
                    assert!(tools.tools.is_empty());
                    assert_eq!(tools.ttl_ms.try_as_millis(), Ok(0));
                    let events = client.take_final_cache_ttl_diagnostics();
                    assert!(client.take_final_cache_ttl_diagnostics().is_empty());
                    client.close(&cx).await.unwrap();
                    events
                };
                assert_eq!(diagnostics, [super::FinalCacheTtlDiagnostic::Missing]);
            }
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_websocket_modern_typed_verbs_positive() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            for response in [
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"auto-typed-modern","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}"#,
                r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","content":[],"isError":false}}"#,
                r#"{"jsonrpc":"2.0","id":4,"result":{"resultType":"complete","contents":[],"ttlMs":0,"cacheScope":"private"}}"#,
                r#"{"jsonrpc":"2.0","id":5,"result":{"resultType":"complete","messages":[]}}"#,
            ] {
                write_facade_server_text_frame(&mut peer_io, response).await;
            }

            let mut transport = Some(super::AsyncWsClientTransport::from_upgraded(client_io));
            let mut client = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let transport = transport.take();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "modern Auto typed fixture requested a second transport",
                            )
                        })
                    }
                })
                .await
                .expect("Auto selects the modern typed WebSocket peer");

            assert_eq!(
                client.selected_protocol_era(),
                super::ProtocolEra::Modern2026
            );
            assert!(matches!(
                client
                    .list_tools(&cx, None)
                    .await
                    .expect("Auto exposes modern tools/list"),
                super::CoreResult::Final(super::FinalCoreResult::ToolsList { .. })
            ));
            assert!(matches!(
                client
                    .call_tool(&cx, "echo", serde_json::json!({"text": "modern"}))
                    .await
                    .expect("Auto exposes modern tools/call"),
                super::CoreResult::Final(super::FinalCoreResult::ToolsCall { .. })
            ));
            assert!(matches!(
                client
                    .read_resource(&cx, "resource://modern")
                    .await
                    .expect("Auto exposes modern resources/read"),
                super::CoreResult::Final(super::FinalCoreResult::ResourcesRead { .. })
            ));
            assert!(matches!(
                client
                    .get_prompt(&cx, "modern", HashMap::new())
                    .await
                    .expect("Auto exposes modern prompts/get"),
                super::CoreResult::Final(super::FinalCoreResult::PromptsGet { .. })
            ));

            let mut peer = super::AsyncWsServerTransport::from_upgraded(peer_io);
            let mut observed = Vec::new();
            for _ in 0..5 {
                let super::JsonRpcMessage::Request(request) = peer
                    .recv(&cx)
                    .await
                    .expect("peer receives each public Auto request")
                else {
                    panic!("Auto typed fixture must send JSON-RPC requests");
                };
                observed.push(request.method);
            }
            assert_eq!(
                observed,
                [
                    "server/discover",
                    "tools/list",
                    "tools/call",
                    "resources/read",
                    "prompts/get",
                ]
            );
            client
                .close(&cx)
                .await
                .expect("close Auto modern typed client");
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_websocket_legacy_typed_verbs_positive() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (discovery_client_io, mut discovery_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut discovery_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"server/discover unavailable"}}"#,
            )
            .await;
            let (legacy_client_io, mut legacy_peer_io) = facade_async_websocket_pair();
            for response in [
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"auto-typed-legacy","version":"1.0"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#,
                r#"{"jsonrpc":"2.0","id":3,"result":{"content":[],"isError":false}}"#,
                r#"{"jsonrpc":"2.0","id":4,"result":{"contents":[]}}"#,
                r#"{"jsonrpc":"2.0","id":5,"result":{"messages":[]}}"#,
            ] {
                write_facade_server_text_frame(&mut legacy_peer_io, response).await;
            }

            let factory_calls = Arc::new(AtomicUsize::new(0));
            let calls = Arc::clone(&factory_calls);
            let mut transports = VecDeque::from([
                super::AsyncWsClientTransport::from_upgraded(discovery_client_io),
                super::AsyncWsClientTransport::from_upgraded(legacy_client_io),
            ]);
            let mut client = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let transport = transports.pop_front();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "legacy Auto typed fixture exceeded two fresh transports",
                            )
                        })
                    }
                })
                .await
                .expect("correlated MethodNotFound selects a fresh legacy transport");

            assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                client.selected_protocol_era(),
                super::ProtocolEra::Legacy2024
            );
            assert!(matches!(
                client
                    .list_tools(&cx, None)
                    .await
                    .expect("Auto exposes exact-2024 tools/list"),
                super::CoreResult::Legacy(super::LegacyCoreResult::ToolsList(_))
            ));
            assert!(matches!(
                client
                    .call_tool(&cx, "echo", serde_json::json!({"text": "legacy"}))
                    .await
                    .expect("Auto exposes exact-2024 tools/call"),
                super::CoreResult::Legacy(super::LegacyCoreResult::ToolsCall(_))
            ));
            assert!(matches!(
                client
                    .read_resource(&cx, "resource://legacy")
                    .await
                    .expect("Auto exposes exact-2024 resources/read"),
                super::CoreResult::Legacy(super::LegacyCoreResult::ResourcesRead(_))
            ));
            assert!(matches!(
                client
                    .get_prompt(&cx, "legacy", HashMap::new())
                    .await
                    .expect("Auto exposes exact-2024 prompts/get"),
                super::CoreResult::Legacy(super::LegacyCoreResult::PromptsGet(_))
            ));

            let mut discovery_peer =
                super::AsyncWsServerTransport::from_upgraded(discovery_peer_io);
            let super::JsonRpcMessage::Request(discovery) = discovery_peer
                .recv(&cx)
                .await
                .expect("first peer receives modern discovery")
            else {
                panic!("first Auto contact must be a discovery request");
            };
            assert_eq!(discovery.method, "server/discover");

            let mut legacy_peer = super::AsyncWsServerTransport::from_upgraded(legacy_peer_io);
            let mut observed = Vec::new();
            for _ in 0..6 {
                let super::JsonRpcMessage::Request(request) = legacy_peer
                    .recv(&cx)
                    .await
                    .expect("legacy peer receives initialization and typed requests")
                else {
                    panic!("legacy Auto typed fixture must send JSON-RPC messages");
                };
                observed.push(request.method);
            }
            assert_eq!(
                observed,
                [
                    "initialize",
                    "notifications/initialized",
                    "tools/list",
                    "tools/call",
                    "resources/read",
                    "prompts/get",
                ]
            );
            client
                .close(&cx)
                .await
                .expect("close Auto legacy typed client");
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_websocket_cancelled_typed_verb_preserves_connection_negative() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            for response in [
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"auto-cancel-modern","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}"#,
            ] {
                write_facade_server_text_frame(&mut peer_io, response).await;
            }
            let mut transport = Some(super::AsyncWsClientTransport::from_upgraded(client_io));
            let mut client = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let transport = transport.take();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "cancelled Auto fixture requested a second transport",
                            )
                        })
                    }
                })
                .await
                .expect("Auto cancellation fixture selects modern");
            let selected_era = client.selected_protocol_era();
            let selected_version = client.session().protocol_version().to_owned();
            let cancellation = super::McpRequestCancellation::new();
            assert!(cancellation.cancel());

            let error = client
                .list_tools_with_cancellation(&cx, &cancellation, None)
                .await
                .expect_err("pre-cancelled Auto call rejects before contact");
            assert_eq!(error.code, super::McpErrorCode::RequestCancelled);
            assert_eq!(client.selected_protocol_era(), selected_era);
            assert_eq!(client.session().protocol_version(), selected_version);
            assert!(matches!(
                client
                    .list_tools(&cx, None)
                    .await
                    .expect("uncancelled Auto call reuses the untouched request state"),
                super::CoreResult::Final(super::FinalCoreResult::ToolsList { .. })
            ));

            let mut peer = super::AsyncWsServerTransport::from_upgraded(peer_io);
            let _ = peer
                .recv(&cx)
                .await
                .expect("peer receives initial discovery");
            let super::JsonRpcMessage::Request(tools) = peer
                .recv(&cx)
                .await
                .expect("peer receives only the uncancelled tools request")
            else {
                panic!("uncancelled Auto typed call must be a JSON-RPC request");
            };
            assert_eq!(tools.method, "tools/list");
            assert_eq!(tools.id, Some(super::RequestId::Number(2)));
            client
                .close(&cx)
                .await
                .expect("close Auto cancellation fixture");
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_websocket_uses_a_fresh_transport_after_method_not_found() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (first_client_io, mut first_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut first_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"peer-specific refusal text"}}"#,
            )
            .await;
            let (legacy_client_io, mut legacy_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"fresh-legacy","version":"1.0"}}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{"completion":{"values":["staging"],"total":1,"hasMore":false}}}"#,
            )
            .await;

            let factory_calls = Arc::new(AtomicUsize::new(0));
            let factory_calls_for_factory = Arc::clone(&factory_calls);
            let mut transports = VecDeque::from([
                super::AsyncWsClientTransport::from_upgraded(first_client_io),
                super::AsyncWsClientTransport::from_upgraded(legacy_client_io),
            ]);
            let mut client = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    factory_calls_for_factory.fetch_add(1, Ordering::SeqCst);
                    let transport = transports.pop_front();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "Auto exceeded its two fresh transport attempts",
                            )
                        })
                    }
                })
                .await
                .expect("public Auto facade retries only on a fresh exact legacy transport");

            assert_eq!(
                client.selected_protocol_era(),
                super::ProtocolEra::Legacy2024
            );
            assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
            let response = client
                .complete(
                    &cx,
                    super::CompletionParams {
                        reference: super::CompletionReference::Prompt {
                            name: "deploy".to_owned(),
                        },
                        argument: super::FinalCompletionArgument {
                            name: "environment".to_owned(),
                            value: "sta".to_owned(),
                        },
                        context: None,
                    },
                )
                .await
                .expect("Auto wrapper preserves its selected exact-legacy completion result");
            assert!(matches!(
                response,
                super::CoreResult::Legacy(super::LegacyCoreResult::Completion(_))
            ));

            let mut peer = super::AsyncWsServerTransport::from_upgraded(legacy_peer_io);
            let _ = peer
                .recv(&cx)
                .await
                .expect("peer receives legacy initialize");
            let _ = peer
                .recv(&cx)
                .await
                .expect("peer receives initialized notification");
            let super::JsonRpcMessage::Request(completion) = peer
                .recv(&cx)
                .await
                .expect("peer receives Auto wrapper request")
            else {
                panic!("Auto wrapper must send a JSON-RPC request");
            };
            assert_eq!(completion.method, "completion/complete");
            client
                .close(&cx)
                .await
                .expect("Auto wrapper forwards structural close");
        });
    }

    #[cfg(feature = "websocket-experimental")]
    fn facade_websocket_extension_events_configuration() -> (
        super::ExtensionId,
        super::ExtensionDescriptorRegistry,
        super::ClientExtensionDiscovery,
    ) {
        let (id, original, discovery) = facade_websocket_extension_configuration();
        let mut descriptor = original.descriptor(&id).unwrap().clone();
        descriptor.notification = Some(super::ExtensionNotificationDescriptor {
            name: "example/events".to_owned(),
            direction: super::ExtensionDirection::ServerToClient,
            activation_proof: None,
        });
        descriptor.stdio_correlation = Some(super::StdioCorrelationDescriptor {
            metadata_key: "com.example/request".to_owned(),
            methods: vec!["example/events".to_owned()],
            direction: super::ExtensionDirection::ServerToClient,
            codec: super::StdioCorrelationCodec::RequestId,
        });
        let mut registry = super::ExtensionDescriptorRegistry::new();
        registry.register(descriptor).unwrap();
        (id, registry, discovery)
    }

    #[cfg(feature = "websocket-experimental")]
    async fn write_facade_extension_event_responses(
        peer: &mut asupersync::net::tcp::VirtualTcpStream,
    ) {
        for source in [
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"extensions":{"com.example/facade":{"mode":"facade"}}},"ttlMs":0,"cacheScope":"private"}}"#,
            r#"{"jsonrpc":"2.0","method":"example/events","params":{"value":"first","_meta":{"com.example/request":2}}}"#,
            r#"{"jsonrpc":"2.0","method":"example/events","params":{"value":"second","_meta":{"com.example/request":2e0}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"result":{"echoed":{"input":"ok"}}}"#,
        ] {
            write_facade_server_text_frame(peer, source).await;
        }
    }

    #[cfg(feature = "websocket-experimental")]
    #[test]
    fn facade_modern_websocket_extension_delivers_owned_notifications() {
        run_test(|| async {
            let cx = super::Cx::current().unwrap();
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            write_facade_extension_event_responses(&mut peer_io).await;
            let (id, registry, discovery) = facade_websocket_extension_events_configuration();
            let mut client = super::modern::ClientBuilder::new()
                .extension_registry(registry, discovery, || {
                    accept_facade_websocket_extension_settings
                })
                .unwrap()
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(client_io),
                )
                .await
                .unwrap();
            let cancellation = super::McpRequestCancellation::new();
            let mut observed = Vec::new();
            let result = client
                .request_final_extension_with_notifications(
                    &cx,
                    &cancellation,
                    &id,
                    "example/facadeEcho",
                    serde_json::json!({"input": "ok"}),
                    &mut |notification| {
                        assert!(notification.id.is_none());
                        assert_eq!(notification.method, "example/events");
                        observed.push(notification.params.unwrap()["value"].clone());
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                observed,
                [serde_json::json!("first"), serde_json::json!("second")]
            );
            assert_eq!(result["echoed"]["input"], "ok");
            assert!(!cancellation.is_cancel_requested());
            assert!(cx.checkpoint().is_ok());
            client.close(&cx).await.unwrap();
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_modern_websocket_extension_delivers_owned_notifications() {
        run_test(|| async {
            let cx = super::Cx::current().unwrap();
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            write_facade_extension_event_responses(&mut peer_io).await;
            let (id, registry, discovery) = facade_websocket_extension_events_configuration();
            let mut transport = Some(super::AsyncWsClientTransport::from_upgraded(client_io));
            let mut client = super::auto::client_builder()
                .extension_registry(registry, discovery, || {
                    accept_facade_websocket_extension_settings
                })
                .unwrap()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let selected = transport.take();
                    async move {
                        selected.ok_or_else(|| {
                            super::McpError::internal_error("unexpected fallback transport")
                        })
                    }
                })
                .await
                .unwrap();
            assert_eq!(
                client.selected_protocol_era(),
                super::ProtocolEra::Modern2026
            );
            let cancellation = super::McpRequestCancellation::new();
            let mut observed = Vec::new();
            let result = client
                .request_final_extension_with_notifications(
                    &cx,
                    &cancellation,
                    &id,
                    "example/facadeEcho",
                    serde_json::json!({"input": "ok"}),
                    &mut |notification| {
                        assert!(notification.id.is_none());
                        assert_eq!(notification.method, "example/events");
                        observed.push(notification.params.unwrap()["value"].clone());
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                observed,
                [serde_json::json!("first"), serde_json::json!("second")]
            );
            assert_eq!(result["echoed"]["input"], "ok");
            assert!(!cancellation.is_cancel_requested());
            assert!(cx.checkpoint().is_ok());
            client.close(&cx).await.unwrap();
        });
    }

    #[cfg(feature = "websocket-experimental")]
    #[test]
    fn facade_modern_websocket_final_extension_uses_bilateral_registry() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"extensions":{"com.example/facade":{"mode":"facade"}}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"facade-extension","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{"echoed":{"input":"ok"}}}"#,
            )
            .await;
            let (extension_id, registry, discovery) = facade_websocket_extension_configuration();
            let mut client = super::modern::ClientBuilder::new()
                .extension_registry(registry, discovery, || {
                    accept_facade_websocket_extension_settings
                })
                .expect("facade freezes the bilateral extension registry")
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(client_io),
                )
                .await
                .expect("public modern facade completes extension discovery");
            let result = client
                .request_final_extension(
                    &cx,
                    &extension_id,
                    "example/facadeEcho",
                    serde_json::json!({"input": "ok"}),
                )
                .await
                .expect("public modern facade forwards the admitted extension request");
            assert_eq!(result["echoed"]["input"], "ok");

            let mut peer = super::AsyncWsServerTransport::from_upgraded(peer_io);
            let super::JsonRpcMessage::Request(discover) = peer
                .recv(&cx)
                .await
                .expect("peer receives facade discovery")
            else {
                panic!("facade discovery must be a request");
            };
            assert_eq!(discover.method, "server/discover");
            assert_eq!(
                discover.params.expect("discovery has params")["_meta"]
                    [super::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"]["com.example/facade"],
                serde_json::json!({"mode": "facade"})
            );
            let super::JsonRpcMessage::Request(extension) = peer
                .recv(&cx)
                .await
                .expect("peer receives the facade extension request")
            else {
                panic!("facade extension call must be a request");
            };
            assert_eq!(extension.method, "example/facadeEcho");
            assert_eq!(
                extension.params.expect("extension has params")["_meta"]
                    [super::FINAL_CLIENT_CAPABILITIES_META_KEY]["extensions"]["com.example/facade"],
                serde_json::json!({"mode": "facade"})
            );
            client
                .close(&cx)
                .await
                .expect("close public modern facade client");
            assert!(matches!(
                peer.recv(&cx).await,
                Err(super::TransportError::Closed)
            ));
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn rh5_facade_auto_legacy_rejects_final_extension_without_legacy_contact() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (modern_client_io, mut modern_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut modern_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"modern discovery refused"}}"#,
            )
            .await;
            let (legacy_client_io, legacy_peer_io) = facade_async_websocket_pair();
            let mut legacy_peer_io = legacy_peer_io;
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"facade-legacy","version":"1.0"}}}"#,
            )
            .await;
            let (extension_id, registry, discovery) = facade_websocket_extension_configuration();
            let mut transports = VecDeque::from([
                super::AsyncWsClientTransport::from_upgraded(modern_client_io),
                super::AsyncWsClientTransport::from_upgraded(legacy_client_io),
            ]);
            let mut client = super::auto::client_builder()
                .extension_registry(registry, discovery, || {
                    accept_facade_websocket_extension_settings
                })
                .expect("Auto facade freezes the extension registry before discovery")
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let transport = transports.pop_front();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "Auto attempted an unexpected third transport",
                            )
                        })
                    }
                })
                .await
                .expect("Auto facade reaches a fresh exact legacy connection");
            assert_eq!(
                client.selected_protocol_era(),
                super::ProtocolEra::Legacy2024
            );
            let error = client
                .request_final_extension(
                    &cx,
                    &extension_id,
                    "example/facadeEcho",
                    serde_json::json!({"input": "forbidden"}),
                )
                .await
                .expect_err("exact legacy Auto selection rejects a final extension before contact");
            assert_eq!(error.code, super::McpErrorCode::InvalidParams);
            let cancellation = super::McpRequestCancellation::new();
            let mut events = 0;
            let error = client
                .request_final_extension_with_notifications(
                    &cx,
                    &cancellation,
                    &extension_id,
                    "example/facadeEcho",
                    serde_json::json!({"input": "also-forbidden"}),
                    &mut |_| {
                        events += 1;
                        Ok(())
                    },
                )
                .await
                .expect_err("the notification-aware API retains the exact-2024 boundary");
            assert_eq!(error.code, super::McpErrorCode::InvalidParams);
            assert_eq!(events, 0);
            assert!(!cancellation.is_cancel_requested());
            client
                .close(&cx)
                .await
                .expect("close Auto facade after no-contact rejection");

            let mut legacy_peer = super::AsyncWsServerTransport::from_upgraded(legacy_peer_io);
            let super::JsonRpcMessage::Request(initialize) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives exact legacy initialization")
            else {
                panic!("exact legacy lifecycle starts with initialize");
            };
            assert_eq!(initialize.method, "initialize");
            let super::JsonRpcMessage::Request(initialized) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives exact legacy initialized notification")
            else {
                panic!("exact legacy lifecycle sends initialized notification");
            };
            assert_eq!(initialized.method, "notifications/initialized");
            assert!(matches!(
                legacy_peer.recv(&cx).await,
                Err(super::TransportError::Closed)
            ));
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_pinned_websocket_wrappers_send_requests_after_their_handshakes() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");

            let (modern_client_io, mut modern_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut modern_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-wrapper","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut modern_peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
            )
            .await;
            let mut modern_client = super::modern::ClientBuilder::new()
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(modern_client_io),
                )
                .await
                .expect("ModernOnly wrapper completes final discovery");
            let _ = modern_client
                .request_with_raw_result(
                    &cx,
                    "tools/list",
                    Some(serde_json::json!({
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }
                    })),
                )
                .await
                .expect("ModernOnly wrapper sends an admitted request");
            let mut modern_peer = super::AsyncWsServerTransport::from_upgraded(modern_peer_io);
            let _ = modern_peer
                .recv(&cx)
                .await
                .expect("peer receives final discovery");
            let super::JsonRpcMessage::Request(request) = modern_peer
                .recv(&cx)
                .await
                .expect("peer receives ModernOnly wrapper request")
            else {
                panic!("ModernOnly wrapper must send a JSON-RPC request");
            };
            assert_eq!(request.method, "tools/list");
            assert_eq!(
                modern_client.selected_protocol_era(),
                super::ProtocolEra::Modern2026
            );
            modern_client
                .close(&cx)
                .await
                .expect("ModernOnly wrapper forwards structural close");

            let (legacy_client_io, mut legacy_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"legacy-wrapper","version":"1.0"}}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{"completion":{"values":["staging"],"total":1,"hasMore":false}}}"#,
            )
            .await;
            let mut legacy_client = super::legacy_2024::ClientBuilder::new()
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(legacy_client_io),
                )
                .await
                .expect("LegacyOnly wrapper completes exact initialization");
            let completion = legacy_client
                .complete(
                    &cx,
                    super::legacy_2024::LegacyCompletionParams {
                        reference: super::legacy_2024::LegacyCompletionReference::Prompt {
                            name: "deploy".to_owned(),
                        },
                        argument: super::legacy_2024::LegacyCompletionArgument {
                            name: "environment".to_owned(),
                            value: "sta".to_owned(),
                        },
                        meta: None,
                    },
                )
                .await
                .expect("LegacyOnly wrapper returns its exact completion result");
            assert_eq!(completion.completion.values, vec!["staging"]);
            let mut legacy_peer = super::AsyncWsServerTransport::from_upgraded(legacy_peer_io);
            let _ = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives exact initialize");
            let _ = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives exact initialized notification");
            let super::JsonRpcMessage::Request(completion) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives LegacyOnly wrapper request")
            else {
                panic!("LegacyOnly wrapper must send a JSON-RPC request");
            };
            assert_eq!(completion.method, "completion/complete");
            assert_eq!(
                legacy_client.protocol_policy(),
                super::legacy_2024::ProtocolPolicy::LegacyOnly
            );
            assert_eq!(
                legacy_client.protocol_version(),
                super::legacy_2024::LEGACY_PROTOCOL_VERSION
            );
            legacy_client
                .close(&cx)
                .await
                .expect("LegacyOnly wrapper forwards structural close");
        });
    }

    #[cfg(feature = "websocket-experimental")]
    #[test]
    fn facade_websocket_modern_inspection_lifecycle() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern-inspect","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            let mut client = super::modern::ClientBuilder::new()
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(client_io),
                )
                .await
                .expect("ModernOnly wrapper completes final discovery");
            assert!(!client.is_closed());
            assert!(!client.has_pending_protocol_work());

            client
                .close(&cx)
                .await
                .expect("ModernOnly wrapper forwards structural close");
            assert!(client.is_closed());
            assert!(!client.has_pending_protocol_work());

            let mut peer = super::AsyncWsServerTransport::from_upgraded(peer_io);
            let _ = peer.recv(&cx).await.expect("peer receives final discovery");
            assert!(matches!(
                peer.recv(&cx).await,
                Err(super::TransportError::Closed)
            ));
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_websocket_auto_and_legacy_logging_core_and_inspection_parity() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");

            // 1. Auto-selected Modern2026 WebSocket session: positive modern
            //    log-level + request_final_core_with_cancellation + inspection,
            //    plus RH-5 planted negative rejecting set_legacy_log_level.
            let (modern_client_io, mut modern_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut modern_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"auto-modern-ws","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut modern_peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            let mut modern_transports =
                VecDeque::from([super::AsyncWsClientTransport::from_upgraded(
                    modern_client_io,
                )]);
            let mut auto_modern = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let transport = modern_transports.pop_front();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "Auto attempted an unexpected second transport",
                            )
                        })
                    }
                })
                .await
                .expect("Auto facade negotiates Modern2026 over WebSocket");
            assert_eq!(
                auto_modern.selected_protocol_era(),
                super::ProtocolEra::Modern2026
            );
            assert!(!auto_modern.is_closed());
            assert!(!auto_modern.has_pending_protocol_work());

            let wrong_era_err = auto_modern
                .set_legacy_log_level(&cx, super::LogLevel::Warning)
                .await
                .expect_err("Auto modern WS session must reject exact-2024 logging/setLevel");
            assert_eq!(wrong_era_err.code, super::McpErrorCode::InvalidParams);
            assert!(!auto_modern.is_closed());
            assert!(!auto_modern.has_pending_protocol_work());

            auto_modern
                .set_log_level(super::LoggingLevel::Debug)
                .expect("Auto modern WS session accepts modern request logLevel");
            let cancellation = super::McpRequestCancellation::new();
            let core_result = auto_modern
                .request_final_core_with_cancellation(
                    &cx,
                    &cancellation,
                    "tools/list",
                    serde_json::json!({}),
                )
                .await
                .expect("Auto modern WS session forwards request_final_core_with_cancellation");
            let super::FinalCoreResult::ToolsList { result, .. } = core_result else {
                panic!("expected FinalCoreResult::ToolsList");
            };
            assert!(result.payload.tools.is_empty());
            assert!(!cancellation.is_cancel_requested());

            auto_modern
                .close(&cx)
                .await
                .expect("Auto modern WS session closes cleanly");
            assert!(auto_modern.is_closed());
            assert!(!auto_modern.has_pending_protocol_work());

            let mut modern_peer = super::AsyncWsServerTransport::from_upgraded(modern_peer_io);
            let super::JsonRpcMessage::Request(discover) = modern_peer
                .recv(&cx)
                .await
                .expect("peer receives Auto modern discovery")
            else {
                panic!("expected server/discover request");
            };
            assert_eq!(discover.method, "server/discover");
            let super::JsonRpcMessage::Request(tools_list) = modern_peer
                .recv(&cx)
                .await
                .expect("peer receives tools/list with modern logLevel metadata")
            else {
                panic!("expected tools/list request");
            };
            assert_eq!(tools_list.method, "tools/list");
            let params = tools_list.params.expect("tools/list carries params");
            assert_eq!(
                params["_meta"][fastmcp_protocol::FINAL_LOG_LEVEL_META_KEY],
                serde_json::json!("debug")
            );
            assert!(matches!(
                modern_peer.recv(&cx).await,
                Err(super::TransportError::Closed)
            ));

            // 2. Auto-selected Legacy2024 WebSocket session: positive
            //    set_legacy_log_level + inspection, plus RH-5 planted negatives
            //    rejecting set_log_level and request_final_core_with_cancellation
            //    with zero extra wire contact.
            let (probe_client_io, mut probe_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut probe_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"modern discovery refused"}}"#,
            )
            .await;
            let (legacy_client_io, mut legacy_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"auto-legacy-ws","version":"1.0"}}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
            )
            .await;
            let mut legacy_transports = VecDeque::from([
                super::AsyncWsClientTransport::from_upgraded(probe_client_io),
                super::AsyncWsClientTransport::from_upgraded(legacy_client_io),
            ]);
            let mut auto_legacy = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    let transport = legacy_transports.pop_front();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "Auto attempted an unexpected third transport",
                            )
                        })
                    }
                })
                .await
                .expect("Auto facade falls back to exact 2024-11-05 over WebSocket");
            assert_eq!(
                auto_legacy.selected_protocol_era(),
                super::ProtocolEra::Legacy2024
            );
            assert!(!auto_legacy.is_closed());
            assert!(!auto_legacy.has_pending_protocol_work());

            let modern_log_err = auto_legacy
                .set_log_level(super::LoggingLevel::Debug)
                .expect_err("Auto legacy WS session must reject modern logLevel metadata");
            assert_eq!(modern_log_err.code, super::McpErrorCode::InvalidParams);
            let legacy_cancel = super::McpRequestCancellation::new();
            let modern_core_err = auto_legacy
                .request_final_core_with_cancellation(
                    &cx,
                    &legacy_cancel,
                    "tools/list",
                    serde_json::json!({}),
                )
                .await
                .expect_err("Auto legacy WS session must reject final core request");
            assert_eq!(modern_core_err.code, super::McpErrorCode::InvalidParams);
            assert!(!legacy_cancel.is_cancel_requested());

            auto_legacy
                .set_legacy_log_level(&cx, super::LogLevel::Warning)
                .await
                .expect("Auto legacy WS session forwards exact-2024 logging/setLevel");
            auto_legacy
                .close(&cx)
                .await
                .expect("Auto legacy WS session closes cleanly");
            assert!(auto_legacy.is_closed());
            assert!(!auto_legacy.has_pending_protocol_work());

            let mut legacy_peer = super::AsyncWsServerTransport::from_upgraded(legacy_peer_io);
            let super::JsonRpcMessage::Request(init_req) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives legacy initialize")
            else {
                panic!("expected initialize request");
            };
            assert_eq!(init_req.method, "initialize");
            let super::JsonRpcMessage::Request(init_notif) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives legacy notifications/initialized")
            else {
                panic!("expected notifications/initialized");
            };
            assert_eq!(init_notif.method, "notifications/initialized");
            let super::JsonRpcMessage::Request(set_level) = legacy_peer
                .recv(&cx)
                .await
                .expect("peer receives legacy logging/setLevel")
            else {
                panic!("expected logging/setLevel request");
            };
            assert_eq!(set_level.method, "logging/setLevel");
            assert_eq!(
                set_level.params.expect("logging/setLevel carries params")["level"],
                serde_json::json!("warning")
            );
            assert!(matches!(
                legacy_peer.recv(&cx).await,
                Err(super::TransportError::Closed)
            ));

            // 3. Pinned legacy_2024::WebSocketClient inspection lifecycle.
            let (pinned_legacy_io, mut pinned_legacy_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut pinned_legacy_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"pinned-legacy-inspect","version":"1.0"}}}"#,
            )
            .await;
            let mut pinned_legacy = super::legacy_2024::ClientBuilder::new()
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(pinned_legacy_io),
                )
                .await
                .expect("LegacyOnly wrapper completes exact initialization");
            assert!(!pinned_legacy.is_closed());
            assert!(!pinned_legacy.has_pending_protocol_work());
            pinned_legacy
                .close(&cx)
                .await
                .expect("LegacyOnly wrapper closes cleanly");
            assert!(pinned_legacy.is_closed());
            assert!(!pinned_legacy.has_pending_protocol_work());
        });
    }

    #[cfg(feature = "websocket-experimental")]
    #[test]
    fn facade_modern_websocket_mrtr_resource_and_prompt_return_typed_terminals() {
        run_test(|| async {
            use std::collections::{BTreeMap, HashMap};

            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (client_io, mut peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"facade-mrtr","version":"1.0"}},"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"requestState":"resource-round"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","contents":[],"ttlMs":0,"cacheScope":"private"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":4,"result":{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"requestState":"prompt-round"}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":5,"result":{"resultType":"complete","messages":[]}}"#,
            )
            .await;
            write_facade_server_text_frame(
                &mut peer_io,
                r#"{"jsonrpc":"2.0","id":6,"result":{"resultType":"complete","completion":{"values":["staging"],"total":1,"hasMore":false}}}"#,
            )
            .await;

            let mut client = super::modern::ClientBuilder::new()
                .capabilities(
                    serde_json::from_value(serde_json::json!({"roots": {}}))
                        .expect("the manual roots responder capability is valid"),
                )
                .connect_websocket_with_cx(
                    &cx,
                    super::AsyncWsClientTransport::from_upgraded(client_io),
                )
                .await
                .expect("facade modern WebSocket discovery completes");
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            let resource = client
                .read_resource_with_mrtr_retry(&cx, deadline, "file:///typed.txt", |_| {
                    Ok(BTreeMap::from([(
                        "roots".to_owned(),
                        serde_json::json!({"roots": []}),
                    )]))
                })
                .await
                .expect("resource MRTR returns only a typed terminal payload");
            assert!(resource.contents.is_empty());
            let prompt = client
                .get_prompt_with_mrtr_retry(&cx, deadline, "typed-prompt", HashMap::new(), |_| {
                    Ok(BTreeMap::from([(
                        "roots".to_owned(),
                        serde_json::json!({"roots": []}),
                    )]))
                })
                .await
                .expect("prompt MRTR returns only a typed terminal payload");
            assert!(prompt.messages.is_empty());
            let completion = client
                .complete(
                    &cx,
                    super::modern::CompletionParams {
                        reference: super::modern::CompletionReference::Prompt {
                            name: "typed-prompt".to_owned(),
                        },
                        argument: super::FinalCompletionArgument {
                            name: "environment".to_owned(),
                            value: "sta".to_owned(),
                        },
                        context: None,
                    },
                )
                .await
                .expect("typed modern WebSocket completion returns its final payload");
            assert_eq!(completion.completion.values, vec!["staging".to_owned()]);
            assert_eq!(
                completion.completion.total,
                Some(super::JsonInteger::from(1_i64))
            );
            assert_eq!(completion.completion.has_more, Some(false));
            client.close(&cx).await.expect("facade MRTR client closes");
        });
    }

    #[cfg(all(feature = "legacy-2024-11-05", feature = "websocket-experimental"))]
    #[test]
    fn facade_auto_websocket_same_refusal_text_with_non_method_not_found_does_not_retry() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            let (first_client_io, mut first_peer_io) = facade_async_websocket_pair();
            write_facade_server_text_frame(
                &mut first_peer_io,
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"peer-specific refusal text"}}"#,
            )
            .await;

            let factory_calls = Arc::new(AtomicUsize::new(0));
            let factory_calls_for_factory = Arc::clone(&factory_calls);
            let mut first_transport = Some(super::AsyncWsClientTransport::from_upgraded(
                first_client_io,
            ));
            let error = super::auto::client_builder()
                .connect_websocket_auto_with_cx(&cx, move |_| {
                    factory_calls_for_factory.fetch_add(1, Ordering::SeqCst);
                    let transport = first_transport.take();
                    async move {
                        transport.ok_or_else(|| {
                            super::McpError::internal_error(
                                "non-eligible refusal must not request a fresh transport",
                            )
                        })
                    }
                })
                .await
                .err()
                .expect("only JSON-RPC MethodNotFound may trigger the Auto retry");

            assert_eq!(error.code, super::McpErrorCode::InvalidRequest);
            assert_eq!(factory_calls.load(Ordering::SeqCst), 1);
        });
    }

    #[cfg(all(not(feature = "legacy-2024-11-05"), feature = "websocket-experimental"))]
    #[test]
    fn facade_no_default_client_is_modern_only_and_legacy_plans_do_not_contact_websocket_factory() {
        run_test(|| async {
            let cx = super::Cx::current().expect("test runtime installs caller context");
            assert_eq!(
                super::ClientBuilder::new()
                    .selected_protocol_plan()
                    .policy(),
                super::ProtocolPolicy::ModernOnly
            );

            for policy in [
                super::ProtocolPolicy::Auto,
                super::ProtocolPolicy::LegacyOnly,
            ] {
                let factory_calls = Arc::new(AtomicUsize::new(0));
                let factory_calls_for_factory = Arc::clone(&factory_calls);
                let error = super::ClientBuilder::new()
                    .protocol_plan(super::ClientProtocolPlan::websocket(policy))
                    .connect_websocket_auto_with_cx::<asupersync::net::tcp::VirtualTcpStream, _, _>(
                        &cx,
                        move |_| {
                            factory_calls_for_factory.fetch_add(1, Ordering::SeqCst);
                            async {
                                Err::<
                                    super::AsyncWsClientTransport<
                                        asupersync::net::tcp::VirtualTcpStream,
                                    >,
                                    super::McpError,
                                >(super::McpError::internal_error(
                                    "feature-off WebSocket factory must not run",
                                ))
                            }
                        },
                    )
                    .await
                    .expect_err("feature-off Auto and legacy plans must reject before contact");

                assert_eq!(error.code, super::McpErrorCode::InvalidParams);
                assert!(
                    error
                        .message
                        .contains("FeatureUnavailable: legacy-2024-11-05 is compiled out"),
                    "{policy:?} must fail at feature admission"
                );
                assert_eq!(factory_calls.load(Ordering::SeqCst), 0);
            }
        });
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn facade_component_namespaces_and_era_modules_cover_the_complete_surface() {
        let _: Option<super::client::FinalResultCache> = None;
        let _: Option<super::core::ProtocolLimits> = None;
        let _: Option<super::protocol::uri_template::UriTemplate> = None;
        let _: Option<super::server::ServerLaunchPolicyError> = None;
        let _: Option<super::transport::ModernSseDecoder> = None;
        #[cfg(feature = "testing-lab")]
        let _: Option<super::asupersync::Cx> = None;
        let _: Option<super::serde_json::Value> = None;

        let _: Option<super::legacy_2024::InitializeParams> = None;
        let _: Option<super::modern::FinalCallToolParams> = None;
    }

    #[test]
    fn final_cache_api_is_reexported_from_root_modern_and_prelude() {
        use super::{
            CachePartitionKey, DEFAULT_FINAL_CACHE_CAPACITY, DEFAULT_FINAL_CACHE_MAX_BYTES,
            FinalCacheGeneration, FinalCacheInsert, FinalCacheKey, FinalCacheLookup,
            FinalCacheMiss, FinalCacheResultSet, FinalCacheStats, FinalCacheTtlDiagnostic,
            FinalResultCache, MAX_FINAL_CACHE_CAPACITY, MAX_FINAL_CACHE_MAX_BYTES, modern, prelude,
        };

        let _: Option<CachePartitionKey> = None;
        let _: Option<FinalCacheGeneration> = None;
        let _: Option<FinalCacheInsert> = None;
        let _: Option<FinalCacheKey> = None;
        let _: Option<FinalCacheLookup> = None;
        let _: Option<FinalCacheMiss> = None;
        let _: Option<FinalCacheResultSet> = None;
        let _: Option<FinalCacheStats> = None;
        let _: Option<FinalCacheTtlDiagnostic> = None;
        let _: Option<FinalResultCache> = None;
        let _: usize = DEFAULT_FINAL_CACHE_CAPACITY;
        let _: usize = DEFAULT_FINAL_CACHE_MAX_BYTES;
        let _: usize = MAX_FINAL_CACHE_CAPACITY;
        let _: usize = MAX_FINAL_CACHE_MAX_BYTES;

        let _: Option<modern::CachePartitionKey> = None;
        let _: Option<modern::FinalCacheGeneration> = None;
        let _: Option<modern::FinalCacheInsert> = None;
        let _: Option<modern::FinalCacheKey> = None;
        let _: Option<modern::FinalCacheLookup> = None;
        let _: Option<modern::FinalCacheMiss> = None;
        let _: Option<modern::FinalCacheResultSet> = None;
        let _: Option<modern::FinalCacheStats> = None;
        let _: Option<modern::FinalCacheTtlDiagnostic> = None;
        let _: Option<modern::FinalResultCache> = None;
        let _: usize = modern::DEFAULT_FINAL_CACHE_CAPACITY;
        let _: usize = modern::DEFAULT_FINAL_CACHE_MAX_BYTES;
        let _: usize = modern::MAX_FINAL_CACHE_CAPACITY;
        let _: usize = modern::MAX_FINAL_CACHE_MAX_BYTES;

        let _: Option<prelude::CachePartitionKey> = None;
        let _: Option<prelude::FinalCacheGeneration> = None;
        let _: Option<prelude::FinalCacheInsert> = None;
        let _: Option<prelude::FinalCacheKey> = None;
        let _: Option<prelude::FinalCacheLookup> = None;
        let _: Option<prelude::FinalCacheMiss> = None;
        let _: Option<prelude::FinalCacheResultSet> = None;
        let _: Option<prelude::FinalCacheStats> = None;
        let _: Option<prelude::FinalCacheTtlDiagnostic> = None;
        let _: Option<prelude::FinalResultCache> = None;
        let _: usize = prelude::DEFAULT_FINAL_CACHE_CAPACITY;
        let _: usize = prelude::DEFAULT_FINAL_CACHE_MAX_BYTES;
        let _: usize = prelude::MAX_FINAL_CACHE_CAPACITY;
        let _: usize = prelude::MAX_FINAL_CACHE_MAX_BYTES;
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn final_task_watch_api_is_reexported_from_root_modern_and_prelude() {
        use super::{FinalTaskHandle, FinalTaskWatch, FinalTaskWatchEvent, modern, prelude};

        let _: Option<FinalTaskHandle> = None;
        let _: Option<FinalTaskWatch<'_, '_>> = None;
        let _: Option<FinalTaskWatchEvent> = None;

        let _: Option<modern::FinalTaskHandle> = None;
        let _: Option<modern::FinalTaskWatch<'_, '_>> = None;
        let _: Option<modern::FinalTaskWatchEvent> = None;

        let _: Option<prelude::FinalTaskHandle> = None;
        let _: Option<prelude::FinalTaskWatch<'_, '_>> = None;
        let _: Option<prelude::FinalTaskWatchEvent> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn facade_reexports_rfc6570_and_era_selected_cancellation_types() {
        use super::{
            CancellationWireMessage, TemplateValue, TemplateValues, UriTemplate, auto, legacy_2024,
            modern, prelude,
        };

        let template = UriTemplate::parse("https://example.test/{path}{?query}")
            .expect("facade URI template parses");
        let mut values = TemplateValues::new();
        values.insert("path".to_owned(), TemplateValue::scalar("reports/2026"));
        values.insert("query".to_owned(), TemplateValue::scalar("open"));
        assert_eq!(
            template.expand(&values).expect("facade template expands"),
            "https://example.test/reports%2F2026?query=open"
        );

        let _: Option<modern::UriTemplate> = None;
        let _: Option<auto::UriTemplate> = None;
        let _: Option<prelude::UriTemplate> = None;
        let _: Option<CancellationWireMessage> = None;
        let _: Option<legacy_2024::CancellationWireMessage> = None;
        let _: Option<prelude::CancellationWireMessage> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn prelude_reexports_client_timeout_configuration_surface() {
        use super::prelude::{
            Client, ClientBuilder, ClientHttpNegotiation, ClientSession, CompleteResult,
            HttpClient, HttpClientError, McpConfig, ModernHttpRequest, RequestTimeoutPolicy,
            RequestTimeoutSource, legacy_2024, modern,
        };

        let _: ClientBuilder = Client::builder();
        let policy = RequestTimeoutPolicy::new(Duration::from_secs(3), Duration::from_secs(7))
            .expect("prelude timeout policy must validate");

        assert_eq!(policy.idle_timeout(), Duration::from_secs(3));
        assert_eq!(policy.absolute_timeout(), Duration::from_secs(7));
        let source: RequestTimeoutSource = RequestTimeoutSource::Idle;
        assert!(matches!(source, RequestTimeoutSource::Idle));
        let _ = std::mem::size_of::<ClientSession>();
        let _: Option<ClientHttpNegotiation> = None;
        let _: Option<CompleteResult<()>> = None;
        assert_eq!(McpConfig::new().server_names(), [] as [&str; 0]);
        assert!(
            ModernHttpRequest::new(
                "https://mcp.example.test/mcp",
                b"{}".to_vec(),
                modern::PROTOCOL_VERSION,
                modern::SERVER_DISCOVER_METHOD,
                None,
            )
            .is_ok()
        );

        let _: Option<modern::FinalCallToolParams> = None;
        let _: Option<modern::FinalCallToolResult> = None;
        let _: Option<modern::ClientInfo> = None;
        let _: Option<modern::RequestId> = None;
        let _: Option<modern::HttpClient> = None;
        let _: Option<modern::MrtrExchangeRegistry> = None;
        let _: Option<legacy_2024::CallToolParams> = None;
        let _: Option<HttpClient> = None;
        let _: Option<HttpClientError> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn facade_exports_lifecycle_owning_http_client_types_in_every_client_surface() {
        use super::{HttpClient, HttpClientError, auto, legacy_2024, modern};

        let _: Option<HttpClient> = None;
        let _: Option<HttpClientError> = None;
        let _: Option<auto::HttpClient> = None;
        let _: Option<auto::HttpClientError> = None;
        let _: Option<modern::HttpClient> = None;
        let _: Option<modern::HttpClientConnectError> = None;
        let _: Option<legacy_2024::HttpClient> = None;
        let _: Option<legacy_2024::HttpClientError> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn api_01_public_auto_and_modern_surfaces_compile() {
        use super::{auto, modern};

        let auto_builder = auto::client_builder();
        assert_eq!(
            auto_builder.selected_protocol_plan().policy(),
            auto::ProtocolPolicy::Auto
        );
        let auto_server = auto::server_builder("auto-facade", "1.0")
            .http_config(super::HttpServerConfig::new().mcp_path("/mcp"))
            .without_stats()
            .request_timeout(1)
            .list_page_size(1)
            .strict_input_validation(true)
            .resource_subscriptions()
            .instructions("auto facade server")
            .without_banner()
            .build();
        assert_eq!(auto_server.protocol_policy(), auto::ProtocolPolicy::Auto);
        let _: auto::Server = auto_server;

        let explicit_modern_builder = modern::client_builder();
        assert_eq!(
            explicit_modern_builder.protocol_policy(),
            modern::ModernOnly
        );
        let _: modern::ClientBuilder = explicit_modern_builder;

        let explicit_modern_server_builder = modern::server_builder("final-only", "1.0.0");
        assert_eq!(
            explicit_modern_server_builder.protocol_policy(),
            modern::ModernOnly
        );
        let _: modern::Server = explicit_modern_server_builder.build();

        let _: Option<modern::ServerBuilder> = None;
        let _: Option<modern::ServerDiscoverRequest> = None;
        let _: Option<modern::ExtensionDescriptorRegistry> = None;
        let _: Option<modern::Cx> = None;
        assert_eq!(modern::PROTOCOL_VERSION, "2026-07-28");
    }

    /// A child-process worker used by the parent test below. It never changes
    /// the parent process environment, so it remains sound under parallel
    /// test execution.
    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn sealed_facade_server_builders_ignore_protocol_policy_environment() {
        const WORKER_ENV: &str = "FASTMCP_FACADE_FIXED_POLICY_WORKER";

        if std::env::var_os(WORKER_ENV).is_some() {
            use super::{auto, legacy_2024, modern};

            assert!(
                std::env::var_os("FASTMCP_PROTOCOL_POLICY").is_some(),
                "each worker must receive its launch-policy override"
            );

            let auto_server = auto::server_builder("auto-fixed", "1.0").build();
            assert_eq!(auto_server.protocol_policy(), auto::ProtocolPolicy::Auto);

            let modern_server = modern::server_builder("modern-fixed", "1.0").build();
            assert_eq!(modern_server.protocol_policy(), modern::ModernOnly);

            let legacy_server = legacy_2024::server_builder("legacy-fixed", "1.0").build();
            assert_eq!(
                legacy_server.protocol_policy(),
                legacy_2024::ProtocolPolicy::LegacyOnly
            );
            return;
        }

        let current_test_exe =
            std::env::current_exe().expect("the Rust test harness exposes its executable path");
        for launch_policy in ["auto", "modern-only", "legacy-only"] {
            let status = std::process::Command::new(&current_test_exe)
                .args([
                    "--exact",
                    "tests::sealed_facade_server_builders_ignore_protocol_policy_environment",
                    "--nocapture",
                ])
                .env(WORKER_ENV, "1")
                .env("FASTMCP_PROTOCOL_POLICY", launch_policy)
                .env("RUST_TEST_THREADS", "1")
                .status()
                .expect("the isolated facade-policy test worker starts");
            assert!(
                status.success(),
                "sealed facade builders must ignore FASTMCP_PROTOCOL_POLICY={launch_policy}"
            );
        }
    }

    #[test]
    #[cfg(feature = "apps")]
    fn modern_facade_server_builder_forwards_final_only_mcp_apps_ui_resources() {
        use super::modern;

        let resource = modern::McpAppsUiResource::try_new(
            modern::AbsoluteUri::parse("ui://facade/dashboard").expect("facade UI URI is absolute"),
            "facade-dashboard",
            "<main>facade</main>",
        )
        .expect("facade UI document is valid");
        let server = modern::server_builder("facade-ui", "1.0")
            .mcp_apps()
            .expect("facade Apps opt-in succeeds")
            .mcp_apps_ui_resource(resource.clone())
            .expect("facade forwards the final-only UI resource")
            .build();
        let discovery = serde_json::to_value(
            server
                .server_discovery()
                .expect("facade UI server has final discovery"),
        )
        .expect("facade UI discovery serializes");
        assert_eq!(
            discovery["capabilities"]["extensions"]["io.modelcontextprotocol/ui"],
            serde_json::json!({})
        );
        assert_eq!(
            discovery["capabilities"]["resources"],
            serde_json::json!({"listChanged": true})
        );

        let error = match modern::server_builder("facade-ui", "1.0").mcp_apps_ui_resource(resource)
        {
            Ok(_) => panic!("changing only the missing facade Apps opt-in must reject"),
            Err(error) => error,
        };
        assert_eq!(error.code, super::McpErrorCode::InvalidRequest);
    }

    #[test]
    fn facade_template_catalog_accepts_full_rfc6570_and_rejects_malformed_syntax() {
        let definition: super::FinalResourceTemplate = serde_json::from_value(serde_json::json!({
            "uriTemplate": "mcp://facade/{first}{second}{?filters*}",
            "name": "facade-catalog",
            "title": "Facade catalog",
            "_meta": {"com.example/catalog": {"retained": true}},
        }))
        .unwrap();
        let child = super::modern::server_builder("child", "1.0")
            .resource_template(definition.clone())
            .try_build()
            .expect("the modern facade accepts advertised non-reversible templates");
        let mounted = super::modern::server_builder("parent", "1.0")
            .mount(child, Some("catalog"))
            .try_build()
            .expect("namespaced facade mounting preserves advertised template identities");
        let discovery = serde_json::to_value(mounted.server_discovery().unwrap()).unwrap();
        assert!(discovery["capabilities"]["resources"].is_object());

        let mut malformed = definition.clone();
        malformed.uri_template.push('{');
        assert!(
            super::modern::server_builder("invalid", "1.0")
                .resource_template(malformed.clone())
                .try_build()
                .is_err()
        );

        #[cfg(feature = "legacy-2024-11-05")]
        {
            let child = super::auto::server_builder("child", "1.0")
                .resource_template(definition)
                .try_build()
                .expect("the Auto facade retains the modern full-grammar catalog");
            let mounted = super::auto::server_builder("parent", "1.0")
                .mount(child, Some("catalog"))
                .try_build()
                .expect("Auto facade mounting does not require a reverse matcher");
            let discovery = serde_json::to_value(mounted.server_discovery().unwrap()).unwrap();
            assert!(discovery["capabilities"]["resources"].is_object());
            assert!(
                super::auto::server_builder("invalid", "1.0")
                    .resource_template(malformed)
                    .try_build()
                    .is_err()
            );
        }
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn modern_facade_server_builder_forwards_target_completion_providers() {
        use std::collections::HashMap;

        use super::modern;

        struct FacadeCompletion;

        impl super::CompletionHandler for FacadeCompletion {
            fn complete_legacy(
                &self,
                _ctx: &super::McpContext,
                _params: super::legacy_2024::LegacyCompletionParams,
            ) -> super::McpResult<super::legacy_2024::CompletionValues> {
                Ok(super::legacy_2024::CompletionValues {
                    values: vec!["legacy".to_owned()],
                    total: Some(1),
                    has_more: Some(false),
                })
            }

            fn complete_final(
                &self,
                _ctx: &super::McpContext,
                _params: super::FinalCompletionParams,
            ) -> super::McpResult<super::FinalCompletionValues> {
                Ok(super::FinalCompletionValues {
                    values: vec!["final".to_owned()],
                    total: Some(super::JsonInteger::from(1_i64)),
                    has_more: Some(false),
                })
            }
        }

        struct FacadePrompt;

        impl super::PromptHandler for FacadePrompt {
            fn definition(&self) -> super::Prompt {
                super::Prompt {
                    name: "facade-prompt".to_owned(),
                    description: None,
                    arguments: Vec::new(),
                    icon: None,
                    version: None,
                    tags: Vec::new(),
                }
            }

            fn get(
                &self,
                _ctx: &super::McpContext,
                _arguments: HashMap<String, String>,
            ) -> super::McpResult<Vec<super::PromptMessage>> {
                Ok(Vec::new())
            }
        }

        let prompt_server = modern::server_builder("facade", "1.0")
            .prompt(FacadePrompt)
            .prompt_completion_handler("facade-prompt", FacadeCompletion)
            .build();
        let prompt_discovery = serde_json::to_value(
            prompt_server
                .server_discovery()
                .expect("the prompt provider facade server discovers"),
        )
        .expect("discovery serializes");
        assert_eq!(
            prompt_discovery["capabilities"]["completions"],
            serde_json::json!({}),
            "the modern facade forwards an admitted prompt-specific provider"
        );

        let template_uri = "mcp://facade/{id:3}";
        let template_server = modern::server_builder("facade", "1.0")
            .resource_template(super::FinalResourceTemplate {
                uri_template: template_uri.to_owned(),
                name: "facade-template".to_owned(),
                title: None,
                description: None,
                icons: None,
                mime_type: None,
                annotations: None,
                meta: None,
            })
            .resource_template_completion_handler(template_uri, FacadeCompletion)
            .build();
        let template_discovery = serde_json::to_value(
            template_server
                .server_discovery()
                .expect("the template provider facade server discovers"),
        )
        .expect("discovery serializes");
        assert_eq!(
            template_discovery["capabilities"]["completions"],
            serde_json::json!({}),
            "the modern facade forwards an admitted template-specific provider"
        );
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn api_01_exact_2024_surface_remains_explicit_and_available() {
        use super::legacy_2024;

        let partition = legacy_2024::LegacyAuthenticatedPeerPartition::from_authenticated_transport(
            [0_u8; legacy_2024::LegacyAuthenticatedPeerPartition::BYTE_LEN],
        );
        let binding = legacy_2024::LegacyPeerBinding::from_authenticated_transport(partition, 7);

        assert_eq!(binding.generation(), 7);
        assert_eq!(legacy_2024::PROTOCOL_VERSION, "2024-11-05");
        let _: Option<legacy_2024::InitializeParams> = None;
        let _: Option<legacy_2024::CallToolParams> = None;
        let _: Option<legacy_2024::Legacy2024Lifecycle> = None;
        let _: Option<legacy_2024::LegacySseMessagePost> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn exact_legacy_result_item_vocabulary_matches_result_fields() {
        use super::legacy_2024;

        fn call_tool_items(result: legacy_2024::CallToolResult) -> Vec<legacy_2024::LegacyContent> {
            result.content
        }

        fn read_resource_items(
            result: legacy_2024::ReadResourceResult,
        ) -> Vec<legacy_2024::LegacyResourceContent> {
            result.contents
        }

        fn get_prompt_items(
            result: legacy_2024::GetPromptResult,
        ) -> Vec<legacy_2024::LegacyPromptMessage> {
            result.messages
        }

        let _: fn(legacy_2024::CallToolResult) -> Vec<legacy_2024::LegacyContent> = call_tool_items;
        let _: fn(legacy_2024::ReadResourceResult) -> Vec<legacy_2024::LegacyResourceContent> =
            read_resource_items;
        let _: fn(legacy_2024::GetPromptResult) -> Vec<legacy_2024::LegacyPromptMessage> =
            get_prompt_items;

        let _: Option<super::Content> = None;
        let _: Option<super::ResourceContent> = None;
        let _: Option<super::PromptMessage> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn api_02_facade_exposes_shipped_final_product_surface() {
        use super::{legacy_2024, modern};

        let uri = modern::AbsoluteUri::parse("https://mcp.example.test/final")
            .expect("facade must expose final common URI admission");
        assert_eq!(uri.as_str(), "https://mcp.example.test/final");

        let behaviors =
            modern::ServerBehaviorRegistry::from_behaviors([modern::ServerBehavior::ToolsList]);
        assert!(behaviors.contains(modern::ServerBehavior::ToolsList));
        assert!(
            modern::ExtensionDescriptorRegistry::new()
                .receipt()
                .is_none()
        );
        assert!(matches!(
            modern::parse_exact_json(r#"{"complete":true}"#),
            Ok(modern::ExactJsonValue::Object(_))
        ));

        let _: Option<modern::CompleteResult<()>> = None;
        let _: Option<modern::ContentBlock> = None;
        let final_meta = modern::FinalRequestMeta::new(modern::ClientCapabilities::default());
        assert_eq!(final_meta.protocol_version, modern::PROTOCOL_VERSION);
        let _: Option<modern::ClientInfo> = None;
        let _: Option<modern::RequestId> = None;
        let _: &str = modern::FINAL_PROTOCOL_VERSION_META_KEY;
        let _: &str = modern::FINAL_CLIENT_CAPABILITIES_META_KEY;
        let _: &str = modern::FINAL_CLIENT_INFO_META_KEY;
        let _: &str = modern::FINAL_SERVER_INFO_META_KEY;
        let _: Option<modern::FinalListParams> = None;
        let _: Option<modern::FinalCallToolParams> = None;
        let _: Option<modern::FinalReadResourceParams> = None;
        let _: Option<modern::FinalGetPromptParams> = None;
        let _: Option<modern::FinalEmptyParams> = None;
        let _: Option<modern::FinalListToolsResult> = None;
        let _: Option<modern::FinalCallToolResult> = None;
        let _: Option<modern::FinalListResourcesResult> = None;
        let _: Option<modern::FinalListResourceTemplatesResult> = None;
        let _: Option<modern::FinalReadResourceResult> = None;
        let _: Option<modern::FinalListPromptsResult> = None;
        let _: Option<modern::FinalPromptMessage> = None;
        let _: Option<modern::FinalGetPromptResult> = None;
        let _: Option<modern::FinalEmptyResult> = None;
        let _: Option<modern::FinalCoreRequest> = None;
        let _: Option<modern::FinalCoreResult> = None;
        let _: Option<modern::ClientNotification> = None;
        let _: Option<modern::ServerNotification> = None;
        let _: Option<modern::FinalNotificationError> = None;
        let _: Option<modern::Final2026Peer> = None;
        let _: Option<modern::FinalCancelledNotificationParams> = None;
        let _: Option<modern::FinalProgressNotificationParams> = None;
        let _: Option<modern::FinalLogMessageParams> = None;
        let _: Option<modern::FinalResourceUpdatedNotificationParams> = None;
        let _: Option<modern::FinalEmptyNotificationParams> = None;
        let _: Option<modern::FinalSubscriptionsAcknowledgedNotificationParams> = None;
        let _: Option<modern::HttpClient> = None;
        let _: Option<modern::HttpClientConnectError> = None;
        let _: Option<modern::ModernHttpClientError> = None;
        let _: Option<super::FinalRequestMeta> = None;
        let _: Option<super::ClientNotification> = None;
        let _: Option<super::ServerNotification> = None;
        let _: Option<super::FinalNotificationError> = None;
        let _: Option<super::Final2026Peer> = None;
        let _: Option<super::FinalCancelledNotificationParams> = None;
        let _: Option<super::FinalProgressNotificationParams> = None;
        let _: Option<super::FinalLogMessageParams> = None;
        let _: Option<super::FinalResourceUpdatedNotificationParams> = None;
        let _: Option<super::FinalEmptyNotificationParams> = None;
        let _: Option<super::FinalSubscriptionsAcknowledgedNotificationParams> = None;
        let _: Option<super::ModernHttpClient> = None;
        let _: Option<super::MrtrExchangeRegistry> = None;
        let _: Option<super::FinalToolOutcome> = None;
        let _: Option<modern::FinalToolOutcome> = None;
        let _: Option<super::LegacySseHttpClient> = None;
        let mrtr_requests = modern::MrtrInputRequests::new([(
            "roots".to_owned(),
            modern::MrtrInputRequest::roots(),
        )])
        .expect("facade must expose final MRTR request construction");
        assert_eq!(mrtr_requests.len(), 1);
        let _mrtr_registry = modern::MrtrExchangeRegistry::new();
        assert_eq!(
            modern::DEFAULT_MAX_MRTR_ROUNDS,
            super::DEFAULT_MAX_MRTR_ROUNDS
        );
        let _: Option<legacy_2024::Legacy2024LiveServerLifecycle<(), ()>> = None;
    }

    #[test]
    fn prelude_reexports_final_directional_notification_surface() {
        use super::prelude::{
            ClientNotification, Final2026Peer, FinalCancelledNotificationParams,
            FinalEmptyNotificationParams, FinalLogMessageParams, FinalNotificationError,
            FinalProgressNotificationParams, FinalResourceUpdatedNotificationParams,
            FinalSubscriptionsAcknowledgedNotificationParams, FinalToolOutcome, ServerNotification,
        };

        let _: Option<ClientNotification> = None;
        let _: Option<ServerNotification> = None;
        let _: Option<FinalNotificationError> = None;
        let _: Option<Final2026Peer> = None;
        let _: Option<FinalCancelledNotificationParams> = None;
        let _: Option<FinalProgressNotificationParams> = None;
        let _: Option<FinalLogMessageParams> = None;
        let _: Option<FinalResourceUpdatedNotificationParams> = None;
        let _: Option<FinalEmptyNotificationParams> = None;
        let _: Option<FinalSubscriptionsAcknowledgedNotificationParams> = None;
        let _: Option<FinalToolOutcome> = None;
    }

    #[test]
    fn facade_public_oauth_routes_and_sampling_surface_compile() {
        let _: Option<super::FinalSampling> = None;
        fn assert_final_sampling_context_ext<T: super::FinalSamplingContextExt>() {}
        assert_final_sampling_context_ext::<super::McpContext>();
        let _: Option<super::FinalRoots> = None;
        fn assert_final_roots_context_ext<T: super::FinalRootsContextExt>() {}
        assert_final_roots_context_ext::<super::McpContext>();
        let _: fn(
            super::modern::ServerBuilder,
            super::oauth::OAuthHttpRoutes,
        ) -> super::modern::ServerBuilder = super::modern::ServerBuilder::oauth_http_routes;
        #[cfg(feature = "legacy-2024-11-05")]
        {
            let _: fn(
                super::auto::ServerBuilder,
                super::oauth::OAuthHttpRoutes,
            ) -> super::auto::ServerBuilder = super::auto::ServerBuilder::oauth_http_routes;
            let _: fn(
                super::legacy_2024::ServerBuilder,
                super::oauth::OAuthHttpRoutes,
            ) -> super::legacy_2024::ServerBuilder =
                super::legacy_2024::ServerBuilder::oauth_http_routes;
        }
    }

    #[test]
    #[cfg(all(feature = "legacy-2024-11-05", feature = "tasks"))]
    fn modern_facade_exposes_final_only_client_and_http_contracts() {
        use std::collections::HashMap;

        use super::{
            Client, FinalCallToolResult, FinalGetPromptResult, FinalReadResourceResult,
            FinalToolCallOutcome,
        };
        use super::{JsonValue, McpResult, auto, legacy_2024, modern};

        let _: fn(&mut Client, &str, JsonValue) -> McpResult<FinalCallToolResult> =
            Client::call_tool_final;
        let _: fn(&mut Client, &str, JsonValue) -> McpResult<FinalToolCallOutcome> =
            Client::call_tool_final_outcome;
        let _: fn(&mut Client, &str) -> McpResult<FinalReadResourceResult> =
            Client::read_resource_final;
        let _: fn(&mut Client, &str, HashMap<String, String>) -> McpResult<FinalGetPromptResult> =
            Client::get_prompt_final;
        let _: fn(
            &mut Client,
            modern::SubscriptionFilter,
        ) -> McpResult<modern::SubscriptionListenCollector> = Client::listen_subscriptions_typed;
        let _: fn(&mut Client, modern::SubscriptionFilter) -> McpResult<()> =
            Client::open_subscriptions_listener;
        #[cfg(feature = "legacy-2024-11-05")]
        {
            let _ = Client::sse_with_cx;
        }
        let _: fn(
            &mut Client,
            &modern::Cx,
            &modern::McpRequestCancellation,
        ) -> McpResult<modern::StdioSubscriptionEvent> = Client::next_subscription_event;
        let _: fn(
            &mut auto::Client,
            &str,
            auto::JsonValue,
        ) -> auto::McpResult<auto::FinalCallToolResult> = auto::Client::call_tool_final;
        let _: fn(&mut modern::Client, &str) -> modern::McpResult<modern::FinalReadResourceResult> =
            modern::Client::read_resource;
        let _: fn(
            &mut modern::Client,
            Option<&str>,
        ) -> modern::McpResult<modern::FinalListToolsResult> = modern::Client::list_tools;
        let _: fn(
            &mut modern::Client,
            Option<&str>,
        ) -> modern::McpResult<modern::FinalListResourcesResult> = modern::Client::list_resources;
        let _: fn(
            &mut modern::Client,
            Option<&str>,
        ) -> modern::McpResult<modern::FinalListResourceTemplatesResult> =
            modern::Client::list_resource_templates;
        let _: fn(
            &mut modern::Client,
            Option<&str>,
        ) -> modern::McpResult<modern::FinalListPromptsResult> = modern::Client::list_prompts;
        let _: fn(&modern::Client) -> bool = modern::Client::final_result_cache_enabled;
        let _: fn(&mut modern::Client, bool) = modern::Client::set_final_result_cache_enabled;
        let _: fn(&modern::Client) -> modern::FinalCacheStats =
            modern::Client::final_result_cache_stats;
        let _: fn(&mut modern::Client) = modern::Client::clear_final_result_cache;
        let _: fn(&mut modern::Client) -> Vec<modern::FinalCacheTtlDiagnostic> =
            modern::Client::take_final_cache_ttl_diagnostics;
        let _: fn(&modern::HttpClient) -> bool = modern::HttpClient::final_result_cache_enabled;
        let _: fn(&mut modern::HttpClient, bool) =
            modern::HttpClient::set_final_result_cache_enabled;
        let _: fn(&modern::HttpClient) -> modern::FinalCacheStats =
            modern::HttpClient::final_result_cache_stats;
        let _: fn(&mut modern::HttpClient) = modern::HttpClient::clear_final_result_cache;
        let _: fn(&mut modern::HttpClient) -> Vec<modern::FinalCacheTtlDiagnostic> =
            modern::HttpClient::take_final_cache_ttl_diagnostics;
        let _: fn(
            &mut modern::Client,
            modern::CompletionParams,
        ) -> modern::McpResult<modern::FinalCompletionResult> = modern::Client::complete;
        let _: fn(
            &mut modern::Client,
            modern::SubscriptionFilter,
        ) -> modern::McpResult<modern::SubscriptionListenCollector> =
            modern::Client::listen_subscriptions;
        let _: fn(&mut modern::Client, modern::SubscriptionFilter) -> modern::McpResult<()> =
            modern::Client::open_subscriptions_listener;
        let _: fn(&mut modern::Client, modern::SubscriptionFilter) -> modern::McpResult<()> =
            modern::Client::open_final_task_subscription_listener;
        let _: fn(
            &mut modern::Client,
            &modern::Cx,
            &modern::McpRequestCancellation,
        ) -> modern::McpResult<modern::StdioSubscriptionEvent> =
            modern::Client::next_subscription_event;
        let _: fn(
            &mut modern::Client,
            &modern::Cx,
            &modern::McpRequestCancellation,
        ) -> modern::McpResult<modern::StdioTaskSubscriptionEvent> =
            modern::Client::next_final_task_subscription_event;
        #[cfg(feature = "websocket-experimental")]
        {
            async fn open_modern_websocket_catalog_listener<IO>(
                client: &mut modern::WebSocketClient<IO>,
                cx: &modern::Cx,
                filter: modern::SubscriptionFilter,
            ) -> modern::McpResult<()>
            where
                IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
            {
                client.open_subscriptions_listener(cx, filter).await
            }
            async fn next_modern_websocket_catalog_event<IO>(
                client: &mut modern::WebSocketClient<IO>,
                cx: &modern::Cx,
                cancellation: &modern::McpRequestCancellation,
            ) -> modern::McpResult<modern::StdioSubscriptionEvent>
            where
                IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
            {
                client.next_subscription_event(cx, cancellation).await
            }
            async fn public_websocket_client_typed_verbs<IO>(
                client: &mut modern::WebSocketClient<IO>,
                cx: &modern::Cx,
                cancellation: &modern::McpRequestCancellation,
            ) -> modern::McpResult<modern::FinalCallToolResult>
            where
                IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
            {
                let _ = client.list_tools(cx, None).await?;
                let _ = client.list_resources(cx, None).await?;
                let _ = client.list_resource_templates(cx, None).await?;
                let _ = client.list_prompts(cx, None).await?;
                let _ = client.read_resource(cx, "resource://example").await?;
                let _ = client
                    .get_prompt(cx, "example", std::collections::HashMap::new())
                    .await?;
                let _ = client
                    .list_tools_with_cancellation(cx, cancellation, None)
                    .await?;
                let _ = client
                    .call_tool_with_progress_marker(
                        cx,
                        "example",
                        serde_json::json!({}),
                        modern::ProgressMarker::from("ws-progress"),
                    )
                    .await?;
                let _ = client
                    .read_resource_with_progress_marker(
                        cx,
                        "resource://example",
                        modern::ProgressMarker::from("ws-resource-progress"),
                    )
                    .await?;
                let _ = client
                    .get_prompt_with_progress_marker(
                        cx,
                        "example",
                        std::collections::HashMap::new(),
                        modern::ProgressMarker::from("ws-prompt-progress"),
                    )
                    .await?;
                let _ = client
                    .complete_with_progress_marker(
                        cx,
                        modern::CompletionParams {
                            reference: modern::CompletionReference::Prompt {
                                name: "example".to_owned(),
                            },
                            argument: modern::FinalCompletionArgument {
                                name: "arg".to_owned(),
                                value: String::new(),
                            },
                            context: None,
                        },
                        modern::ProgressMarker::from("ws-complete-progress"),
                    )
                    .await?;
                client
                    .call_tool_with_cancellation(cx, cancellation, "example", serde_json::json!({}))
                    .await
            }
            let _ =
                open_modern_websocket_catalog_listener::<asupersync::net::tcp::VirtualTcpStream>;
            let _ = next_modern_websocket_catalog_event::<asupersync::net::tcp::VirtualTcpStream>;
            let _ = public_websocket_client_typed_verbs::<asupersync::net::tcp::VirtualTcpStream>;
            #[cfg(feature = "tasks")]
            {
                async fn open_modern_websocket_task_listener<IO>(
                    client: &mut modern::WebSocketClient<IO>,
                    cx: &modern::Cx,
                    filter: modern::SubscriptionFilter,
                ) -> modern::McpResult<()>
                where
                    IO: asupersync::io::AsyncRead
                        + asupersync::io::AsyncWrite
                        + Unpin
                        + Send
                        + 'static,
                {
                    client
                        .open_final_task_subscription_listener(cx, filter)
                        .await
                }
                async fn next_modern_websocket_task_event<IO>(
                    client: &mut modern::WebSocketClient<IO>,
                    cx: &modern::Cx,
                    cancellation: &modern::McpRequestCancellation,
                ) -> modern::McpResult<modern::StdioTaskSubscriptionEvent>
                where
                    IO: asupersync::io::AsyncRead
                        + asupersync::io::AsyncWrite
                        + Unpin
                        + Send
                        + 'static,
                {
                    client
                        .next_final_task_subscription_event(cx, cancellation)
                        .await
                }
                let _ =
                    open_modern_websocket_task_listener::<asupersync::net::tcp::VirtualTcpStream>;
                let _ = next_modern_websocket_task_event::<asupersync::net::tcp::VirtualTcpStream>;
            }
        }
        let _: for<'a> fn(
            &'a mut modern::Client,
        ) -> modern::McpResult<&'a modern::ServerDiscoverResult> = modern::Client::server_discovery;
        let _: fn(
            &mut modern::Client,
            &str,
            serde_json::Value,
            modern::ProgressMarker,
        ) -> modern::McpResult<modern::FinalCallToolResult> =
            modern::Client::call_tool_with_progress_marker;
        let _: fn(
            &mut modern::Client,
            &str,
            modern::ProgressMarker,
        ) -> modern::McpResult<modern::FinalReadResourceResult> =
            modern::Client::read_resource_with_progress_marker;
        let _: fn(
            &mut modern::Client,
            &str,
            std::collections::HashMap<String, String>,
            modern::ProgressMarker,
        ) -> modern::McpResult<modern::FinalGetPromptResult> =
            modern::Client::get_prompt_with_progress_marker;
        let _: fn(
            &mut modern::Client,
            modern::CompletionParams,
            modern::ProgressMarker,
        ) -> modern::McpResult<modern::FinalCompletionResult> =
            modern::Client::complete_with_progress_marker;
        let _: fn(&mut modern::Client) -> Vec<modern::FinalProgressNotificationParams> =
            modern::Client::take_progress_notifications;
        let _: fn(&mut modern::Client) -> Vec<modern::ServerNotification> =
            modern::Client::take_server_notifications;
        let _: fn(&mut modern::Client, modern::RequestId, Option<String>) -> modern::McpResult<()> =
            modern::Client::cancel_request;
        let _: fn(
            &mut modern::Client,
            modern::FinalTaskId,
        ) -> modern::McpResult<modern::FinalGetTaskResult> = modern::Client::get_task;
        let _: fn(
            &mut modern::Client,
            &modern::FinalTask,
            modern::FinalTaskInputResponses,
        ) -> modern::McpResult<modern::FinalUpdateTaskResult> = modern::Client::update_task;
        let _: fn(
            &mut modern::Client,
            modern::FinalTaskId,
        ) -> modern::McpResult<modern::FinalCancelTaskResult> = modern::Client::cancel_task;
        let _: fn(modern::ServerBuilder, modern::FinalResourceTemplate) -> modern::ServerBuilder =
            modern::ServerBuilder::resource_template;
        async fn bind_modern_http(
            server: modern::Server,
            cx: &modern::Cx,
        ) -> modern::McpResult<modern::HttpServer> {
            server.bind_http(cx, "127.0.0.1:0").await
        }

        async fn serve_modern_http(
            server: modern::Server,
            cx: &modern::Cx,
        ) -> modern::McpResult<modern::HttpServerShutdown> {
            server.serve_http(cx, "127.0.0.1:0").await
        }

        async fn list_modern_http_tools(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            cursor: Option<&str>,
        ) -> Result<modern::FinalListToolsResult, modern::HttpClientError> {
            client.list_tools(cx, cursor).await
        }

        async fn call_modern_http_tool(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            name: &str,
            arguments: JsonValue,
        ) -> Result<modern::FinalCallToolResult, modern::HttpClientError> {
            client.call_tool(cx, name, arguments).await
        }

        async fn call_modern_http_tool_result(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            name: &str,
            arguments: JsonValue,
        ) -> Result<modern::FinalCoreResult, modern::HttpClientError> {
            client.call_tool_result(cx, name, arguments).await
        }

        async fn read_modern_http_resource_result(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            uri: &str,
        ) -> Result<modern::FinalCoreResult, modern::HttpClientError> {
            client.read_resource_result(cx, uri).await
        }

        async fn get_modern_http_prompt_result(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            name: &str,
            arguments: std::collections::HashMap<String, String>,
        ) -> Result<modern::FinalCoreResult, modern::HttpClientError> {
            client.get_prompt_result(cx, name, arguments).await
        }

        async fn call_modern_http_tool_result_with_cancellation(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            cancellation: &modern::McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> Result<modern::FinalCoreResult, modern::HttpClientError> {
            client
                .call_tool_result_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        async fn call_modern_http_tool_with_cancellation(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            cancellation: &modern::McpRequestCancellation,
            name: &str,
            arguments: JsonValue,
        ) -> Result<modern::FinalCallToolResult, modern::HttpClientError> {
            client
                .call_tool_with_cancellation(cx, cancellation, name, arguments)
                .await
        }

        async fn public_http_client_typed_verbs(
            client: &mut crate::HttpClient,
            cx: &modern::Cx,
            cancellation: &modern::McpRequestCancellation,
        ) -> Result<fastmcp_protocol::CoreResult, crate::HttpClientError> {
            let _ = client.list_resources(cx, None).await?;
            let _ = client.list_resource_templates(cx, None).await?;
            let _ = client.list_prompts(cx, None).await?;
            let _ = client.read_resource(cx, "resource://example").await?;
            let _ = client
                .get_prompt(cx, "example", std::collections::HashMap::new())
                .await?;
            let _ = client
                .call_tool(cx, "example", serde_json::json!({}))
                .await?;
            let _ = client
                .list_tools_with_cancellation(cx, cancellation, None)
                .await?;
            client
                .call_tool_with_cancellation(cx, cancellation, "example", serde_json::json!({}))
                .await
        }

        async fn request_modern_http_core_with_cancellation(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            cancellation: &modern::McpRequestCancellation,
        ) -> Result<fastmcp_protocol::CoreResult, modern::HttpClientError> {
            client
                .request_final_core_with_cancellation(
                    cx,
                    cancellation,
                    "tools/list",
                    serde_json::json!({}),
                )
                .await
        }

        async fn list_modern_http_prompts(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            cursor: Option<&str>,
        ) -> Result<modern::FinalListPromptsResult, modern::HttpClientError> {
            client.list_prompts(cx, cursor).await
        }

        async fn get_modern_http_prompt(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            name: &str,
            arguments: HashMap<String, String>,
        ) -> Result<modern::FinalGetPromptResult, modern::HttpClientError> {
            client.get_prompt(cx, name, arguments).await
        }

        async fn get_modern_http_prompt_with_mrtr<F>(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            deadline: std::time::Instant,
            name: &str,
            arguments: HashMap<String, String>,
            limits: modern::SseLimits,
            maximum_response_bytes: usize,
            respond: F,
        ) -> Result<modern::FinalCoreResult, modern::HttpClientError>
        where
            F: FnMut(&modern::InputRequiredResult) -> modern::McpResult<modern::MrtrInputResponses>,
        {
            client
                .get_prompt_with_mrtr_retry(
                    cx,
                    deadline,
                    name,
                    arguments,
                    limits,
                    maximum_response_bytes,
                    respond,
                )
                .await
        }

        async fn open_modern_http_subscriptions_listener<'client>(
            client: &'client mut modern::HttpClient,
            cx: &modern::Cx,
            filter: modern::SubscriptionFilter,
            limits: modern::SseLimits,
        ) -> Result<modern::HttpSubscriptionListener<'client>, modern::HttpClientError> {
            client.open_subscriptions_listener(cx, filter, limits).await
        }

        async fn receive_modern_http_subscription_event(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            filter: modern::SubscriptionFilter,
            limits: modern::SseLimits,
        ) -> Result<Option<modern::ModernHttpSubscriptionListenEvent>, modern::HttpClientError>
        {
            let mut listener = client
                .open_subscriptions_listener(cx, filter, limits)
                .await?;
            let event = listener.next_event(cx).await?;
            drop(listener);
            let _: modern::FinalListToolsResult = client.list_tools(cx, None).await?;
            Ok(event)
        }

        async fn receive_modern_http_subscription_event_without_dropping_listener(
            client: &mut modern::HttpClient,
            cx: &modern::Cx,
            filter: modern::SubscriptionFilter,
            limits: modern::SseLimits,
        ) -> Result<Option<modern::ModernHttpSubscriptionListenEvent>, modern::HttpClientError>
        {
            client
                .start_subscriptions_listener(cx, filter, limits)
                .await?;
            let event = client.next_http_subscription_event(cx).await?;
            let _: modern::FinalListToolsResult = client.list_tools(cx, None).await?;
            Ok(event)
        }

        let _ = modern::HttpClient::open_final_task_subscription_listener;
        let _ = modern::HttpClient::next_final_task_subscription_event;
        let _: fn(&mut modern::HttpClient) -> Vec<modern::ServerNotification> =
            modern::HttpClient::take_server_notifications;
        let _: fn(&mut modern::HttpClient) -> Vec<modern::FinalProgressNotificationParams> =
            modern::HttpClient::take_progress_notifications;
        let _ = modern::HttpClient::call_tool_with_progress_marker;
        let _ = modern::HttpClient::read_resource_with_progress_marker;
        let _ = modern::HttpClient::get_prompt_with_progress_marker;
        let _ = modern::HttpClient::complete_with_progress_marker;
        let _ = modern::HttpClient::connect;
        let _ = bind_modern_http;
        let _ = serve_modern_http;
        let _ = list_modern_http_tools;
        let _ = call_modern_http_tool;
        let _ = call_modern_http_tool_result;
        let _ = read_modern_http_resource_result;
        let _ = get_modern_http_prompt_result;
        let _ = call_modern_http_tool_result_with_cancellation;
        let _ = call_modern_http_tool_with_cancellation;
        let _ = request_modern_http_core_with_cancellation;
        let _ = public_http_client_typed_verbs;
        let _ = list_modern_http_prompts;
        let _ = get_modern_http_prompt;
        let _ = get_modern_http_prompt_with_mrtr::<
            fn(&modern::InputRequiredResult) -> modern::McpResult<modern::MrtrInputResponses>,
        >;
        let _ = open_modern_http_subscriptions_listener;
        let _ = receive_modern_http_subscription_event;
        let _ = receive_modern_http_subscription_event_without_dropping_listener;

        let auto_builder = auto::client_builder();
        assert_eq!(
            auto_builder.selected_protocol_plan().policy(),
            auto::ProtocolPolicy::Auto
        );
        let legacy_builder = legacy_2024::client_builder();
        assert_eq!(
            legacy_builder.protocol_policy(),
            legacy_2024::ProtocolPolicy::LegacyOnly
        );
        let _: fn(legacy_2024::Cx, &str, &[&str]) -> McpResult<legacy_2024::Client> =
            legacy_2024::Client::stdio_with_cx;

        let _: Option<auto::ClientHttpConnection> = None;
        let _: Option<auto::ModernHttpSubscriptionListenCollector> = None;
        let _: Option<auto::ModernHttpSubscriptionListenError> = None;
        let _: Option<super::ModernHttpSubscriptionTermination> = None;
        let _: Option<super::client::ModernHttpSubscriptionTermination> = None;
        let _: Option<auto::ModernHttpSubscriptionTermination> = None;
        let _: Option<modern::ModernHttpSubscriptionTermination> = None;
        let _: Option<super::prelude::ModernHttpSubscriptionTermination> = None;
        let _: Option<auto::SseLimits> = None;
        let _: Option<modern::HttpServer> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn legacy_facade_client_constructors_are_exact_while_root_remains_auto() {
        use super::{ClientBuilder as RootClientBuilder, ProtocolPolicy, auto, legacy_2024};

        let legacy = legacy_2024::Client::builder();
        assert_eq!(
            legacy.protocol_policy(),
            legacy_2024::ProtocolPolicy::LegacyOnly
        );
        let _: fn(super::Cx, &str, &[&str]) -> super::McpResult<legacy_2024::Client> =
            legacy_2024::Client::stdio_with_cx;

        // Only the selected namespace differs: root and `auto` retain their
        // public bounded-Auto entry points.
        assert_eq!(
            RootClientBuilder::new().selected_protocol_plan().policy(),
            ProtocolPolicy::Auto
        );
        assert_eq!(
            auto::client_builder().selected_protocol_plan().policy(),
            ProtocolPolicy::Auto
        );
    }

    #[test]
    #[cfg(all(unix, feature = "legacy-2024-11-05"))]
    fn legacy_facade_async_tool_call_services_reverse_callback_on_current_thread() {
        use super::{Cx, legacy_2024};

        let script = "IFS= read -r initialize || exit 1; \
            case \"$initialize\" in *'\"method\":\"initialize\"'*'\"sampling\":{}'*) ;; *) exit 1 ;; esac; \
            printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"serverInfo\":{\"name\":\"facade-callback\",\"version\":\"1.0.0\"}}}'; \
            IFS= read -r lifecycle || exit 1; \
            case \"$lifecycle\" in *notifications/initialized*) ;; *) exit 1 ;; esac; \
            IFS= read -r request || exit 1; \
            case \"$request\" in *'\"method\":\"tools/call\"'*'\"id\":2'*) ;; *) exit 1 ;; esac; \
            printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"method\":\"sampling/createMessage\",\"id\":41,\"params\":{\"messages\":[],\"maxTokens\":9}}'; \
            IFS= read -r callback || exit 1; \
            case \"$callback\" in *'\"id\":41'*) ;; *) exit 1 ;; esac; \
            case \"$callback\" in *'\"model\":\"facade-model\"'*) ;; *) exit 1 ;; esac; \
            case \"$callback\" in *'\"error\"'*) exit 1 ;; *) ;; esac; \
            printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"facade-result\"}],\"isError\":false}}'; \
            exec sleep 2";
        let handlers = legacy_2024::LegacyReverseRequestHandlers::new()
            .with_sampling_create_message(|_callback_cx, _cancellation, _params| {
                Box::pin(async {
                    Ok(legacy_2024::LegacyCreateMessageResult::text(
                        "facade-callback-result",
                        "facade-model",
                    ))
                })
            });
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread facade callback runtime must build");

        runtime.block_on(async move {
            let cx = Cx::current().expect("facade callback runtime installs its context");
            let mut client = legacy_2024::Client::builder()
                .reverse_request_handlers(handlers)
                .connect_stdio_with_cx(&cx, "sh", &["-c", script])
                .await
                .expect("sealed legacy facade initializes before the callback request");

            let result = client
                .call_tool_with_cx(&cx, "facade-tool", legacy_2024::json!({}))
                .await
                .expect("public sealed facade services the reverse callback");
            assert!(!result.is_error);
            let result = legacy_2024::serde_json::to_value(result)
                .expect("legacy tool result remains serializable");
            assert_eq!(
                result["content"],
                legacy_2024::json!([{"type": "text", "text": "facade-result"}])
            );
            assert!(result.get("isError").is_none());
            client.close().expect("facade callback client cleanup");
        });
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn legacy_facade_client_and_http_wrappers_expose_only_exact_operations() {
        use super::{Cx, McpResult, legacy_2024};

        let _: fn(&mut legacy_2024::Client) -> McpResult<()> =
            legacy_2024::Client::ensure_initialized;
        let _: fn(&legacy_2024::Client) -> bool = legacy_2024::Client::is_initialized;
        let _: fn(&mut legacy_2024::Client) -> McpResult<()> = legacy_2024::Client::ping;
        let _: fn(
            &mut legacy_2024::Client,
            &str,
            legacy_2024::JsonValue,
        ) -> McpResult<legacy_2024::CallToolResult> = legacy_2024::Client::call_tool;
        let _: fn(
            &mut legacy_2024::Client,
            &str,
            legacy_2024::JsonValue,
            legacy_2024::ProgressMarker,
        ) -> McpResult<legacy_2024::CallToolResult> =
            legacy_2024::Client::call_tool_with_progress_marker;
        let _: fn(
            &mut legacy_2024::Client,
            &str,
            legacy_2024::ProgressMarker,
        ) -> McpResult<legacy_2024::ReadResourceResult> =
            legacy_2024::Client::read_resource_with_progress_marker;
        let _: fn(
            &mut legacy_2024::Client,
            &str,
            std::collections::HashMap<String, String>,
            legacy_2024::ProgressMarker,
        ) -> McpResult<legacy_2024::GetPromptResult> =
            legacy_2024::Client::get_prompt_with_progress_marker;
        let _: fn(
            &mut legacy_2024::Client,
            legacy_2024::LegacyCompletionParams,
            legacy_2024::ProgressMarker,
        ) -> McpResult<legacy_2024::LegacyCompletionResult> =
            legacy_2024::Client::complete_with_progress_marker;
        #[cfg(unix)]
        {
            fn legacy_call_tool_with_cx<'a>(
                client: &'a mut legacy_2024::Client,
                cx: &'a Cx,
            ) -> impl std::future::Future<Output = McpResult<legacy_2024::CallToolResult>> + 'a
            {
                client.call_tool_with_cx(cx, "tool", legacy_2024::JsonValue::Null)
            }

            let _ = legacy_call_tool_with_cx;
        }
        let _: fn(&mut legacy_2024::Client) -> McpResult<Vec<legacy_2024::Resource>> =
            legacy_2024::Client::list_resources;
        let _: fn(&mut legacy_2024::Client, &str) -> McpResult<legacy_2024::ReadResourceResult> =
            legacy_2024::Client::read_resource;
        let _: fn(&mut legacy_2024::Client) -> McpResult<Vec<legacy_2024::Prompt>> =
            legacy_2024::Client::list_prompts;
        let _: fn(
            &mut legacy_2024::Client,
            &str,
            std::collections::HashMap<String, String>,
        ) -> McpResult<legacy_2024::GetPromptResult> = legacy_2024::Client::get_prompt;
        let _: fn(
            &mut legacy_2024::Client,
            legacy_2024::LegacyCompletionParams,
        ) -> McpResult<legacy_2024::LegacyCompletionResult> = legacy_2024::Client::complete;
        let _: fn(
            &mut legacy_2024::Client,
            legacy_2024::RequestId,
            Option<String>,
        ) -> McpResult<()> = legacy_2024::Client::cancel_request;
        let _: fn(&mut legacy_2024::Client) -> McpResult<()> =
            legacy_2024::Client::roots_list_changed;
        let _: fn(&legacy_2024::JsonRpcRequest) -> McpResult<legacy_2024::ServerNotification> =
            legacy_2024::Client::decode_server_notification;
        let _: fn(&mut legacy_2024::Client) -> McpResult<()> = legacy_2024::Client::close;
        async fn legacy_builder_connects_stdio(
            builder: legacy_2024::ClientBuilder,
            cx: &Cx,
        ) -> McpResult<legacy_2024::Client> {
            builder.connect_stdio_with_cx(cx, "server", &[]).await
        }

        fn legacy_builder_connects_http_with_cx(builder: legacy_2024::ClientBuilder, cx: &Cx) {
            std::mem::drop(builder.connect_http_with_cx(cx));
        }

        fn legacy_http_requests(client: &mut legacy_2024::HttpClient, cx: &Cx) {
            std::mem::drop(client.ping(cx));
            std::mem::drop(client.list_tools(cx, legacy_2024::ListToolsParams::default()));
            std::mem::drop(client.call_tool(
                cx,
                legacy_2024::CallToolParams {
                    name: "tool".to_owned(),
                    arguments: None,
                    meta: None,
                },
            ));
            std::mem::drop(client.list_resources(cx, legacy_2024::ListResourcesParams::default()));
            std::mem::drop(
                client.list_resource_templates(
                    cx,
                    legacy_2024::ListResourceTemplatesParams::default(),
                ),
            );
            std::mem::drop(client.read_resource(
                cx,
                legacy_2024::ReadResourceParams {
                    uri: "test://resource".to_owned(),
                    meta: None,
                },
            ));
            std::mem::drop(client.subscribe_resource(
                cx,
                legacy_2024::SubscribeResourceParams {
                    uri: "test://resource".to_owned(),
                },
            ));
            std::mem::drop(client.unsubscribe_resource(
                cx,
                legacy_2024::UnsubscribeResourceParams {
                    uri: "test://resource".to_owned(),
                },
            ));
            std::mem::drop(client.list_prompts(cx, legacy_2024::ListPromptsParams::default()));
            std::mem::drop(client.get_prompt(
                cx,
                legacy_2024::GetPromptParams {
                    name: "prompt".to_owned(),
                    arguments: None,
                    meta: None,
                },
            ));
            std::mem::drop(client.complete(
                cx,
                legacy_2024::LegacyCompletionParams {
                    reference: legacy_2024::LegacyCompletionReference::Prompt {
                        name: "prompt".to_owned(),
                    },
                    argument: legacy_2024::LegacyCompletionArgument {
                        name: "argument".to_owned(),
                        value: "value".to_owned(),
                    },
                    meta: None,
                },
            ));
            std::mem::drop(client.set_log_level(cx, legacy_2024::LogLevel::Info));
            std::mem::drop(client.cancel_request(cx, legacy_2024::RequestId::Number(1), None));
            std::mem::drop(client.roots_list_changed(cx));
        }

        let _ = legacy_builder_connects_stdio;
        let _: fn(legacy_2024::ClientBuilder, &Cx) = legacy_builder_connects_http_with_cx;
        let _: fn(&mut legacy_2024::HttpClient, &Cx) = legacy_http_requests;
        let _: fn(&legacy_2024::HttpClient) -> Option<&str> =
            legacy_2024::HttpClient::protocol_version;
        let _: fn(
            &mut legacy_2024::HttpClient,
        ) -> McpResult<Option<legacy_2024::ServerNotification>> =
            legacy_2024::HttpClient::take_server_notification;
        let _: fn(legacy_2024::ClientNotification) -> legacy_2024::JsonRpcRequest =
            legacy_2024::ClientNotification::encode;
        let _: fn(&legacy_2024::JsonRpcRequest) -> McpResult<legacy_2024::ServerNotification> =
            legacy_2024::ServerNotification::decode;

        async fn bind_legacy_http(
            server: legacy_2024::Server,
            cx: &Cx,
        ) -> McpResult<legacy_2024::HttpServer> {
            server.bind_http(cx, "127.0.0.1:0").await
        }

        async fn serve_legacy_http(
            server: legacy_2024::Server,
            cx: &Cx,
        ) -> McpResult<legacy_2024::HttpServerShutdown> {
            server.serve_http(cx, "127.0.0.1:0").await
        }

        let _ = bind_legacy_http;
        let _ = serve_legacy_http;
        let _: Option<legacy_2024::HttpServer> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn legacy_facade_notifications_are_typed_and_direction_checked() {
        use super::{JsonRpcRequest, JsonValue, legacy_2024};

        let roots_changed = legacy_2024::ClientNotification::RootsListChanged.encode();
        assert_eq!(
            roots_changed.method,
            legacy_2024::methods::NOTIFICATIONS_ROOTS_LIST_CHANGED
        );
        assert!(roots_changed.id.is_none());
        assert!(roots_changed.params.is_none());

        let message = JsonRpcRequest::notification(
            legacy_2024::methods::NOTIFICATIONS_MESSAGE,
            Some(serde_json::json!({
                "level": "info",
                "data": {"event": "catalog-refresh"},
            })),
        );
        let notification = legacy_2024::ServerNotification::decode(&message)
            .expect("exact server log notification must decode");
        assert!(matches!(
            notification,
            legacy_2024::ServerNotification::Message(_)
        ));

        let wrong_direction = JsonRpcRequest::notification(
            legacy_2024::methods::NOTIFICATIONS_ROOTS_LIST_CHANGED,
            None,
        );
        assert!(legacy_2024::ServerNotification::decode(&wrong_direction).is_err());

        let _: JsonValue = serde_json::json!({"checked": true});
    }

    #[test]
    #[cfg(all(feature = "legacy-2024-11-05", feature = "tasks"))]
    fn api_03_facade_exposes_modern_tasks_extension_contracts() {
        use super::{
            Client, FinalCancelTaskResult, FinalGetTaskResult, FinalTask, FinalTaskId,
            FinalTaskInputResponses, FinalUpdateTaskResult, McpResult, SubscriptionFilter, auto,
            modern,
        };

        let task_id = modern::FinalTaskId::parse("task-42")
            .expect("facade must expose final task identifier admission");
        let mut filter = SubscriptionFilter::default();
        modern::set_task_subscription_ids(&mut filter, vec![task_id.clone()])
            .expect("facade must compose the negotiated Tasks subscription fragment");
        let selected = modern::task_subscription_ids(&filter)
            .expect("facade must decode the negotiated Tasks subscription fragment")
            .expect("Tasks subscription fragment must remain present");
        assert_eq!(selected, vec![task_id]);

        let _: fn(&mut Client, FinalTaskId) -> McpResult<FinalGetTaskResult> =
            Client::get_task_final;
        let _: fn(
            &mut Client,
            &FinalTask,
            FinalTaskInputResponses,
        ) -> McpResult<FinalUpdateTaskResult> = Client::update_task_final;
        let _: fn(&mut Client, FinalTaskId) -> McpResult<FinalCancelTaskResult> =
            Client::cancel_task_final;
        let _: fn(
            &mut auto::Client,
            auto::FinalTaskId,
        ) -> auto::McpResult<auto::FinalGetTaskResult> = auto::Client::get_task_final;
        let _: Option<auto::FinalTask> = None;
        let _: Option<auto::FinalTaskInputResponses> = None;
        let _: Option<auto::FinalUpdateTaskResult> = None;
        let _: Option<modern::FinalTaskStatusNotification> = None;
        assert_eq!(super::TASK_UPDATE, "tasks/update");
        assert_eq!(modern::TASK_UPDATE, super::TASK_UPDATE);
        assert_eq!(super::prelude::TASK_UPDATE, super::TASK_UPDATE);
        let _: Option<modern::FinalTaskRuntime> = None;
        let _: Option<modern::ExtensionHandlerRegistry> = None;
    }

    #[test]
    #[cfg(all(feature = "legacy-2024-11-05", feature = "tasks"))]
    fn api_03_facade_exposes_schema_admission_reverse_handlers_and_tasks_resolver() {
        use super::{
            AdmittedSchema, ExtensionSettingsCompatibilityResolver, FinalCoreResultType,
            OfficialTasksNegotiationResolver, SchemaAdmissionError, ValidationResult,
            admit_final_schema, auto, legacy_2024, modern, prelude, validate_final_core_result,
        };

        let _: fn(super::JsonValue) -> Result<AdmittedSchema, SchemaAdmissionError> =
            admit_final_schema;
        let _: fn(&AdmittedSchema, &super::JsonValue, FinalCoreResultType) -> ValidationResult =
            validate_final_core_result;
        let descriptor = modern::official_tasks_descriptor();
        let settings = modern::official_tasks_empty_settings();
        let mut resolver = OfficialTasksNegotiationResolver;
        let effective = resolver
            .resolve(&descriptor, &settings, &settings)
            .expect("the official Tasks resolver must accept its own empty settings");
        assert!(effective.as_object().is_empty());
        assert_eq!(
            modern::OFFICIAL_TASKS_RESULT_DISCRIMINATOR,
            super::OFFICIAL_TASKS_RESULT_DISCRIMINATOR
        );
        assert_eq!(auto::TASK_UPDATE, super::TASK_UPDATE);
        assert_eq!(prelude::TASK_UPDATE, super::TASK_UPDATE);
        assert_eq!(
            auto::FINAL_JSON_SCHEMA_DIALECT,
            super::FINAL_JSON_SCHEMA_DIALECT
        );
        assert_eq!(
            modern::FINAL_JSON_SCHEMA_DIALECT,
            super::FINAL_JSON_SCHEMA_DIALECT
        );
        assert_eq!(
            prelude::FINAL_JSON_SCHEMA_DIALECT,
            super::FINAL_JSON_SCHEMA_DIALECT
        );

        let _: fn(auto::JsonValue) -> Result<auto::AdmittedSchema, auto::SchemaAdmissionError> =
            auto::admit_final_schema;
        let _: fn(
            modern::JsonValue,
        ) -> Result<modern::AdmittedSchema, modern::SchemaAdmissionError> =
            modern::admit_final_schema;
        let _: fn(
            prelude::JsonValue,
        ) -> Result<prelude::AdmittedSchema, prelude::SchemaAdmissionError> =
            prelude::admit_final_schema;
        let _: Option<auto::AdmittedSchema> = None;
        let _: Option<auto::OfficialTasksNegotiationResolver> = None;
        let _: Option<auto::FinalTaskStatusNotification> = None;
        let _: Option<modern::AdmittedSchema> = None;
        let _: Option<modern::OfficialTasksNegotiationResolver> = None;
        let _: Option<prelude::AdmittedSchema> = None;
        let _: Option<prelude::OfficialTasksNegotiationResolver> = None;
        let _: Option<legacy_2024::LegacyReverseRequestHandlers> = None;
        let _: Option<legacy_2024::LegacySamplingRequestHandler> = None;
        let _: Option<legacy_2024::LegacyRootsRequestHandler> = None;
        let _: Option<legacy_2024::LegacyCreateMessageParams> = None;
        let _: Option<legacy_2024::LegacyCreateMessageResult> = None;
        let _: Option<legacy_2024::LegacyListRootsParams> = None;
        let _: Option<legacy_2024::LegacyListRootsResult> = None;
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn api_03_facade_separates_reverse_request_wire_eras() {
        use super::{
            FinalCreateMessageParams, FinalCreateMessageResult, FinalEmbeddedCreateMessageParams,
            FinalEmbeddedElicitationParams, FinalEmbeddedElicitationResult,
            FinalEmbeddedRootsListParams, FinalEmbeddedRootsListResult, RequestSender,
            TransportElicitationSender, TransportRootsProvider, TransportSamplingSender,
            legacy_2024, modern, prelude,
        };

        let _: Option<FinalCreateMessageParams> = None;
        let _: Option<FinalCreateMessageResult> = None;
        let _: Option<FinalEmbeddedCreateMessageParams> = None;
        let _: Option<FinalEmbeddedRootsListParams> = None;
        let _: Option<FinalEmbeddedRootsListResult> = None;
        let _: Option<FinalEmbeddedElicitationParams> = None;
        let _: Option<FinalEmbeddedElicitationResult> = None;

        let _: Option<modern::FinalCreateMessageParams> = None;
        let _: Option<modern::FinalCreateMessageResult> = None;
        let _: Option<modern::FinalEmbeddedRootsListParams> = None;
        let _: Option<modern::FinalEmbeddedElicitationParams> = None;
        let _: Option<prelude::FinalCreateMessageParams> = None;
        let _: Option<prelude::FinalCreateMessageResult> = None;
        let _: Option<prelude::FinalEmbeddedRootsListParams> = None;
        let _: Option<prelude::FinalEmbeddedElicitationParams> = None;

        let _: Option<legacy_2024::LegacyReverseRequestHandlers> = None;
        let _: Option<legacy_2024::LegacyCreateMessageParams> = None;
        let _: Option<legacy_2024::LegacyCreateMessageResult> = None;
        let _: Option<legacy_2024::LegacyListRootsParams> = None;
        let _: Option<legacy_2024::LegacyListRootsResult> = None;

        // The intentionally unqualified integration surface retains legacy
        // reverse-JSON-RPC machinery; `modern` compile-fail docs above lock
        // that machinery out of the final-era namespace.
        let _: Option<RequestSender> = None;
        let _: Option<TransportSamplingSender> = None;
        let _: Option<TransportElicitationSender> = None;
        let _: Option<TransportRootsProvider> = None;
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn api_03_facade_tasks_resolver_rejects_one_dimension_invalid_descriptor() {
        use super::{
            ExtensionSettingsCompatibilityResolver, OfficialTasksNegotiationResolver, modern,
        };

        let mut descriptor = modern::official_tasks_descriptor();
        descriptor.resolver.version = 2;
        let settings = modern::official_tasks_empty_settings();
        let error = OfficialTasksNegotiationResolver
            .resolve(&descriptor, &settings, &settings)
            .expect_err("changing only the Tasks resolver version must reject");

        assert!(matches!(
            error,
            modern::ExtensionNegotiationError::SettingsCompatibilityRejected(id)
                if id == modern::OFFICIAL_TASKS_EXTENSION_ID
        ));
    }

    #[test]
    #[cfg(all(feature = "legacy-2024-11-05", feature = "apps"))]
    fn api_03_facade_exposes_apps_and_dual_era_configuration() {
        use super::{Client, DuplicateBehavior, LoggingConfig, McpResult, legacy_2024, modern};

        let settings =
            modern::McpAppsClientSettings::new(vec![modern::MCP_APPS_HTML_MIME_TYPE.to_owned()])
                .expect("facade must expose MCP Apps client settings admission");
        assert!(settings.supports_mcp_apps_html());

        let mut registry = modern::ExtensionDescriptorRegistry::new();
        let apps_id = modern::register_official_mcp_apps_extension(&mut registry)
            .expect("facade must expose MCP Apps descriptor registration");
        assert_eq!(apps_id.as_str(), modern::OFFICIAL_MCP_APPS_EXTENSION_ID);

        let _: fn(&mut Client, legacy_2024::LegacyReverseRequestHandlers) -> McpResult<()> =
            Client::set_reverse_request_handlers;
        let _: fn(modern::ServerBuilder, DuplicateBehavior) -> modern::ServerBuilder =
            modern::ServerBuilder::on_duplicate;
        let _: fn(modern::ServerBuilder, LoggingConfig) -> modern::ServerBuilder =
            modern::ServerBuilder::logging;
        let _: Option<modern::ExtensionSettingsResolution> = None;
        let _: Option<modern::McpAppsNegotiationResolver> = None;
        use super::prelude::{
            DuplicateBehavior as PreludeDuplicateBehavior, LoggingConfig as PreludeLoggingConfig,
            McpAppsClientSettings as PreludeMcpAppsClientSettings,
        };

        let _: Option<PreludeDuplicateBehavior> = None;
        let _: Option<PreludeLoggingConfig> = None;
        let _: Option<PreludeMcpAppsClientSettings> = None;
    }

    #[test]
    fn api_03_facade_exposes_split_transport_contracts() {
        use std::io::Cursor;

        use super::{
            AsyncStdioTransport, MemoryRecvHalf, MemorySendHalf, StdioTransport, Transport,
            TransportRecvHalf, TransportSendHalf, TwoPhaseTransport, prelude, transport,
        };

        fn requires_two_phase_transport<T: TwoPhaseTransport>() {}
        fn requires_split_halves<R: TransportRecvHalf, W: TransportSendHalf>() {}

        requires_two_phase_transport::<StdioTransport<Cursor<Vec<u8>>, Vec<u8>>>();
        let _: Option<AsyncStdioTransport> = None;
        let _ = requires_split_halves::<MemoryRecvHalf, MemorySendHalf>;
        let _ = requires_split_halves::<prelude::MemoryRecvHalf, prelude::MemorySendHalf>;
        let _: Option<transport::MemoryRecvHalf> = None;
        let _: Option<transport::MemorySendHalf> = None;
        let _: Option<transport::sse::SseEvent> = None;
        let _: Option<&dyn Transport> = None;
    }

    #[test]
    fn facade_reexports_transport_ingress_sse_payload_and_progress_types() {
        use super::{
            ProgressCallback, ServerHttpSseResponse, StreamableHttpRequestIngress,
            StreamableHttpRequestResponseMessage, StreamableHttpRequestResponseSender, modern,
            prelude,
        };

        let _: Option<StreamableHttpRequestIngress> = None;
        let _: Option<StreamableHttpRequestResponseMessage> = None;
        let _: Option<StreamableHttpRequestResponseSender> = None;
        let _: Option<ServerHttpSseResponse> = None;
        let _: Option<ProgressCallback<'_>> = None;

        let _: Option<modern::StreamableHttpRequestIngress> = None;
        let _: Option<modern::StreamableHttpRequestResponseMessage> = None;
        let _: Option<modern::StreamableHttpRequestResponseSender> = None;

        let _: Option<prelude::StreamableHttpRequestIngress> = None;
        let _: Option<prelude::StreamableHttpRequestResponseMessage> = None;
        let _: Option<prelude::StreamableHttpRequestResponseSender> = None;
        let _: Option<prelude::ServerHttpSseResponse> = None;
        let _: Option<prelude::ProgressCallback<'_>> = None;

        #[cfg(feature = "legacy-2024-11-05")]
        {
            use super::DualEraHttpLegacySseResponse;

            let _: Option<DualEraHttpLegacySseResponse> = None;
            let _: Option<prelude::DualEraHttpLegacySseResponse> = None;
        }
    }

    #[test]
    fn facade_reexports_server_http_endpoint_error_beside_its_endpoint() {
        use super::{ServerHttpEndpoint, ServerHttpEndpointError, prelude, server};

        let _: Option<ServerHttpEndpoint> = None;
        let _: Option<ServerHttpEndpointError> = None;
        let _: Option<server::ServerHttpEndpoint> = None;
        let _: Option<server::ServerHttpEndpointError> = None;
        let _: Option<prelude::ServerHttpEndpoint> = None;
        let _: Option<prelude::ServerHttpEndpointError> = None;
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn facade_closes_modern_task_handle_and_sse_response_method_signatures() {
        use super::{
            Cx, FinalCancelTaskResult, FinalTask, FinalTaskHandle, FinalTaskId,
            FinalTaskInputResponses, FinalTaskWatch, FinalUpdateTaskResult, HttpClientError,
            ServerHttpEndpointError, ServerHttpRequestCancellation, ServerHttpSseResponse,
            SseEvent, SseLimits, modern, prelude,
        };

        async fn drive_task_handle(
            client: &mut modern::HttpClient,
            cx: &Cx,
            task_id: FinalTaskId,
            input_responses: FinalTaskInputResponses,
            limits: SseLimits,
        ) -> Result<(), HttpClientError> {
            let mut handle: FinalTaskHandle = client.attach_final_task(cx, task_id).await?;
            let _: &FinalTask = client.poll_final_task(cx, &mut handle).await?;
            let _: FinalUpdateTaskResult = client
                .resume_final_task(cx, &mut handle, input_responses)
                .await?;
            let _: FinalCancelTaskResult = client.cancel_final_task(cx, &handle).await?;
            let watch: FinalTaskWatch<'_, '_> =
                client.watch_final_task(cx, &mut handle, limits).await?;
            drop(watch);
            Ok(())
        }

        let _ = drive_task_handle;

        let _: fn(&ServerHttpSseResponse) -> ServerHttpRequestCancellation =
            ServerHttpSseResponse::cancellation;
        let _: fn(&ServerHttpSseResponse, &Cx) -> Result<SseEvent, ServerHttpEndpointError> =
            ServerHttpSseResponse::recv_event;
        let _: fn(&prelude::ServerHttpSseResponse) -> prelude::ServerHttpRequestCancellation =
            prelude::ServerHttpSseResponse::cancellation;
        let _: fn(
            &prelude::ServerHttpSseResponse,
            &Cx,
        ) -> Result<prelude::SseEvent, prelude::ServerHttpEndpointError> =
            prelude::ServerHttpSseResponse::recv_event;
    }

    #[test]
    #[cfg(all(feature = "tasks", any(unix, feature = "websocket-experimental")))]
    fn facade_closes_caller_owned_task_workflow_signatures() {
        use super::{
            Cx, FinalTask, FinalTaskHandle, FinalTaskId, FinalTaskInputResponses,
            FinalTaskWaitOutcome, FinalTaskWaitPolicy, FinalUpdateTaskResult,
            McpRequestCancellation, modern,
        };

        #[cfg(unix)]
        async fn drive_stdio(
            client: &mut modern::Client,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<()> {
            let mut handle: FinalTaskHandle =
                client.attach_final_task(cx, cancellation, task_id).await?;
            let _: FinalTaskWaitOutcome = client
                .wait_final_task(
                    cx,
                    cancellation,
                    &mut handle,
                    FinalTaskWaitPolicy::default(),
                )
                .await?;
            let _: FinalUpdateTaskResult = client
                .resume_final_task(cx, cancellation, &mut handle, input_responses)
                .await?;
            let _: &FinalTask = client
                .poll_final_task(cx, cancellation, &mut handle)
                .await?;
            Ok(())
        }

        #[cfg(feature = "websocket-experimental")]
        async fn drive_websocket<IO>(
            client: &mut modern::WebSocketClient<IO>,
            cx: &Cx,
            cancellation: &McpRequestCancellation,
            task_id: FinalTaskId,
            input_responses: FinalTaskInputResponses,
        ) -> McpResult<()>
        where
            IO: asupersync::io::AsyncRead + asupersync::io::AsyncWrite + Unpin + Send + 'static,
        {
            let mut handle: FinalTaskHandle =
                client.attach_final_task(cx, cancellation, task_id).await?;
            let _: FinalTaskWaitOutcome = client
                .wait_final_task(
                    cx,
                    cancellation,
                    &mut handle,
                    FinalTaskWaitPolicy::default(),
                )
                .await?;
            let _: FinalUpdateTaskResult = client
                .resume_final_task(cx, cancellation, &mut handle, input_responses)
                .await?;
            let _: &FinalTask = client
                .poll_final_task(cx, cancellation, &mut handle)
                .await?;
            Ok(())
        }

        #[cfg(unix)]
        let _ = drive_stdio;
        #[cfg(feature = "websocket-experimental")]
        let _ = drive_websocket::<asupersync::net::TcpStream>;
    }

    #[test]
    #[cfg(all(feature = "proxy", feature = "tasks"))]
    fn facade_reexports_final_proxy_listener_and_modern_progress_binding_surface() {
        use super::{
            FinalProgressCallback, ProxyAsyncRequest, ProxyBackend, ProxyFinalTaskListener,
            ProxyFinalTaskListenerEvent, ProxyTaskLimits, ProxyUpstreamAdapter,
            ProxyUpstreamBinding, ProxyUpstreamBindingRegistry, modern, prelude,
        };

        let _: Option<FinalProgressCallback<'_>> = None;
        let _: Option<Box<dyn ProxyAsyncRequest>> = None;
        let _: Option<Box<dyn ProxyBackend>> = None;
        let _: Option<Box<dyn ProxyFinalTaskListener>> = None;
        let _: Option<ProxyFinalTaskListenerEvent> = None;
        let limits = ProxyTaskLimits::new(16, 4).unwrap();
        let _: super::server::ProxyTaskLimits = limits;
        let _: modern::ProxyTaskLimits = limits;
        let _: prelude::ProxyTaskLimits = limits;
        assert_eq!(limits.maximum_tasks(), 16);
        assert_eq!(limits.maximum_tasks_per_owner(), 4);
        let _: Option<ProxyUpstreamAdapter> = None;
        let _: Option<ProxyUpstreamBinding> = None;
        let _: Option<ProxyUpstreamBindingRegistry> = None;

        let _: Option<modern::FinalProgressCallback<'_>> = None;
        let _: Option<Box<dyn super::server::ProxyAsyncRequest>> = None;
        let _: Option<modern::ProxyUpstreamAdapter> = None;
        let _: Option<modern::ProxyUpstreamBinding> = None;
        let _: Option<modern::ProxyUpstreamBindingRegistry> = None;

        let _: Option<Box<dyn prelude::ProxyAsyncRequest>> = None;
        let _: Option<Box<dyn prelude::ProxyBackend>> = None;
        let _: Option<Box<dyn prelude::ProxyFinalTaskListener>> = None;
        let _: Option<prelude::ProxyFinalTaskListenerEvent> = None;
    }

    #[test]
    #[cfg(feature = "tasks")]
    fn api_03_tasks_policy_rejects_one_dimension_invalid_identifier() {
        use super::modern;

        let admitted = modern::FinalTaskId::parse("task-42")
            .expect("baseline final task identifier must be admitted");
        let rejected = modern::FinalTaskId::parse(format!("{}\u{0000}", admitted.as_str()))
            .expect_err("changing only the identifier to include a control code point must reject");

        assert_eq!(rejected, modern::TaskWireError::Invalid("taskId"));
    }

    #[test]
    #[cfg(all(feature = "legacy-2024-11-05", feature = "tasks"))]
    fn prelude_reexports_final_typed_and_http_endpoints() {
        use std::collections::HashMap;

        use super::prelude::{
            BoundHttpServer, Client, DualEraHttpEndpoint, DualEraHttpEndpointConfig,
            DualEraHttpEndpointError, FinalCallToolResult, FinalGetPromptResult,
            FinalReadResourceResult, FinalToolCallOutcome, HttpNonquiescentShutdown,
            HttpServerShutdown, HttpShutdownSettlement, JsonValue, McpResult, ModernHttpClient,
            ModernHttpClientError, ModernHttpConnectOutcome, ModernHttpSubscriptionListenCollector,
            ModernHttpSubscriptionListenError, ServerHttpEndpoint, ServerHttpEndpointError,
            ServerHttpEndpointResponse, ServerHttpSession, SseLimits, SubscriptionListenCollector,
            auto,
        };

        let _: fn(&mut Client, &str, JsonValue) -> McpResult<FinalCallToolResult> =
            Client::call_tool_final;
        let _: fn(&mut Client, &str, JsonValue) -> McpResult<FinalToolCallOutcome> =
            Client::call_tool_final_outcome;
        let _: fn(&mut Client, &str) -> McpResult<FinalReadResourceResult> =
            Client::read_resource_final;
        let _: fn(&mut Client, &str, HashMap<String, String>) -> McpResult<FinalGetPromptResult> =
            Client::get_prompt_final;
        let _: Option<FinalCallToolResult> = None;
        let _: Option<FinalReadResourceResult> = None;
        let _: Option<FinalGetPromptResult> = None;
        let _: Option<SubscriptionListenCollector> = None;
        let _: Option<ModernHttpSubscriptionListenCollector> = None;
        let _: Option<ModernHttpSubscriptionListenError> = None;
        let _: Option<SseLimits> = None;
        let _: Option<ModernHttpClient> = None;
        let _: Option<ModernHttpClientError> = None;
        let _: Option<ModernHttpConnectOutcome> = None;
        let _: Option<ServerHttpEndpoint> = None;
        let _: Option<ServerHttpEndpointError> = None;
        let _: Option<ServerHttpSession> = None;
        let _: Option<ServerHttpEndpointResponse> = None;
        let _: Option<BoundHttpServer> = None;
        let _: Option<HttpServerShutdown> = None;
        let _: Option<HttpNonquiescentShutdown> = None;
        let _: Option<HttpShutdownSettlement> = None;
        let _: Option<DualEraHttpEndpoint> = None;
        let _: Option<DualEraHttpEndpointConfig> = None;
        let _: Option<DualEraHttpEndpointError> = None;
        assert_eq!(
            auto::client_builder().selected_protocol_plan().policy(),
            auto::ProtocolPolicy::Auto
        );
    }

    #[test]
    #[cfg(feature = "legacy-2024-11-05")]
    fn api_02_rejects_one_field_legacy_version_in_final_request() {
        use super::{legacy_2024, modern};

        let final_request = modern::FinalHttpRequestMetadata {
            version: modern::RequestVersionMetadata {
                header_version: Some(modern::PROTOCOL_VERSION),
                body_version: Some(modern::PROTOCOL_VERSION),
            },
            header_method: Some(modern::SERVER_DISCOVER_METHOD),
            body_method: Some(modern::SERVER_DISCOVER_METHOD),
            header_name: None,
            body_name: None,
        };
        assert!(modern::admit_final_http_request(final_request).is_ok());

        let legacy_version_in_final_request = modern::FinalHttpRequestMetadata {
            version: modern::RequestVersionMetadata {
                body_version: Some(legacy_2024::PROTOCOL_VERSION),
                ..final_request.version
            },
            ..final_request
        };
        let error = modern::admit_final_http_request(legacy_version_in_final_request)
            .expect_err("changing only the body version to legacy must be rejected");

        assert!(matches!(
            error,
            modern::RequestAdmissionError::HeaderMismatch(header)
                if header.reason() == modern::HeaderMismatchReason::HeaderBodyVersionMismatch
        ));
    }

    #[test]
    fn limit_01_integration_positive() {
        use super::{
            AdmissionController, AdmissionPartition, AuthorizationFlowQuotaKey,
            DEFAULT_CANCELLATION_REASON_MAX_BYTES, DEFAULT_CURSOR_MAX_BYTES,
            DEFAULT_JSON_RPC_MAX_BODY_BYTES, DEFAULT_METADATA_MAX_BYTES,
            DEFAULT_METADATA_MAX_ENTRIES, DEFAULT_URI_MAX_BYTES, PreAuthSourceBucketKey,
            ProtocolLimit, ProtocolLimits, QuotaPartitionKey,
        };

        let limits = ProtocolLimits::builder()
            .json_rpc_max_body_bytes(DEFAULT_JSON_RPC_MAX_BODY_BYTES)
            .metadata_max_entries(DEFAULT_METADATA_MAX_ENTRIES)
            .metadata_max_bytes(DEFAULT_METADATA_MAX_BYTES)
            .uri_max_bytes(DEFAULT_URI_MAX_BYTES)
            .cancellation_reason_max_bytes(DEFAULT_CANCELLATION_REASON_MAX_BYTES)
            .cursor_max_bytes(DEFAULT_CURSOR_MAX_BYTES)
            .build()
            .expect("public builder must admit documented limits");

        assert_eq!(
            limits
                .configured_units(ProtocolLimit::MetadataEntries)
                .expect("countable"),
            usize::from(DEFAULT_METADATA_MAX_ENTRIES)
        );

        let pre_auth_key =
            PreAuthSourceBucketKey::from_listener_and_source("mcp.example.test", "tcp:203.0.113.8")
                .expect("pre-auth source bucket admits");
        let pre_auth_partition = AdmissionPartition::pre_auth(pre_auth_key);
        assert!(pre_auth_partition.is_pre_auth());
        assert!(!pre_auth_partition.is_verified());

        let verified_key = QuotaPartitionKey::from_verified_security_facts(
            "org.fastmcp.provider",
            1,
            "https://auth.example.test",
            "mcp://servers/main",
            "tenant-1",
            "subject-user-42",
        )
        .expect("verified security facts admit");
        let verified_partition = AdmissionPartition::verified(verified_key);
        assert!(verified_partition.is_verified());
        assert!(!verified_partition.is_pre_auth());

        let flow_key = AuthorizationFlowQuotaKey::from_configured_flow(
            "https://auth.example.test",
            "mcp://servers/main",
            "client-reg-1",
            "redirect-loopback",
            "auth-profile-modern",
        )
        .expect("flow key admits");
        let flow_partition = AdmissionPartition::authorization_flow(flow_key);
        assert!(!flow_partition.is_verified());
        assert!(!flow_partition.is_pre_auth());

        const CAPACITY: usize = 4;
        let controller = AdmissionController::with_capacities(limits.snapshot(), CAPACITY, 2)
            .expect("controller admits capacities");

        let mut reservation = controller
            .reserve(pre_auth_partition.clone(), 2)
            .expect("pre-auth reserve admits");
        assert_eq!(controller.global_in_use(), 2);
        assert_eq!(controller.partition_in_use(&pre_auth_partition), 2);

        reservation.commit().expect("commit succeeds");
        assert_eq!(controller.committed_work(), 2);
        assert_eq!(controller.global_in_use(), 2);

        reservation.release().expect("release succeeds");
        assert_eq!(controller.global_in_use(), 0);
        assert_eq!(controller.committed_work(), 0);
        assert_eq!(controller.release_count(), 1);
        assert_eq!(controller.live_reservation_count(), 0);
    }

    #[test]
    fn limit_01_integration_planted_negative() {
        use super::{
            AdmissionController, AdmissionError, AdmissionPartition,
            DEFAULT_CANCELLATION_REASON_MAX_BYTES, DEFAULT_CURSOR_MAX_BYTES,
            DEFAULT_JSON_RPC_MAX_BODY_BYTES, DEFAULT_METADATA_MAX_BYTES,
            DEFAULT_METADATA_MAX_ENTRIES, DEFAULT_URI_MAX_BYTES, HARD_METADATA_MAX_ENTRIES,
            PreAuthSourceBucketKey, ProtocolLimit, ProtocolLimits, QuotaPartitionKey,
            SealedAdmissionKeyError,
        };

        let limits = ProtocolLimits::builder()
            .json_rpc_max_body_bytes(DEFAULT_JSON_RPC_MAX_BODY_BYTES)
            .metadata_max_entries(DEFAULT_METADATA_MAX_ENTRIES)
            .metadata_max_bytes(DEFAULT_METADATA_MAX_BYTES)
            .uri_max_bytes(DEFAULT_URI_MAX_BYTES)
            .cancellation_reason_max_bytes(DEFAULT_CANCELLATION_REASON_MAX_BYTES)
            .cursor_max_bytes(DEFAULT_CURSOR_MAX_BYTES)
            .build()
            .expect("public builder must admit documented limits");

        let over_ceiling = ProtocolLimits::builder()
            .metadata_max_entries(HARD_METADATA_MAX_ENTRIES + 1)
            .build()
            .expect_err("exceeding hard ceiling must be rejected");
        assert!(matches!(
            over_ceiling,
            super::ProtocolLimitsError::ExceedsHardCeiling {
                limit: ProtocolLimit::MetadataEntries
            }
        ));

        assert_eq!(
            QuotaPartitionKey::try_from_request_identifier("untrusted-caller-req-id"),
            Err(SealedAdmissionKeyError::RequestSuppliedIdentifier)
        );
        assert_eq!(
            AdmissionPartition::try_from_request_identifier("untrusted-caller-req-id"),
            Err(SealedAdmissionKeyError::RequestSuppliedIdentifier)
        );

        const CAPACITY: usize = 4;
        let controller = AdmissionController::with_capacities(limits.snapshot(), CAPACITY, 2)
            .expect("controller admits capacities");
        let pre_auth_key =
            PreAuthSourceBucketKey::from_listener_and_source("mcp.example.test", "tcp:203.0.113.8")
                .expect("pre-auth source bucket admits");
        let pre_auth_partition = AdmissionPartition::pre_auth(pre_auth_key);

        let mut held = controller
            .reserve(pre_auth_partition.clone(), 1)
            .expect("valid reservation admits");
        let before_global = controller.global_in_use();
        let before_partition = controller.partition_in_use(&pre_auth_partition);
        let before_committed = controller.committed_work();
        let before_releases = controller.release_count();
        let before_admissions = controller.admission_count();

        let refusal = controller
            .reserve(pre_auth_partition.clone(), 2)
            .expect_err("over-partition reservation must refuse");
        assert_eq!(
            refusal,
            AdmissionError::PartitionCapacityExceeded {
                requested: 2,
                in_use: 1,
                limit: 2,
            }
        );

        assert_eq!(controller.global_in_use(), before_global);
        assert_eq!(
            controller.partition_in_use(&pre_auth_partition),
            before_partition
        );
        assert_eq!(controller.committed_work(), before_committed);
        assert_eq!(controller.release_count(), before_releases);
        assert_eq!(controller.admission_count(), before_admissions);

        held.release().expect("first release succeeds");
        let after_release_state = (
            controller.global_in_use(),
            controller.partition_in_use(&pre_auth_partition),
            controller.committed_work(),
            controller.release_count(),
            controller.live_reservation_count(),
            controller.admission_count(),
        );
        assert_eq!(after_release_state.4, 0);

        assert_eq!(
            held.release().expect_err("second release must fail"),
            AdmissionError::AlreadySettled
        );
        assert_eq!(
            (
                controller.global_in_use(),
                controller.partition_in_use(&pre_auth_partition),
                controller.committed_work(),
                controller.release_count(),
                controller.live_reservation_count(),
                controller.admission_count(),
            ),
            after_release_state
        );
    }

    #[test]
    fn http_03_integration_positive() {
        use super::client::{
            BoundBearerCredential, HttpEndpointConfig, MODERN_MCP_ACCEPT,
            MODERN_MCP_ACCEPT_ENCODING, MODERN_MCP_CONTENT_TYPE, ModernHttpRequest,
            ModernHttpResponseKind, SubscriptionTimeoutPolicy, validate_response_head,
        };
        use super::{CanonicalHttpUrl, ProtocolPolicy};
        use std::time::Duration;

        let target_url = CanonicalHttpUrl::parse("https://mcp.example.test/mcp")
            .expect("canonical https url must parse");

        let credential = BoundBearerCredential::bind(target_url.clone(), "bearer-secret-token-999")
            .expect("bound bearer credential admits matching https target");
        assert_eq!(credential.resource(), &target_url);

        let debug_cred = format!("{credential:?}");
        assert!(debug_cred.contains("<redacted>"));
        assert!(!debug_cred.contains("bearer-secret-token-999"));

        let request = ModernHttpRequest::new(
            target_url.as_str(),
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec(),
            "2026-07-28",
            "ping",
            Some("fastmcp-client".to_owned()),
        )
        .expect("modern http request admits")
        .with_authorization(&credential);

        let headers = request.headers();
        assert_eq!(
            headers,
            vec![
                (
                    "Content-Type".to_owned(),
                    MODERN_MCP_CONTENT_TYPE.to_owned()
                ),
                ("Accept".to_owned(), MODERN_MCP_ACCEPT.to_owned()),
                (
                    "Accept-Encoding".to_owned(),
                    MODERN_MCP_ACCEPT_ENCODING.to_owned()
                ),
                ("MCP-Protocol-Version".to_owned(), "2026-07-28".to_owned()),
                ("Mcp-Method".to_owned(), "ping".to_owned()),
                ("Mcp-Name".to_owned(), "fastmcp-client".to_owned()),
                (
                    "Authorization".to_owned(),
                    "Bearer bearer-secret-token-999".to_owned()
                ),
            ]
        );

        let json_head = validate_response_head(
            200,
            &[
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Content-Encoding".to_owned(), "identity".to_owned()),
            ],
        )
        .expect("json response head validates");
        assert_eq!(json_head.kind(), ModernHttpResponseKind::Json);

        let sse_head = validate_response_head(
            200,
            &[(
                "Content-Type".to_owned(),
                "text/event-stream; charset=utf-8".to_owned(),
            )],
        )
        .expect("sse response head validates");
        assert_eq!(sse_head.kind(), ModernHttpResponseKind::Sse);

        let endpoint_config = HttpEndpointConfig::new(
            ProtocolPolicy::ModernOnly,
            Some("https://mcp.example.test/mcp".to_owned()),
            None,
            None,
            "credential-partition-alpha".to_owned(),
            "security-partition-omega".to_owned(),
            "transport-profile-v1".to_owned(),
            1,
            2,
            0,
        )
        .expect("endpoint config admits");
        assert_eq!(endpoint_config.policy(), ProtocolPolicy::ModernOnly);

        let sub_policy =
            SubscriptionTimeoutPolicy::new(Duration::from_secs(45), Duration::from_secs(600))
                .expect("subscription timeout policy admits");
        assert_eq!(sub_policy.idle_timeout(), Duration::from_secs(45));
        assert_eq!(sub_policy.absolute_timeout(), Duration::from_secs(600));
    }

    #[test]
    fn http_03_integration_planted_negative() {
        use super::client::{
            BearerBindingError, BoundBearerCredential, HttpEndpointConfig, HttpEndpointConfigError,
            ModernHttpExecutorError, ModernHttpRequest, validate_response_head,
        };
        use super::{CanonicalHttpUrl, ProtocolPolicy};

        let cleartext_remote = CanonicalHttpUrl::parse("http://insecure.example.test/mcp")
            .expect("cleartext remote url parses");
        assert_eq!(
            BoundBearerCredential::bind(cleartext_remote, "secret")
                .expect_err("cleartext remote must fail"),
            BearerBindingError::CleartextResource
        );

        let cleartext_loopback = CanonicalHttpUrl::parse("http://127.0.0.1:8080/mcp")
            .expect("cleartext loopback url parses");
        assert_eq!(
            BoundBearerCredential::bind(cleartext_loopback, "secret")
                .expect_err("cleartext loopback must fail"),
            BearerBindingError::CleartextResource
        );

        let secure_url = CanonicalHttpUrl::parse("https://mcp.example.test/mcp")
            .expect("secure https url parses");
        assert_eq!(
            BoundBearerCredential::bind(secure_url.clone(), "").expect_err("empty token must fail"),
            BearerBindingError::EmptyToken
        );

        assert_eq!(
            BoundBearerCredential::bind(secure_url.clone(), "secret\r\ninjected-header")
                .expect_err("newline injected token must fail"),
            BearerBindingError::InvalidTokenBytes
        );

        let cred = BoundBearerCredential::bind(secure_url, "secret").unwrap();
        let cross_origin_req = ModernHttpRequest::new(
            "https://other-domain.example.test/mcp",
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec(),
            "2026-07-28",
            "ping",
            None,
        )
        .unwrap()
        .with_authorization(&cred);
        assert!(
            cross_origin_req
                .headers()
                .iter()
                .all(|(k, _)| k != "Authorization"),
            "bearer credential must not leak across distinct canonical targets"
        );

        let gzip_head = validate_response_head(
            200,
            &[
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Content-Encoding".to_owned(), "gzip".to_owned()),
            ],
        );
        assert!(matches!(
            gzip_head,
            Err(ModernHttpExecutorError::UnsupportedContentEncoding)
        ));

        let html_head =
            validate_response_head(200, &[("Content-Type".to_owned(), "text/html".to_owned())]);
        assert!(matches!(
            html_head,
            Err(ModernHttpExecutorError::UnsupportedSuccessContentType)
        ));

        let redirect_head = validate_response_head(
            302,
            &[(
                "Location".to_owned(),
                "https://redirect.example.test/mcp".to_owned(),
            )],
        );
        assert!(matches!(
            redirect_head,
            Err(ModernHttpExecutorError::Redirect { status: 302 })
        ));

        let missing_endpoint = HttpEndpointConfig::new(
            ProtocolPolicy::ModernOnly,
            None,
            None,
            None,
            "cred-part".to_owned(),
            "sec-part".to_owned(),
            "profile".to_owned(),
            1,
            1,
            0,
        );
        assert!(matches!(
            missing_endpoint,
            Err(HttpEndpointConfigError::MissingModernPostTarget {
                policy: ProtocolPolicy::ModernOnly
            })
        ));
    }
}
