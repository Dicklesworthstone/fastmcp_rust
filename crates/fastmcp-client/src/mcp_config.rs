//! MCP Configuration file support for server registry.
//!
//! This module provides configuration file parsing and client creation from config.
//! It supports the standard MCP configuration format used by Claude Desktop and other clients.
//!
//! # Configuration Format
//!
//! The standard format is JSON with the following structure:
//!
//! ```json
//! {
//!     "mcpServers": {
//!         "server-name": {
//!             "command": "npx",
//!             "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path"],
//!             "env": {
//!                 "EXAMPLE_ENV": "example-value"
//!             }
//!         }
//!     }
//! }
//! ```
//!
//! # Usage
//!
//! ```ignore
//! use fastmcp_rust::{
//!     Cx,
//!     mcp_config::{ConfigError, ConfigLoader, McpConfig},
//! };
//!
//! // Load from default location
//! let config = ConfigLoader::default().load()?;
//!
//! // Create a client for a specific server
//! # async fn create_client(config: &McpConfig, cx: &Cx) -> Result<(), ConfigError> {
//! let client = config.client(cx, "filesystem").await?;
//! # let _ = client;
//! # Ok(())
//! # }
//!
//! // Or load from a specific path
//! let config = McpConfig::from_file("/path/to/config.json")?;
//! ```
//!
//! # Default Locations
//!
//! Project files in `.mcp/config.json` and `.vscode/mcp.json` are searched
//! first. User locations require an absolute base directory.
//!
//! - macOS searches `~/Library/Application Support/Claude/claude_desktop_config.json`
//!   then `~/.config/mcp/config.json`.
//! - Windows searches `%APPDATA%\Claude\claude_desktop_config.json` then
//!   `%USERPROFILE%\.mcp\config.json`.
//! - Other Unix platforms search `mcp/config.json` then
//!   `Claude/claude_desktop_config.json` under an absolute `$XDG_CONFIG_HOME`,
//!   falling back to `~/.config`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use asupersync::Cx;
use fastmcp_core::{CanonicalHttpUrl, McpError};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::{
    Client, ClientBuilder, ClientProtocolPlan, HttpClient, HttpClientError, RequestTimeoutPolicy,
};
use fastmcp_protocol::protocol_policy::{
    FASTMCP_PROTOCOL_POLICY_ENV, HttpEndpointBundle, HttpEndpointBundleError, HttpRouteKind,
    ProtocolPolicy,
};

mod input;
mod parse;

pub use parse::jsonc_source_for_path;

/// Default maximum serialized configuration file size, in bytes.
///
/// Use [`McpConfig::from_file_with_limit`] to choose an explicit larger or
/// smaller bound. This is a configuration-file bound, not an MCP wire limit.
pub const DEFAULT_MAX_CONFIG_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Project files searched before platform-specific configuration, in order.
/// The CLI also inventories these files when listing all configured servers.
pub const PROJECT_CONFIG_PATHS: [&str; 2] = [".mcp/config.json", ".vscode/mcp.json"];

/// Checks the command, arguments and optional working directory of a stdio
/// launch without resolving paths or consulting the host environment.
/// Arguments can be empty. All accepted strings are passed through verbatim.
///
/// # Errors
///
/// Returns a diagnostic without input data for a blank command, an empty
/// working directory or an embedded NUL in any of these fields.
pub fn validate_stdio_launch<'a>(
    command: &str,
    args: impl IntoIterator<Item = &'a str>,
    cwd: Option<&Path>,
) -> Result<(), &'static str> {
    if command.trim().is_empty() || command.contains('\0') {
        return Err("Invalid stdio command");
    }
    if cwd.is_some_and(|path| {
        let raw = path.as_os_str();
        raw.is_empty() || raw.as_encoded_bytes().contains(&0)
    }) {
        return Err("Invalid stdio working directory");
    }
    if args.into_iter().any(|arg| arg.contains('\0')) {
        return Err("Invalid stdio argument");
    }
    Ok(())
}

/// Whether a stdio launch can represent this setting as a single `name=value`
/// entry. Values may be empty and may contain additional equals signs.
#[must_use]
pub fn is_valid_stdio_environment_entry(name: &str, value: &str) -> bool {
    !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0')
}

pub(crate) fn validate_stdio_environment(
    env: &HashMap<String, String, impl std::hash::BuildHasher>,
) -> Result<(), &'static str> {
    if env
        .iter()
        .all(|(name, value)| is_valid_stdio_environment_entry(name, value))
    {
        Ok(())
    } else {
        // Both names and values can contain credentials.
        Err("Invalid stdio environment entry")
    }
}

/// Validates a configured stdio environment and returns the explicit launch
/// policy, if present. A registry can be shared between builds, so feature
/// availability is checked only when connecting.
///
/// # Errors
///
/// Returns a diagnostic without input data for an unrepresentable entry or
/// an invalid `FASTMCP_PROTOCOL_POLICY` spelling.
pub fn validate_configured_stdio_environment(
    env: &HashMap<String, String, impl std::hash::BuildHasher>,
) -> Result<Option<ProtocolPolicy>, &'static str> {
    validate_stdio_environment(env)?;
    env.get(FASTMCP_PROTOCOL_POLICY_ENV)
        .map(|value| {
            ProtocolPolicy::from_launch_value(value)
                .ok_or("FASTMCP_PROTOCOL_POLICY must be auto, modern-only, or legacy-only")
        })
        .transpose()
}

// ============================================================================
// Configuration Types
// ============================================================================

/// MCP configuration file containing server definitions.
///
/// Accepts native `mcpServers`, TOML `mcp_servers`, and literal VS Code `servers`
/// registries. Native registries also accept the nested stdio transport from
/// `fastmcp install --target cline`, with an optional outer `disabled` flag.
/// It imports as a normal stdio command and exports in flat native form.
/// Other Cline controls and nested remote transports are unsupported.
/// Entries may describe stdio commands or explicit
/// `{"type":"http","url":"https://example.test/mcp"}` Streamable HTTP
/// endpoints. HTTP shorthand selects immutable `ModernOnly` policy; it never
/// guesses legacy routes or imports credentials. Mixed registry dialects and
/// unsupported execution or security controls are refused. Serialization
/// retains the native format with explicit HTTP endpoint bundles.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConfig {
    /// Server configurations keyed by name.
    pub mcp_servers: HashMap<String, ServerConfig>,
}

impl std::fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let enabled_server_count = self
            .mcp_servers
            .values()
            .filter(|config| !config.disabled)
            .count();
        f.debug_struct("McpConfig")
            .field("server_count", &self.mcp_servers.len())
            .field("enabled_server_count", &enabled_server_count)
            .field(
                "disabled_server_count",
                &self.mcp_servers.len().saturating_sub(enabled_server_count),
            )
            .finish()
    }
}

/// Configuration for a single MCP server.
#[derive(Clone)]
pub struct ServerConfig {
    /// Command to execute (e.g., "npx", "uvx", "python").
    ///
    /// HTTP-only entries have no command. Setting this field does not change
    /// their transport; construct a new stdio configuration to select stdio.
    pub command: String,

    /// Arguments to pass to the command.
    pub args: Vec<String>,

    /// Environment variables to set. An explicit `FASTMCP_PROTOCOL_POLICY`
    /// must be `auto`, `modern-only`, or `legacy-only` on import and export.
    pub env: HashMap<String, String>,

    /// Working directory for the server process.
    pub cwd: Option<String>,

    /// Whether the server is disabled.
    pub disabled: bool,

    /// Optional immutable HTTP route configuration for this server.
    ///
    /// This config is separate from the stdio command surface. It never
    /// derives a route from a peer, discovery response, redirect, or origin.
    http: Option<HttpEndpointConfig>,
    // Absence of a command in an admitted HTTP entry is a transport decision,
    // not an empty executable name or a command to infer later from public
    // field mutation. Explicit native command + HTTP bundles retain both APIs.
    stdio_configured: bool,
}

impl Serialize for ServerConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::{Error as _, SerializeStruct as _};

        if self.has_conflicting_stdio_settings() {
            return Err(serde::ser::Error::custom(
                "HTTP-only server configuration contains stdio settings",
            ));
        }
        if self.stdio_configured {
            validate_stdio_launch(
                &self.command,
                self.args.iter().map(String::as_str),
                self.cwd.as_deref().map(Path::new),
            )
            .map_err(S::Error::custom)?;
            let _ = validate_configured_stdio_environment(&self.env).map_err(S::Error::custom)?;
        }
        let mut state = serializer
            .serialize_struct("ServerConfig", if self.stdio_configured { 6 } else { 2 })?;
        if self.stdio_configured {
            state.serialize_field("command", &self.command)?;
            state.serialize_field("args", &self.args)?;
            state.serialize_field("env", &self.env)?;
            state.serialize_field("cwd", &self.cwd)?;
        }
        state.serialize_field("disabled", &self.disabled)?;
        state.serialize_field("http", &self.http)?;
        state.end()
    }
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("command_set", &!self.command.is_empty())
            .field("arg_count", &self.args.len())
            .field("env_var_count", &self.env.len())
            .field("cwd_set", &self.cwd.is_some())
            .field("disabled", &self.disabled)
            .field("stdio_configured", &self.stdio_configured)
            .field("http_configured", &self.http.is_some())
            .finish()
    }
}

impl ServerConfig {
    /// Creates a new server configuration.
    #[must_use]
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            args: Vec::new(),
            env: HashMap::new(),
            cwd: None,
            disabled: false,
            http: None,
            stdio_configured: true,
        }
    }

    fn from_http_bundle(http: HttpEndpointConfig) -> Self {
        Self {
            command: String::new(),
            args: Vec::new(),
            env: HashMap::new(),
            cwd: None,
            disabled: false,
            http: Some(http),
            stdio_configured: false,
        }
    }

    fn has_conflicting_stdio_settings(&self) -> bool {
        !self.stdio_configured
            && (!self.command.is_empty()
                || !self.args.is_empty()
                || !self.env.is_empty()
                || self.cwd.is_some())
    }

    /// Whether this entry was configured for stdio, independently of HTTP
    /// routes, its disabled flag, or subsequent changes to the command text.
    #[must_use]
    pub const fn has_stdio_transport(&self) -> bool {
        self.stdio_configured
    }

    /// Adds arguments.
    #[must_use]
    pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Adds an environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Sets the working directory.
    #[must_use]
    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Sets the disabled flag.
    #[must_use]
    pub fn disabled(mut self) -> Self {
        self.disabled = true;
        self
    }

    /// Attaches an already validated, immutable HTTP endpoint configuration.
    #[must_use]
    pub fn with_http_endpoint_config(mut self, http: HttpEndpointConfig) -> Self {
        self.http = Some(http);
        self
    }

    /// Returns this server's immutable HTTP endpoint configuration, if any.
    #[must_use]
    pub const fn http_endpoint_config(&self) -> Option<&HttpEndpointConfig> {
        self.http.as_ref()
    }
}

/// Typed refusal while parsing configured HTTP endpoint routes.
///
/// The error deliberately retains route roles rather than raw endpoint text,
/// so configuration diagnostics do not disclose query values or userinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpEndpointConfigError {
    /// A configured target is not a canonical HTTP(S) URL.
    InvalidTarget {
        /// The configured route whose URL was rejected.
        route: HttpRouteKind,
    },
    /// HTTP endpoint URLs cannot carry credentials in their authority.
    UserinfoNotAllowed {
        /// The configured route whose URL carried userinfo.
        route: HttpRouteKind,
    },
    /// The policy required a modern POST route that was not configured.
    MissingModernPostTarget {
        /// The explicit policy being validated.
        policy: ProtocolPolicy,
    },
    /// The policy required a legacy SSE GET route that was not configured.
    MissingLegacySseTarget {
        /// The explicit policy being validated.
        policy: ProtocolPolicy,
    },
    /// The policy required a legacy message POST route that was not configured.
    MissingLegacyMessagePostTarget {
        /// The explicit policy being validated.
        policy: ProtocolPolicy,
    },
    /// A configured route included an HTTP fragment.
    FragmentNotAllowed {
        /// The configured route whose fragment was rejected.
        route: HttpRouteKind,
    },
    /// Two configured routes collide on the same method and canonical target.
    RouteCollision {
        /// The first colliding configured route.
        first: HttpRouteKind,
        /// The second colliding configured route.
        second: HttpRouteKind,
    },
}

impl std::fmt::Display for HttpEndpointConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget { route } => {
                write!(
                    formatter,
                    "configured {route} target is not a valid HTTP(S) URL"
                )
            }
            Self::UserinfoNotAllowed { route } => {
                write!(
                    formatter,
                    "configured {route} target must not contain userinfo"
                )
            }
            Self::MissingModernPostTarget { policy } => write!(
                formatter,
                "{policy:?} requires an explicit modern MCP POST target"
            ),
            Self::MissingLegacySseTarget { policy } => write!(
                formatter,
                "{policy:?} requires an explicit legacy SSE GET target"
            ),
            Self::MissingLegacyMessagePostTarget { policy } => write!(
                formatter,
                "{policy:?} requires an explicit legacy message POST target"
            ),
            Self::FragmentNotAllowed { route } => {
                write!(
                    formatter,
                    "configured {route} target must not contain a fragment"
                )
            }
            Self::RouteCollision { first, second } => {
                write!(formatter, "configured {first} and {second} routes collide")
            }
        }
    }
}

impl std::error::Error for HttpEndpointConfigError {}

impl From<HttpEndpointBundleError> for HttpEndpointConfigError {
    fn from(error: HttpEndpointBundleError) -> Self {
        match error {
            HttpEndpointBundleError::MissingModernPostTarget { policy } => {
                Self::MissingModernPostTarget { policy }
            }
            HttpEndpointBundleError::MissingLegacySseTarget { policy } => {
                Self::MissingLegacySseTarget { policy }
            }
            HttpEndpointBundleError::MissingLegacyMessagePostTarget { policy } => {
                Self::MissingLegacyMessagePostTarget { policy }
            }
            HttpEndpointBundleError::FragmentNotAllowed { route } => {
                Self::FragmentNotAllowed { route }
            }
            HttpEndpointBundleError::RouteCollision { first, second, .. } => {
                Self::RouteCollision { first, second }
            }
        }
    }
}

/// Immutable HTTP endpoint configuration constructed from trusted local input.
///
/// The serialized form is a nested `http` object on a server configuration:
///
/// ```json
/// {
///   "policy": "Auto",
///   "modernPost": "https://mcp.example.test/mcp",
///   "legacySse": "https://mcp.example.test/sse",
///   "legacyMessagePost": "https://mcp.example.test/messages",
///   "credentialPartition": "credential-v1",
///   "securityPartition": "security-v1",
///   "transportProfile": "http-sse-v2",
///   "policyGeneration": 1,
///   "configurationGeneration": 1,
///   "legacyReceiptGeneration": 1
/// }
/// ```
///
/// `policy` is intentionally required. `Auto`, `ModernOnly`, and
/// `LegacyOnly` are distinct immutable selections, not strings that may be
/// changed after a peer response or a failed request.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpEndpointConfig {
    policy: ProtocolPolicy,
    modern_post: Option<CanonicalHttpUrl>,
    legacy_sse: Option<CanonicalHttpUrl>,
    legacy_message_post: Option<CanonicalHttpUrl>,
    credential_partition: String,
    security_partition: String,
    transport_profile: String,
    policy_generation: u64,
    configuration_generation: u64,
    legacy_receipt_generation: u64,
    bundle: HttpEndpointBundle,
}

impl std::fmt::Debug for HttpEndpointConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpEndpointConfig")
            .field("policy", &self.policy)
            .field("modern_post_configured", &self.modern_post.is_some())
            .field("legacy_sse_configured", &self.legacy_sse.is_some())
            .field(
                "legacy_message_post_configured",
                &self.legacy_message_post.is_some(),
            )
            .field("policy_generation", &self.policy_generation)
            .field("configuration_generation", &self.configuration_generation)
            .field("legacy_receipt_generation", &self.legacy_receipt_generation)
            .finish()
    }
}

impl HttpEndpointConfig {
    /// Builds the anonymous modern-only plan used by literal HTTP registry
    /// entries. The complete configured endpoint participates in its partition
    /// identity; another path or query at the same origin cannot share it.
    fn from_literal_url(url: String) -> Result<Self, HttpEndpointConfigError> {
        let invalid = || HttpEndpointConfigError::InvalidTarget {
            route: HttpRouteKind::ModernMcpPost,
        };
        if url.contains("${")
            || url
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(invalid());
        }
        let canonical = parse_configured_target(Some(url), HttpRouteKind::ModernMcpPost)?
            .ok_or_else(invalid)?;
        if canonical.has_syntax_violation() {
            return Err(invalid());
        }
        let digest = fastmcp_core::sha256_bounded(
            canonical.as_bytes(),
            fastmcp_core::uri::DEFAULT_CANONICAL_URL_MAX_BYTES,
        )
        .map_err(|_| invalid())?;
        let mut partition = String::from("fastmcp-config-anonymous-http-v1:");
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in digest.as_bytes() {
            partition.push(char::from(HEX[usize::from(byte >> 4)]));
            partition.push(char::from(HEX[usize::from(byte & 15)]));
        }
        Self::new(
            ProtocolPolicy::ModernOnly,
            Some(canonical.as_str().to_owned()),
            None,
            None,
            partition.clone(),
            partition,
            "streamable-http-2026-07-28".to_owned(),
            1,
            1,
            0,
        )
    }

    /// Validates trusted endpoint configuration and freezes its bundle key.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        policy: ProtocolPolicy,
        modern_post: Option<String>,
        legacy_sse: Option<String>,
        legacy_message_post: Option<String>,
        credential_partition: String,
        security_partition: String,
        transport_profile: String,
        policy_generation: u64,
        configuration_generation: u64,
        legacy_receipt_generation: u64,
    ) -> Result<Self, HttpEndpointConfigError> {
        let modern_post = parse_configured_target(modern_post, HttpRouteKind::ModernMcpPost)?;
        let legacy_sse = parse_configured_target(legacy_sse, HttpRouteKind::LegacySseGet)?;
        let legacy_message_post =
            parse_configured_target(legacy_message_post, HttpRouteKind::LegacyMessagePost)?;
        let bundle = HttpEndpointBundle::new(
            policy,
            modern_post.clone(),
            legacy_sse.clone(),
            legacy_message_post.clone(),
            credential_partition.clone(),
            security_partition.clone(),
            transport_profile.clone(),
            policy_generation,
            configuration_generation,
            legacy_receipt_generation,
        )
        .map_err(HttpEndpointConfigError::from)?;

        Ok(Self {
            policy,
            modern_post,
            legacy_sse,
            legacy_message_post,
            credential_partition,
            security_partition,
            transport_profile,
            policy_generation,
            configuration_generation,
            legacy_receipt_generation,
            bundle,
        })
    }

    /// Returns the explicitly configured, immutable protocol policy.
    #[must_use]
    pub const fn policy(&self) -> ProtocolPolicy {
        self.policy
    }

    /// Returns the validated immutable HTTP endpoint bundle.
    #[must_use]
    pub const fn endpoint_bundle(&self) -> &HttpEndpointBundle {
        &self.bundle
    }

    /// Constructs the immutable client protocol plan for this endpoint.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the retained canonical routes no longer
    /// satisfy their explicit protocol policy.
    pub fn protocol_plan(&self) -> Result<ClientProtocolPlan, HttpEndpointConfigError> {
        ClientProtocolPlan::http(
            self.policy,
            self.modern_post.clone(),
            self.legacy_sse.clone(),
            self.legacy_message_post.clone(),
            self.credential_partition.clone(),
            self.security_partition.clone(),
            self.transport_profile.clone(),
            self.policy_generation,
            self.configuration_generation,
            self.legacy_receipt_generation,
        )
        .map_err(HttpEndpointConfigError::from)
    }
}

fn parse_configured_target(
    target: Option<String>,
    route: HttpRouteKind,
) -> Result<Option<CanonicalHttpUrl>, HttpEndpointConfigError> {
    let Some(target) = target else {
        return Ok(None);
    };
    let target = CanonicalHttpUrl::parse(&target)
        .map_err(|_| HttpEndpointConfigError::InvalidTarget { route })?;
    if target.has_userinfo() {
        return Err(HttpEndpointConfigError::UserinfoNotAllowed { route });
    }
    Ok(Some(target))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpEndpointConfigWire {
    #[serde(deserialize_with = "deserialize_http_policy")]
    policy: ProtocolPolicy,
    #[serde(default)]
    modern_post: Option<String>,
    #[serde(default)]
    legacy_sse: Option<String>,
    #[serde(default)]
    legacy_message_post: Option<String>,
    credential_partition: String,
    security_partition: String,
    transport_profile: String,
    policy_generation: u64,
    configuration_generation: u64,
    legacy_receipt_generation: u64,
}

// Serde also accepts externally tagged unit variants such as {"Auto":null}.
// A configuration selects its protocol policy with a literal string.
fn deserialize_http_policy<'de, D>(deserializer: D) -> Result<ProtocolPolicy, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::IntoDeserializer as _;

    let policy = String::deserialize(deserializer)?;
    ProtocolPolicy::deserialize(policy.into_deserializer())
}

impl<'de> Deserialize<'de> for HttpEndpointConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire: HttpEndpointConfigWire = fastmcp_protocol::deserialize_wire_object(deserializer)?;
        Self::new(
            wire.policy,
            wire.modern_post,
            wire.legacy_sse,
            wire.legacy_message_post,
            wire.credential_partition,
            wire.security_partition,
            wire.transport_profile,
            wire.policy_generation,
            wire.configuration_generation,
            wire.legacy_receipt_generation,
        )
        .map_err(D::Error::custom)
    }
}

impl Serialize for HttpEndpointConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        HttpEndpointConfigWire {
            policy: self.policy,
            modern_post: self
                .modern_post
                .as_ref()
                .map(|target| target.as_str().to_owned()),
            legacy_sse: self
                .legacy_sse
                .as_ref()
                .map(|target| target.as_str().to_owned()),
            legacy_message_post: self
                .legacy_message_post
                .as_ref()
                .map(|target| target.as_str().to_owned()),
            credential_partition: self.credential_partition.clone(),
            security_partition: self.security_partition.clone(),
            transport_profile: self.transport_profile.clone(),
            policy_generation: self.policy_generation,
            configuration_generation: self.configuration_generation,
            legacy_receipt_generation: self.legacy_receipt_generation,
        }
        .serialize(serializer)
    }
}

// ============================================================================
// Configuration Errors
// ============================================================================

/// Errors that can occur during configuration operations.
#[derive(Debug)]
pub enum ConfigError {
    /// Configuration file not found.
    NotFound(String),
    /// Failed to read configuration file.
    ReadError(std::io::Error),
    /// Configuration file exceeded its serialized byte bound.
    FileTooLarge {
        /// Maximum bytes permitted for this read.
        limit_bytes: usize,
    },
    /// A file byte limit was zero or could not accommodate an overflow probe.
    InvalidFileByteLimit,
    /// Failed to parse configuration.
    ParseError(String),
    /// The current registry cannot be serialized in the requested format.
    SerializationFailed,
    /// Server not found in configuration.
    ServerNotFound(String),
    /// Server is disabled.
    ServerDisabled(String),
    /// Server has no configured HTTP endpoint.
    HttpNotConfigured(String),
    /// Server is HTTP-only and cannot be launched as a subprocess.
    StdioNotConfigured(String),
    /// Configured HTTP routes could not form a client protocol plan.
    HttpPlanError(HttpEndpointConfigError),
    /// Configured HTTP client connection or initialization failed.
    HttpClientError(HttpClientError),
    /// Configured subprocess creation or MCP client lifecycle failed.
    ClientError(McpError),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::NotFound(path) => write!(f, "Configuration file not found: {path}"),
            ConfigError::ReadError(e) => write!(f, "Failed to read configuration: {e}"),
            ConfigError::FileTooLarge { limit_bytes } => {
                write!(f, "Configuration file exceeds {limit_bytes} bytes")
            }
            ConfigError::InvalidFileByteLimit => {
                f.write_str("Configuration file byte limit is zero or too large")
            }
            ConfigError::ParseError(e) => write!(f, "Failed to parse configuration: {e}"),
            ConfigError::SerializationFailed => f.write_str("Failed to serialize configuration"),
            ConfigError::ServerNotFound(name) => write!(f, "Server not found: {name}"),
            ConfigError::ServerDisabled(name) => write!(f, "Server is disabled: {name}"),
            ConfigError::HttpNotConfigured(name) => {
                write!(f, "Server has no configured HTTP endpoint: {name}")
            }
            ConfigError::StdioNotConfigured(name) => {
                write!(f, "Server has no configured stdio command: {name}")
            }
            ConfigError::HttpPlanError(e) => write!(f, "Invalid configured HTTP plan: {e}"),
            ConfigError::HttpClientError(e) => write!(f, "HTTP MCP client lifecycle failed: {e}"),
            ConfigError::ClientError(e) => write!(f, "MCP client lifecycle failed: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::ReadError(e) => Some(e),
            ConfigError::HttpPlanError(e) => Some(e),
            ConfigError::HttpClientError(e) => Some(e),
            ConfigError::ClientError(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConfigError> for McpError {
    fn from(err: ConfigError) -> Self {
        McpError::internal_error(err.to_string())
    }
}

// ============================================================================
// Configuration Loading
// ============================================================================

impl McpConfig {
    /// Creates an empty configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads configuration from a JSON, TOML, or JSONC file.
    ///
    /// `.toml` and `.jsonc` select those formats explicitly. The discovered
    /// `.vscode/mcp.json` path accepts JSONC; other paths require strict JSON.
    /// Parsing errors never trigger fallback to a different format. The read
    /// is bounded by [`DEFAULT_MAX_CONFIG_FILE_BYTES`] before deserialization.
    /// The file must be regular and cannot be a symbolic link. For the two
    /// [`PROJECT_CONFIG_PATHS`], the immediate directory must also be a real
    /// directory. Earlier path components are resolved normally.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or parsed.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::from_file_with_limit(path, DEFAULT_MAX_CONFIG_FILE_BYTES)
    }

    /// Loads a configuration file with an explicit serialized byte limit.
    ///
    /// Reads at most `max_bytes + 1` bytes, including a one-byte overflow probe.
    /// A file that grows during the read cannot bypass the bound through stale
    /// metadata. An oversized file is refused, never parsed as a prefix.
    ///
    /// Before decoding, the loader rechecks the file and its path for observed
    /// changes, including Unix device and inode identity. A missing or changed
    /// file at this point is a read error. This does not lock out writers or
    /// guarantee that the path remains unchanged after the check.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidFileByteLimit`] for zero or a limit whose
    /// one-byte probe cannot fit in `u64`, [`ConfigError::FileTooLarge`] for
    /// oversized input, or the existing read/parse errors for other failures.
    pub fn from_file_with_limit(
        path: impl AsRef<Path>,
        max_bytes: usize,
    ) -> Result<Self, ConfigError> {
        input::load(path.as_ref(), max_bytes)
    }

    /// Parses configuration from a JSON string. Both JSON and JSONC reject
    /// duplicate keys and reserved value-decoder keys throughout the document.
    ///
    /// # Errors
    ///
    /// Returns an error if parsing fails.
    pub fn from_json(json: &str) -> Result<Self, ConfigError> {
        parse::decode_json(json.as_bytes(), "Invalid JSON configuration")
    }

    /// Parses configuration from JSON with comments and trailing commas.
    ///
    /// Unlike [`Self::from_json`], this accepts line/block comments and a
    /// trailing comma after an object member or array element. It does not
    /// accept JSON5 strings, unquoted keys, or variable substitution. VS Code
    /// imports support literal stdio and explicit HTTP servers; unsupported controls are
    /// refused rather than silently ignored.
    ///
    /// # Errors
    ///
    /// Returns a redacted parse error for invalid or unsupported input.
    pub fn from_jsonc(json: &str) -> Result<Self, ConfigError> {
        parse::from_jsonc(json)
    }

    /// Parses configuration from a TOML string.
    ///
    /// TOML format is an alternative supported by some MCP clients:
    ///
    /// ```toml
    /// [mcp_servers.filesystem]
    /// command = "npx"
    /// args = ["-y", "@modelcontextprotocol/server-filesystem", "/path"]
    ///
    /// [mcp_servers.filesystem.env]
    /// EXAMPLE_ENV = "example-value"
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if parsing fails.
    pub fn from_toml(toml: &str) -> Result<Self, ConfigError> {
        toml::from_str(toml)
            .map_err(|_| ConfigError::ParseError("Invalid TOML configuration".to_string()))
    }

    /// Serializes configuration to JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::SerializationFailed`] if an entry is invalid,
    /// for example after adding a command to an HTTP-only server, or if the
    /// document would fail the raw JSON checks in [`Self::from_json`].
    pub fn to_json(&self) -> Result<String, ConfigError> {
        let json =
            serde_json::to_string_pretty(self).map_err(|_| ConfigError::SerializationFailed)?;
        parse::admit_json(json.as_bytes()).map_err(|_| ConfigError::SerializationFailed)?;
        Ok(json)
    }

    /// Serializes configuration to TOML.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::SerializationFailed`] if an entry is invalid
    /// or a value cannot be represented in TOML.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|_| ConfigError::SerializationFailed)
    }

    /// Adds a server configuration.
    pub fn add_server(&mut self, name: impl Into<String>, config: ServerConfig) {
        self.mcp_servers.insert(name.into(), config);
    }

    /// Gets a server configuration by name.
    #[must_use]
    pub fn get_server(&self, name: &str) -> Option<&ServerConfig> {
        self.mcp_servers.get(name)
    }

    /// Returns all server names.
    #[must_use]
    pub fn server_names(&self) -> Vec<&str> {
        self.mcp_servers.keys().map(String::as_str).collect()
    }

    /// Returns enabled server names.
    #[must_use]
    pub fn enabled_servers(&self) -> Vec<&str> {
        self.mcp_servers
            .iter()
            .filter(|(_, c)| !c.disabled)
            .map(|(n, _)| n.as_str())
            .collect()
    }

    /// Creates a client for a server by name under the caller's capability
    /// context.
    ///
    /// Initialization and subsequent ordinary requests use
    /// the default [`RequestTimeoutPolicy`]. Use
    /// [`Self::client_with_timeout_policy`] to select different bounds.
    ///
    /// An explicit `FASTMCP_PROTOCOL_POLICY` in the server's environment
    /// selects the same policy for client negotiation and child launch.
    /// Accepted values are `modern-only`, `legacy-only`, and `auto`. The latter
    /// two require the `legacy-2024-11-05` feature. Without this setting the
    /// client keeps its compiled default. The host process environment does
    /// not select the client's protocol policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the server is not found, disabled, or fails to start
    /// or initialize.
    ///
    /// The context is mandatory; configuration-based client construction never
    /// creates or re-enters a runtime on behalf of a library caller.
    ///
    /// ```compile_fail
    /// use fastmcp_client::mcp_config::McpConfig;
    ///
    /// let config = McpConfig::new();
    /// let _client = config.client("filesystem");
    /// ```
    pub async fn client(&self, cx: &Cx, name: &str) -> Result<Client, ConfigError> {
        self.client_with_timeout_policy(cx, name, RequestTimeoutPolicy::default())
            .await
    }

    /// Creates a client using an explicit idle/absolute timeout policy.
    ///
    /// The policy applies to initialization as well as subsequent ordinary
    /// requests. Use this path when the default 30-second idle and 120-second
    /// absolute initialization limits are not appropriate. Protocol selection
    /// follows [`Self::client`] and rejects invalid settings before spawning.
    ///
    /// # Errors
    ///
    /// Returns an error if the server is not found, disabled, or fails to
    /// start or initialize.
    pub async fn client_with_timeout_policy(
        &self,
        cx: &Cx,
        name: &str,
        timeout_policy: RequestTimeoutPolicy,
    ) -> Result<Client, ConfigError> {
        timeout_policy
            .validate()
            .map_err(ConfigError::ClientError)?;
        let config = self.enabled_server(name)?;
        if !config.has_stdio_transport() {
            return Err(ConfigError::StdioNotConfigured(name.to_owned()));
        }

        spawn_client_from_config(cx, name, config, timeout_policy).await
    }

    /// Connects a ready HTTP client from one server's explicit endpoint
    /// configuration under the caller's capability context.
    ///
    /// This entrypoint never inspects or spawns the configured stdio command.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the server is missing, disabled, lacks HTTP
    /// endpoint configuration, has an invalid retained protocol plan, or the
    /// HTTP connection lifecycle fails.
    pub async fn http_client(&self, cx: &Cx, name: &str) -> Result<HttpClient, ConfigError> {
        let config = self.enabled_server(name)?;
        if config.has_conflicting_stdio_settings() {
            return Err(ConfigError::ParseError(
                "HTTP-only server configuration contains stdio settings".to_owned(),
            ));
        }
        let http = config
            .http_endpoint_config()
            .ok_or_else(|| ConfigError::HttpNotConfigured(name.to_owned()))?;
        let protocol_plan = http.protocol_plan().map_err(ConfigError::HttpPlanError)?;

        Box::pin(
            ClientBuilder::new()
                .client_info(format!("fastmcp-client:{name}"), env!("CARGO_PKG_VERSION"))
                .protocol_plan(protocol_plan)
                .connect_http_client_with_cx(cx),
        )
        .await
        .map_err(ConfigError::HttpClientError)
    }

    fn enabled_server(&self, name: &str) -> Result<&ServerConfig, ConfigError> {
        let config = self
            .mcp_servers
            .get(name)
            .ok_or_else(|| ConfigError::ServerNotFound(name.to_owned()))?;
        if config.disabled {
            return Err(ConfigError::ServerDisabled(name.to_owned()));
        }
        Ok(config)
    }

    /// Merges another configuration into this one.
    ///
    /// Servers from `other` override servers with the same name.
    pub fn merge(&mut self, other: McpConfig) {
        self.mcp_servers.extend(other.mcp_servers);
    }
}

/// Spawns a client from a server configuration.
async fn spawn_client_from_config(
    cx: &Cx,
    name: &str,
    config: &ServerConfig,
    timeout_policy: RequestTimeoutPolicy,
) -> Result<Client, ConfigError> {
    let mut builder = ClientBuilder::new()
        .client_info(format!("fastmcp-client:{name}"), env!("CARGO_PKG_VERSION"))
        .request_timeout_policy(timeout_policy);
    // Public fields can change after import or be assembled without Serde.
    if let Some(policy) = validate_configured_stdio_environment(&config.env)
        .map_err(|reason| ConfigError::ClientError(McpError::invalid_params(reason)))?
    {
        builder = builder.protocol_plan(ClientProtocolPlan::stdio(policy));
    }
    if let Some(cwd) = config.cwd.as_deref() {
        builder = builder.working_dir(cwd);
    }
    let arguments = config.args.iter().map(String::as_str).collect::<Vec<_>>();
    builder
        .envs(&config.env)
        .connect_stdio_with_cx(cx, &config.command, &arguments)
        .await
        .map_err(ConfigError::ClientError)
}

// ============================================================================
// Configuration Loader
// ============================================================================

/// Loader for finding and loading MCP configurations.
///
/// This handles platform-specific default locations and searching
/// multiple potential config file paths.
#[derive(Debug, Clone)]
pub struct ConfigLoader {
    /// Paths to search for configuration files.
    search_paths: Vec<PathBuf>,
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigLoader {
    /// Creates a new loader with default search paths.
    #[must_use]
    pub fn new() -> Self {
        Self {
            search_paths: default_config_paths(),
        }
    }

    /// Creates a loader with a single specific path.
    #[must_use]
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            search_paths: vec![path.into()],
        }
    }

    /// Adds a search path.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.search_paths.push(path.into());
        self
    }

    /// Prepends a search path (searched first).
    #[must_use]
    pub fn with_priority_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.search_paths.insert(0, path.into());
        self
    }

    /// Loads configuration from the first existing file.
    ///
    /// # Errors
    ///
    /// Returns an error if no configuration file is found, a candidate cannot
    /// be read, or parsing fails. Only `NotFound` permits trying the next path.
    pub fn load(&self) -> Result<McpConfig, ConfigError> {
        for path in &self.search_paths {
            match McpConfig::from_file(path) {
                Err(ConfigError::NotFound(_)) => {}
                result => return result,
            }
        }

        Err(ConfigError::NotFound(
            "No MCP configuration file found".to_string(),
        ))
    }

    /// Loads and merges all existing configuration files.
    ///
    /// Later files override earlier ones.
    ///
    /// # Errors
    ///
    /// Returns the first read or parse error instead of silently omitting an
    /// existing configuration file from the merged result.
    pub fn load_all(&self) -> Result<McpConfig, ConfigError> {
        let mut config = McpConfig::new();

        for path in &self.search_paths {
            match McpConfig::from_file(path) {
                Ok(loaded) => config.merge(loaded),
                Err(ConfigError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }

        Ok(config)
    }

    /// Returns all search paths.
    #[must_use]
    pub fn search_paths(&self) -> &[PathBuf] {
        &self.search_paths
    }

    /// Returns paths that exist.
    #[must_use]
    pub fn existing_paths(&self) -> Vec<&PathBuf> {
        self.search_paths.iter().filter(|p| p.exists()).collect()
    }
}

// ============================================================================
// Default Config Paths
// ============================================================================

#[derive(Debug, Clone)]
struct ConfigLocations {
    // Other Unix targets derive their paths from `unix_config` instead.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    home: Option<PathBuf>,
    #[cfg(all(unix, not(target_os = "macos")))]
    unix_config: Option<PathBuf>,
    #[cfg(target_os = "windows")]
    windows_data: Option<PathBuf>,
}

impl ConfigLocations {
    fn from_environment() -> Self {
        #[cfg(any(unix, windows))]
        let home = dirs::home_dir();
        #[cfg(all(unix, not(target_os = "macos")))]
        let unix_config = unix_config_home(
            home.as_deref(),
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        );

        Self {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            home: home.filter(|path| path.is_absolute()),
            #[cfg(all(unix, not(target_os = "macos")))]
            unix_config,
            #[cfg(target_os = "windows")]
            windows_data: dirs::data_dir().filter(|path| path.is_absolute()),
        }
    }

    fn native_user_config_path(&self) -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            Some(self.home.as_ref()?.join(".config/mcp/config.json"))
        }
        #[cfg(windows)]
        {
            Some(self.home.as_ref()?.join(".mcp/config.json"))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Some(self.unix_config.as_ref()?.join("mcp/config.json"))
        }
        #[cfg(not(any(unix, windows)))]
        {
            None
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_config_home(
    home: Option<&Path>,
    xdg_config_home: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    xdg_config_home
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| {
            home.filter(|path| path.is_absolute())
                .map(|path| path.join(".config"))
        })
}

fn claude_desktop_config_path_from(locations: &ConfigLocations) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        locations
            .home
            .as_ref()
            .map(|home| home.join("Library/Application Support/Claude/claude_desktop_config.json"))
    }

    #[cfg(target_os = "windows")]
    {
        locations
            .windows_data
            .as_ref()
            .map(|data| data.join("Claude/claude_desktop_config.json"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        locations
            .unix_config
            .as_ref()
            .map(|config| config.join("Claude/claude_desktop_config.json"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", unix)))]
    {
        let _ = locations;
        None
    }
}

fn default_config_paths_from(locations: &ConfigLocations) -> Vec<PathBuf> {
    let mut paths = Vec::from(PROJECT_CONFIG_PATHS.map(PathBuf::from));
    let native = locations.native_user_config_path();
    let claude = claude_desktop_config_path_from(locations);
    let user_paths = if cfg!(any(target_os = "macos", windows)) {
        [claude, native]
    } else {
        [native, claude]
    };
    paths.extend(user_paths.into_iter().flatten());
    paths
}

/// Returns platform-specific default configuration paths.
#[must_use]
pub fn default_config_paths() -> Vec<PathBuf> {
    default_config_paths_from(&ConfigLocations::from_environment())
}

/// Returns the native user registry searched by [`ConfigLoader`] and
/// `fastmcp list`. A missing absolute base directory disables this location.
#[must_use]
pub fn native_user_config_path() -> Option<PathBuf> {
    ConfigLocations::from_environment().native_user_config_path()
}

/// Returns the Claude Desktop configuration path for the current platform.
///
/// macOS and Windows use Claude Desktop's native locations. Claude Desktop is
/// not officially distributed for Linux; on non-macOS Unix, FastMCP retains a
/// desktop-compatible config convention beneath the XDG configuration
/// directory so its installer, lister, and configuration loader agree.
#[must_use]
pub fn claude_desktop_config_path() -> Option<PathBuf> {
    claude_desktop_config_path_from(&ConfigLocations::from_environment())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn config_test_directory() -> PathBuf {
        let base = std::env::temp_dir();
        for attempt in 0..1024 {
            let path = base.join(format!("fastmcp-config-{}-{attempt}", std::process::id()));
            #[cfg(unix)]
            let result = {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new().mode(0o700).create(&path)
            };
            #[cfg(not(unix))]
            let result = std::fs::create_dir(&path);
            match result {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create a private config test directory: {error}"),
            }
        }
        panic!("config test directory names exhausted")
    }

    fn run_config_client_test(test: impl std::future::Future<Output = ()>) {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor().expect("test reactor"))
            .build()
            .expect("caller-owned configuration test runtime");
        runtime.block_on(test);
    }

    fn literal_http_config(registry: &str, url: &str, disabled: bool) -> McpConfig {
        McpConfig::from_json(
            &serde_json::json!({
                (registry): {
                    "remote": {"type":"http", "url":url, "disabled":disabled}
                }
            })
            .to_string(),
        )
        .expect("literal HTTP registry entry")
    }

    fn read_literal_http_request(stream: &mut std::net::TcpStream) -> (String, serde_json::Value) {
        use std::io::Read as _;

        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 4096];
        let end = loop {
            let count = stream.read(&mut buffer).unwrap();
            assert!(
                count > 0,
                "configured HTTP request ended before its headers"
            );
            bytes.extend_from_slice(&buffer[..count]);
            assert!(bytes.len() <= 128 * 1024);
            if let Some(at) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let head = std::str::from_utf8(&bytes[..end]).unwrap().to_owned();
        let lengths = head
            .lines()
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .collect::<Vec<_>>();
        assert_eq!(lengths.len(), 1);
        let length = lengths[0];
        assert!(length <= 64 * 1024);
        while bytes.len() < end + length {
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0, "configured HTTP request ended before its body");
            bytes.extend_from_slice(&buffer[..count]);
            assert!(bytes.len() <= 128 * 1024);
        }
        assert_eq!(bytes.len(), end + length);
        let body = serde_json::from_slice(&bytes[end..end + length]).unwrap();
        (head, body)
    }

    fn literal_http_peer(route: &str) -> (String, std::thread::JoinHandle<Vec<serde_json::Value>>) {
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}{route}", listener.local_addr().unwrap());
        let route = route.to_owned();
        let peer = std::thread::spawn(move || {
            let mut observed = Vec::new();
            for (index, method) in ["server/discover", "tools/list"].into_iter().enumerate() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "configured HTTP client did not send {method}"
                            );
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Err(error) => panic!("configured HTTP accept: {error}"),
                    }
                };
                stream
                    .set_write_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                stream.set_nonblocking(false).unwrap();
                let (head, request) = read_literal_http_request(&mut stream);
                assert!(head.starts_with(&format!("POST {route} HTTP/1.1\r\n")));
                let header = |name: &str| {
                    head.lines()
                        .filter_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case(name)
                                .then(|| value.trim().to_owned())
                        })
                        .collect::<Vec<_>>()
                };
                assert_eq!(header("Mcp-Method"), [method]);
                assert_eq!(header("MCP-Protocol-Version"), ["2026-07-28"]);
                assert!(header("Authorization").is_empty());
                assert_eq!(request["method"], method);
                assert_eq!(request["id"], serde_json::json!(index + 1));
                assert_eq!(
                    request["params"]["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
                    "fastmcp-client:remote"
                );
                let result = if index == 0 {
                    let capabilities = fastmcp_protocol::ServerDiscoverCapabilities::from_registry(
                        &fastmcp_protocol::ServerBehaviorRegistry::from_behaviors([
                            fastmcp_protocol::ServerBehavior::ToolsList,
                        ]),
                        std::collections::BTreeMap::new(),
                    )
                    .unwrap();
                    serde_json::to_value(fastmcp_protocol::ServerDiscoverResult::new(
                        capabilities,
                        fastmcp_protocol::ServerInfo {
                            name: "configured-http-peer".to_owned(),
                            version: "1.0.0".to_owned(),
                        },
                        None,
                        fastmcp_protocol::DiscoveryCacheHints::private_ttl_ms(0),
                    ))
                    .unwrap()
                } else {
                    serde_json::json!({
                        "resultType": "complete",
                        "tools": [{
                            "name": "configured-tool",
                            "description": "Configured remote HTTP tool",
                            "inputSchema": {"type": "object"}
                        }],
                        "ttlMs": 0,
                        "cacheScope": "private"
                    })
                };
                let response = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc":"2.0", "id":request["id"], "result":result
                }))
                .unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )
                .unwrap();
                stream.write_all(&response).unwrap();
                stream.flush().unwrap();
                observed.push(request);
            }
            observed
        });
        (url, peer)
    }

    #[test]
    fn literal_http_registry_connects_discovers_and_lists_through_caller_runtime() {
        let route = "/mcp/tenant%2Fblue?tenant=one&mode=%2f+two&empty=";
        for registry in ["mcpServers", "servers"] {
            let (url, peer) = literal_http_peer(route);
            let config = literal_http_config(registry, &url, false);
            let before = config.to_json().unwrap();
            run_config_client_test(async {
                let cx = Cx::current().unwrap();
                let mut client = config.http_client(&cx, "remote").await.unwrap();
                assert_eq!(
                    client.selected_protocol_era(),
                    fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026
                );
                assert_eq!(
                    client.protocol_plan(),
                    &config
                        .get_server("remote")
                        .unwrap()
                        .http_endpoint_config()
                        .unwrap()
                        .protocol_plan()
                        .unwrap()
                );
                assert_eq!(client.client_info().name, "fastmcp-client:remote");
                assert_eq!(client.server_info().unwrap().name, "configured-http-peer");
                let listed = client.list_tools(&cx, None).await.unwrap();
                let fastmcp_protocol::CoreResult::Final(
                    fastmcp_protocol::FinalCoreResult::ToolsList { result, .. },
                ) = listed
                else {
                    panic!("configured HTTP list returned another result family");
                };
                let result = serde_json::to_value(result.payload).unwrap();
                assert_eq!(result["tools"].as_array().unwrap().len(), 1);
                assert_eq!(result["tools"][0]["name"], "configured-tool");
                assert_eq!(config.to_json().unwrap(), before);
            });
            let observed = peer.join().unwrap();
            assert_eq!(
                observed.len(),
                2,
                "one discovery and one application request"
            );
        }
    }

    #[test]
    fn literal_http_registry_disabled_cancelled_and_wrong_transport_make_no_contact() {
        for registry in ["mcpServers", "servers"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!(
                "http://{}/mcp?tenant=private",
                listener.local_addr().unwrap()
            );
            let active = literal_http_config(registry, &url, false);
            let disabled = literal_http_config(registry, &url, true);
            let before = active.to_json().unwrap();
            run_config_client_test(async {
                let cx = Cx::current().unwrap();
                assert!(matches!(
                    disabled.http_client(&cx, "remote").await,
                    Err(ConfigError::ServerDisabled(_))
                ));
                assert!(matches!(
                    disabled.client(&cx, "remote").await,
                    Err(ConfigError::ServerDisabled(_))
                ));
                assert!(matches!(
                    active.client(&cx, "remote").await,
                    Err(ConfigError::StdioNotConfigured(_))
                ));

                let cancelled = Cx::for_testing();
                cancelled.set_cancel_requested(true);
                assert!(matches!(
                    active.http_client(&cancelled, "remote").await,
                    Err(ConfigError::HttpClientError(_))
                ));

                // Changing an old public stdio field cannot change the
                // admitted transport or silently add ignored controls.
                let mut conflicting = active.clone();
                conflicting.mcp_servers.get_mut("remote").unwrap().command =
                    "definitely-not-a-command".to_owned();
                assert!(matches!(
                    conflicting.client(&cx, "remote").await,
                    Err(ConfigError::StdioNotConfigured(_))
                ));
                assert!(matches!(
                    conflicting.http_client(&cx, "remote").await,
                    Err(ConfigError::ParseError(_))
                ));
                assert!(serde_json::to_value(&conflicting).is_err());
            });
            assert_eq!(active.to_json().unwrap(), before);
            assert!(matches!(
                listener.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));

            for (field, value) in [
                ("command", serde_json::json!("server")),
                (
                    "headers",
                    serde_json::json!({"Authorization":"Bearer rejected-secret"}),
                ),
            ] {
                let mut entry = serde_json::json!({"type":"http", "url":url});
                entry[field] = value;
                let source = serde_json::json!({(registry): {"remote": entry}}).to_string();
                assert!(McpConfig::from_json(&source).is_err());
                assert!(matches!(
                    listener.accept(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ));
            }
        }
    }

    #[test]
    fn test_empty_config() {
        let config = McpConfig::new();
        assert!(config.mcp_servers.is_empty());
        assert_eq!(config.server_names().len(), 0);
    }

    #[test]
    fn explicit_http_policies_parse_to_immutable_endpoint_bundles() {
        let config = McpConfig::from_json(
            r#"{
                "mcpServers": {
                    "modern": {
                        "command": "unused",
                        "http": {
                            "policy": "ModernOnly",
                            "modernPost": "https://modern.example.test/mcp",
                            "credentialPartition": "credential-a",
                            "securityPartition": "security-a",
                            "transportProfile": "http-sse-v2",
                            "policyGeneration": 3,
                            "configurationGeneration": 5,
                            "legacyReceiptGeneration": 7
                        }
                    },
                    "legacy": {
                        "command": "unused",
                        "http": {
                            "policy": "LegacyOnly",
                            "legacySse": "https://legacy.example.test/sse",
                            "legacyMessagePost": "https://legacy.example.test/messages",
                            "credentialPartition": "credential-b",
                            "securityPartition": "security-b",
                            "transportProfile": "http-sse-v2",
                            "policyGeneration": 3,
                            "configurationGeneration": 5,
                            "legacyReceiptGeneration": 7
                        }
                    },
                    "auto": {
                        "command": "unused",
                        "http": {
                            "policy": "Auto",
                            "modernPost": "https://auto.example.test/mcp",
                            "legacySse": "https://auto.example.test/sse",
                            "legacyMessagePost": "https://auto.example.test/messages",
                            "credentialPartition": "credential-c",
                            "securityPartition": "security-c",
                            "transportProfile": "http-sse-v2",
                            "policyGeneration": 3,
                            "configurationGeneration": 5,
                            "legacyReceiptGeneration": 7
                        }
                    }
                }
            }"#,
        )
        .expect("every explicit policy with its required routes is valid");

        let modern = config
            .get_server("modern")
            .and_then(ServerConfig::http_endpoint_config)
            .expect("modern config must retain its immutable bundle");
        let legacy = config
            .get_server("legacy")
            .and_then(ServerConfig::http_endpoint_config)
            .expect("legacy config must retain its immutable bundle");
        let auto = config
            .get_server("auto")
            .and_then(ServerConfig::http_endpoint_config)
            .expect("auto config must retain its immutable bundle");

        assert_eq!(modern.policy(), ProtocolPolicy::ModernOnly);
        assert_eq!(legacy.policy(), ProtocolPolicy::LegacyOnly);
        assert_eq!(auto.policy(), ProtocolPolicy::Auto);

        let original_auto_key = auto.endpoint_bundle().key();
        let serialized = config.to_json().unwrap();
        let reparsed = McpConfig::from_json(&serialized)
            .expect("canonical endpoint configuration must round-trip");
        let reparsed_auto = reparsed
            .get_server("auto")
            .and_then(ServerConfig::http_endpoint_config)
            .expect("round-tripped auto config must retain its immutable bundle");
        assert_eq!(reparsed_auto.endpoint_bundle().key(), original_auto_key);
    }

    #[test]
    fn auto_endpoint_bundle_rejects_only_a_missing_legacy_message_post() {
        let accepted = HttpEndpointConfig::new(
            ProtocolPolicy::Auto,
            Some("https://auto.example.test/mcp".to_owned()),
            Some("https://auto.example.test/sse".to_owned()),
            Some("https://auto.example.test/messages".to_owned()),
            "credential-c".to_owned(),
            "security-c".to_owned(),
            "http-sse-v2".to_owned(),
            3,
            5,
            7,
        )
        .expect("the accepted auto bundle has every required route");
        let accepted_key = accepted.endpoint_bundle().key();

        // The only changed input is the missing legacy message POST target.
        // The accepted bundle is immutable, so this failed construction cannot
        // mutate its endpoint key or make it share a cache identity.
        let refusal = HttpEndpointConfig::new(
            ProtocolPolicy::Auto,
            Some("https://auto.example.test/mcp".to_owned()),
            Some("https://auto.example.test/sse".to_owned()),
            None,
            "credential-c".to_owned(),
            "security-c".to_owned(),
            "http-sse-v2".to_owned(),
            3,
            5,
            7,
        )
        .expect_err("Auto must reject a missing explicit legacy message POST target");
        assert_eq!(
            refusal,
            HttpEndpointConfigError::MissingLegacyMessagePostTarget {
                policy: ProtocolPolicy::Auto,
            }
        );
        let parse_error = McpConfig::from_json(
            r#"{
                "mcpServers": {
                    "auto": {
                        "command": "unused",
                        "http": {
                            "policy": "Auto",
                            "modernPost": "https://auto.example.test/mcp",
                            "legacySse": "https://auto.example.test/sse",
                            "credentialPartition": "credential-c",
                            "securityPartition": "security-c",
                            "transportProfile": "http-sse-v2",
                            "policyGeneration": 3,
                            "configurationGeneration": 5,
                            "legacyReceiptGeneration": 7
                        }
                    }
                }
            }"#,
        )
        .expect_err("config parsing must run endpoint-bundle validation");
        assert!(matches!(parse_error, ConfigError::ParseError(_)));
        assert_eq!(accepted.endpoint_bundle().key(), accepted_key);
    }

    #[test]
    fn test_parse_json_config() {
        let json = r#"{
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                    "env": {
                        "DEBUG": "true"
                    }
                },
                "other": {
                    "command": "python",
                    "args": ["-m", "my_server"],
                    "disabled": true
                }
            }
        }"#;

        let config = McpConfig::from_json(json).unwrap();

        assert_eq!(config.mcp_servers.len(), 2);

        let fs = config.get_server("filesystem").unwrap();
        assert_eq!(fs.command, "npx");
        assert_eq!(fs.args.len(), 3);
        assert_eq!(fs.env.get("DEBUG"), Some(&"true".to_string()));
        assert!(!fs.disabled);

        let other = config.get_server("other").unwrap();
        assert!(other.disabled);

        // enabled_servers should only return non-disabled servers
        let enabled = config.enabled_servers();
        assert_eq!(enabled.len(), 1);
        assert!(enabled.contains(&"filesystem"));
    }

    #[test]
    fn test_parse_toml_config() {
        // Note: serde rename_all="camelCase" applies to TOML too
        let toml = r#"
            [mcpServers.filesystem]
            command = "npx"
            args = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]

            [mcpServers.filesystem.env]
            DEBUG = "true"
        "#;

        let config = McpConfig::from_toml(toml).unwrap();

        let fs = config.get_server("filesystem").unwrap();
        assert_eq!(fs.command, "npx");
        assert_eq!(fs.args.len(), 3);
        assert_eq!(fs.env.get("DEBUG"), Some(&"true".to_string()));
    }

    #[test]
    fn test_server_config_builder() {
        let config = ServerConfig::new("python")
            .with_args(["-m", "my_server"])
            .with_env("EXAMPLE_ENV", "example-value")
            .with_cwd("/opt/server");

        assert_eq!(config.command, "python");
        assert_eq!(config.args, vec!["-m", "my_server"]);
        assert_eq!(
            config.env.get("EXAMPLE_ENV"),
            Some(&"example-value".to_string())
        );
        assert_eq!(config.cwd, Some("/opt/server".to_string()));
        assert!(!config.disabled);
    }

    #[test]
    fn server_config_debug_redacts_environment_and_argument_values() {
        let env_value_canary = "server-config-env-value-canary";
        let argument_canary = "server-config-api-argument-canary";
        let command_canary = "server-config-command-secret-canary";
        let config = ServerConfig::new(command_canary)
            .with_args(["-m", "safe_module", "--api-key", argument_canary])
            .with_env("SERVICE_API_TOKEN", env_value_canary)
            .with_cwd("/private/server/path");

        let debug = format!("{:?}", config);
        assert!(debug.contains("ServerConfig"));
        assert!(debug.contains("command_set: true"));
        assert!(debug.contains("arg_count: 4"));
        assert!(debug.contains("env_var_count: 1"));
        assert!(debug.contains("cwd_set: true"));
        assert!(debug.contains("disabled: false"));
        assert!(!debug.contains(env_value_canary));
        assert!(!debug.contains(argument_canary));
        assert!(!debug.contains(command_canary));
        assert!(!debug.contains("SERVICE_API_TOKEN"));
        assert!(!debug.contains("/private/server/path"));

        let serialized = serde_json::to_value(&config).expect("server config must serialize");
        assert_eq!(serialized["command"], command_canary);
        assert_eq!(serialized["args"][3], argument_canary);
        assert_eq!(serialized["env"]["SERVICE_API_TOKEN"], env_value_canary);
    }

    #[test]
    fn mcp_config_debug_is_a_redacted_aggregate_summary() {
        let env_value_canary = "aggregate-env-value-canary";
        let argument_canary = "aggregate-api-argument-canary";
        let mut config = McpConfig::new();
        config.add_server(
            "enabled-server",
            ServerConfig::new("runner")
                .with_args(["--credential", argument_canary])
                .with_env("API_TOKEN", env_value_canary),
        );
        config.add_server("disabled-server", ServerConfig::new("other").disabled());

        let debug = format!("{:?}", config);
        assert!(debug.contains("McpConfig"));
        assert!(debug.contains("server_count: 2"));
        assert!(debug.contains("enabled_server_count: 1"));
        assert!(debug.contains("disabled_server_count: 1"));
        assert!(!debug.contains(env_value_canary));
        assert!(!debug.contains(argument_canary));
        assert!(!debug.contains("API_TOKEN"));
    }

    #[test]
    fn test_config_add_and_get_server() {
        let mut config = McpConfig::new();

        config.add_server("test", ServerConfig::new("echo").with_args(["hello"]));

        assert_eq!(config.server_names().len(), 1);
        assert!(config.get_server("test").is_some());
        assert!(config.get_server("nonexistent").is_none());
    }

    #[test]
    fn test_config_merge() {
        let mut base = McpConfig::new();
        base.add_server("server1", ServerConfig::new("cmd1"));
        base.add_server("server2", ServerConfig::new("cmd2"));

        let mut overlay = McpConfig::new();
        overlay.add_server("server2", ServerConfig::new("cmd2-override"));
        overlay.add_server("server3", ServerConfig::new("cmd3"));

        base.merge(overlay);

        assert_eq!(base.mcp_servers.len(), 3);
        assert_eq!(base.get_server("server1").unwrap().command, "cmd1");
        assert_eq!(base.get_server("server2").unwrap().command, "cmd2-override");
        assert_eq!(base.get_server("server3").unwrap().command, "cmd3");
    }

    #[test]
    fn test_config_serialization() {
        let mut config = McpConfig::new();
        config.add_server(
            "test",
            ServerConfig::new("npx")
                .with_args(["-y", "server"])
                .with_env("KEY", "value"),
        );

        let json = config.to_json().unwrap();
        assert!(json.contains("mcpServers"));
        assert!(json.contains("npx"));

        let toml = config.to_toml().unwrap();
        assert!(toml.contains("mcpServers"));
        assert!(toml.contains("npx"));
    }

    #[test]
    fn test_config_loader() {
        let loader = ConfigLoader::new()
            .with_path("/custom/path/config.json")
            .with_priority_path("/priority/config.json");

        let paths = loader.search_paths();
        assert!(
            paths
                .first()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("priority")
        );
        assert!(paths.last().unwrap().to_str().unwrap().contains("custom"));
    }

    #[test]
    fn test_error_server_not_found() {
        run_config_client_test(async {
            let config = McpConfig::new();
            let result = config.client(&Cx::current().unwrap(), "nonexistent").await;
            assert!(matches!(result, Err(ConfigError::ServerNotFound(_))));
        });
    }

    #[test]
    fn test_error_server_disabled() {
        run_config_client_test(async {
            let mut config = McpConfig::new();
            config.add_server("disabled", ServerConfig::new("echo").disabled());

            let result = config.client(&Cx::current().unwrap(), "disabled").await;
            assert!(matches!(result, Err(ConfigError::ServerDisabled(_))));
        });
    }

    #[test]
    fn test_default_config_paths_not_empty() {
        let paths = default_config_paths();
        assert_ne!(paths.len(), 0);
    }

    #[test]
    fn only_declared_project_config_paths_can_be_relative() {
        let paths = default_config_paths();
        assert!(paths.starts_with(&PROJECT_CONFIG_PATHS.map(PathBuf::from)));
        assert!(
            paths
                .iter()
                .skip(PROJECT_CONFIG_PATHS.len())
                .all(|path| path.is_absolute())
        );

        #[cfg(all(unix, not(target_os = "macos")))]
        for value in ["", ".", "../other", "~", "relative"] {
            let home = Some(Path::new(value));
            let relative = Some(std::ffi::OsStr::new("relative-xdg"));
            assert!(unix_config_home(home, relative).is_none());
            let xdg = std::ffi::OsStr::new("/isolated/config");
            assert_eq!(unix_config_home(home, Some(xdg)), Some(PathBuf::from(xdg)));
        }
    }

    #[test]
    fn native_user_path_matches_loader_order() {
        if let Some(path) = native_user_config_path() {
            assert!(ConfigLoader::new().search_paths().contains(&path));
        }

        #[cfg(any(unix, windows))]
        {
            let home = std::env::current_dir().unwrap().join("isolated");
            let locations = ConfigLocations {
                #[cfg(any(target_os = "macos", windows))]
                home: Some(home.clone()),
                #[cfg(windows)]
                windows_data: Some(home.join("AppData/Roaming")),
                #[cfg(all(unix, not(target_os = "macos")))]
                unix_config: Some(home.join(".config")),
            };
            #[cfg(windows)]
            let native = home.join(".mcp/config.json");
            #[cfg(unix)]
            let native = home.join(".config/mcp/config.json");
            assert_eq!(locations.native_user_config_path().as_ref(), Some(&native));
            let paths = default_config_paths_from(&locations);
            let user_paths = &paths[PROJECT_CONFIG_PATHS.len()..];
            #[cfg(target_os = "macos")]
            let base = home.join("Library/Application Support");
            #[cfg(windows)]
            let base = home.join("AppData/Roaming");
            #[cfg(all(unix, not(target_os = "macos")))]
            let base = home.join(".config");
            let claude = base.join("Claude/claude_desktop_config.json");
            #[cfg(any(target_os = "macos", windows))]
            assert_eq!(user_paths, [claude, native]);
            #[cfg(all(unix, not(target_os = "macos")))]
            assert_eq!(user_paths, [native, claude]);
        }
    }

    #[test]
    fn default_loader_includes_the_authoritative_claude_desktop_path() {
        let Some(claude_path) = claude_desktop_config_path() else {
            return;
        };

        let loader = ConfigLoader::default();
        assert!(loader.search_paths().contains(&claude_path));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unix_loader_and_resolver_share_isolated_xdg_path() {
        let home = Path::new("/isolated/home");
        let xdg = std::ffi::OsStr::new("/isolated/xdg");
        let locations = ConfigLocations {
            unix_config: unix_config_home(Some(home), Some(xdg)),
        };
        let expected = PathBuf::from("/isolated/xdg/Claude/claude_desktop_config.json");

        assert_eq!(
            locations.native_user_config_path(),
            Some(PathBuf::from("/isolated/xdg/mcp/config.json"))
        );
        assert_eq!(
            claude_desktop_config_path_from(&locations),
            Some(expected.clone())
        );

        let loader = ConfigLoader {
            search_paths: default_config_paths_from(&locations),
        };
        assert!(loader.search_paths().contains(&expected));
        assert!(
            loader
                .search_paths()
                .contains(&PathBuf::from("/isolated/xdg/mcp/config.json"))
        );
        assert!(
            !loader
                .search_paths()
                .contains(&PathBuf::from("/isolated/xdg/claude/config.json"))
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unix_empty_missing_or_relative_xdg_falls_back_to_isolated_home() {
        let home = Path::new("/isolated/home");
        let expected = home.join(".config");
        let xdg_values = [
            None,
            Some(std::ffi::OsStr::new("")),
            Some(std::ffi::OsStr::new("relative/config")),
        ];

        for xdg in xdg_values {
            assert_eq!(unix_config_home(Some(home), xdg), Some(expected.clone()));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unix_absolute_xdg_does_not_require_home() {
        let xdg = std::ffi::OsStr::new("/isolated/xdg");
        assert_eq!(
            unix_config_home(None, Some(xdg)),
            Some(PathBuf::from("/isolated/xdg"))
        );
    }

    #[test]
    fn test_config_error_display() {
        let errors = vec![
            (ConfigError::NotFound("path".into()), "not found"),
            (
                ConfigError::ServerNotFound("name".into()),
                "server not found",
            ),
            (ConfigError::ServerDisabled("name".into()), "disabled"),
            (
                ConfigError::HttpNotConfigured("name".into()),
                "http endpoint",
            ),
            (
                ConfigError::HttpPlanError(HttpEndpointConfigError::MissingModernPostTarget {
                    policy: ProtocolPolicy::ModernOnly,
                }),
                "http plan",
            ),
            (
                ConfigError::HttpClientError(HttpClientError::RequestIdExhausted),
                "http mcp client lifecycle",
            ),
            (ConfigError::ParseError("msg".into()), "parse"),
            (
                ConfigError::ClientError(McpError::request_cancelled()),
                "lifecycle",
            ),
        ];

        for (error, expected) in errors {
            assert!(
                error.to_string().to_lowercase().contains(expected),
                "Expected '{}' to contain '{}'",
                error,
                expected
            );
        }
    }

    #[test]
    fn test_config_error_source() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no access");
        let config_err = ConfigError::ReadError(io_err);
        assert!(std::error::Error::source(&config_err).is_some());

        let not_found = ConfigError::NotFound("path".into());
        assert!(std::error::Error::source(&not_found).is_none());

        let parse_err = ConfigError::ParseError("bad".into());
        assert!(std::error::Error::source(&parse_err).is_none());

        let client_err = ConfigError::ClientError(McpError::request_cancelled());
        assert!(std::error::Error::source(&client_err).is_some());

        let http_plan_err =
            ConfigError::HttpPlanError(HttpEndpointConfigError::MissingModernPostTarget {
                policy: ProtocolPolicy::ModernOnly,
            });
        assert!(std::error::Error::source(&http_plan_err).is_some());

        let http_client_err = ConfigError::HttpClientError(HttpClientError::RequestIdExhausted);
        assert!(std::error::Error::source(&http_client_err).is_some());
    }

    #[test]
    fn active_and_cancelled_contexts_differ_only_at_cancellation_gate() {
        run_config_client_test(async {
            let mut config = McpConfig::new();
            config.add_server("cancelled", ServerConfig::new("definitely-not-a-command"));
            let original_config = config.to_json().unwrap();

            let active_error = match config.client(&Cx::current().unwrap(), "cancelled").await {
                Ok(_) => panic!("an unresolved command must not create a client"),
                Err(error) => error,
            };
            assert!(matches!(active_error, ConfigError::ClientError(_)));
            assert!(!matches!(
                active_error,
                ConfigError::ClientError(McpError {
                    code: fastmcp_core::McpErrorCode::RequestCancelled,
                    ..
                })
            ));
            assert_eq!(config.to_json().unwrap(), original_config);

            let cancelled_cx = Cx::for_testing();
            cancelled_cx.set_cancel_requested(true);

            let error = match config.client(&cancelled_cx, "cancelled").await {
                Ok(_) => panic!("cancelled context must be rejected before spawn"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                ConfigError::ClientError(McpError {
                    code: fastmcp_core::McpErrorCode::RequestCancelled,
                    ..
                })
            ));
            assert_eq!(config.to_json().unwrap(), original_config);
        });
    }

    #[test]
    fn invalid_policy_precedes_config_lookup_and_process_creation() {
        run_config_client_test(async {
            let mut config = McpConfig::new();
            config.add_server("configured", ServerConfig::new("definitely-not-a-command"));
            let invalid_policy = RequestTimeoutPolicy {
                idle_timeout: std::time::Duration::ZERO,
                absolute_timeout: std::time::Duration::from_secs(1),
                reset_idle_on_matching_progress: true,
                bounds: crate::RequestTimeoutBounds::Bounded,
            };

            let error = match config
                .client_with_timeout_policy(&Cx::current().unwrap(), "missing", invalid_policy)
                .await
            {
                Ok(_) => panic!("invalid timeout policy must fail before configuration lookup"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                ConfigError::ClientError(McpError {
                    code: fastmcp_core::McpErrorCode::InvalidParams,
                    ..
                })
            ));

            let cancelled_cx = Cx::for_testing();
            cancelled_cx.set_cancel_requested(true);
            let error = match config
                .client_with_timeout_policy(&cancelled_cx, "configured", invalid_policy)
                .await
            {
                Ok(_) => panic!("invalid timeout policy must fail before checkpoint and spawn"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                ConfigError::ClientError(McpError {
                    code: fastmcp_core::McpErrorCode::InvalidParams,
                    ..
                })
            ));
        });
    }

    #[cfg(unix)]
    #[test]
    fn policy_aware_config_client_applies_policy_to_initialization() {
        run_config_client_test(async {
            let mut config = McpConfig::new();
            config.add_server(
                "silent",
                ServerConfig::new("sh").with_args(["-c", "exec sleep 5"]),
            );
            let policy = RequestTimeoutPolicy::new(
                std::time::Duration::from_millis(50),
                std::time::Duration::from_millis(250),
            )
            .expect("custom initialization policy must validate");
            let started = std::time::Instant::now();

            let error = match config
                .client_with_timeout_policy(&Cx::current().unwrap(), "silent", policy)
                .await
            {
                Ok(_) => panic!("silent initialization must honor the custom idle timeout"),
                Err(error) => error,
            };
            let ConfigError::ClientError(error) = error else {
                panic!("initialization timeout must remain a client lifecycle error");
            };

            assert_eq!(error.message, "Request timed out at the idle deadline");
            assert_eq!(
                error.data,
                Some(serde_json::json!({"timeoutSource": "idle"}))
            );
            // (c) KNOWN LOAD-DEPENDENT SITE. The typed error proves the custom
            // idle timeout fired; this proves it fired at that deadline rather
            // than late. Timing is the property a custom-timeout test exists to
            // assert. Real `sh` child, so virtual time cannot replace it.
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        });
    }

    #[cfg(unix)]
    fn legacy_fallback_config_fixture(discovery_error_id: u64) -> (ServerConfig, PathBuf) {
        let trace = config_test_directory().join("spawn.log");
        std::fs::File::create_new(&trace).expect("reserve a unique child trace");
        let script = r#"printf 'spawn:%s\n' "$$" >> "$FASTMCP_CONFIG_SPAWN_TRACE" || exit 90;
            IFS= read -r first || exit 1;
            case "$first" in
                *server/discover*)
                    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}\n' "$FASTMCP_CONFIG_DISCOVERY_ERROR_ID";
                    exec sleep 2 ;;
                *initialize*2024-11-05*)
                    printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"configured-legacy","version":"1.0.0"}}}';
                    IFS= read -r lifecycle || exit 1;
                    case "$lifecycle" in *notifications/initialized*) ;; *) exit 1 ;; esac;
                    IFS= read -r ping || exit 2;
                    case "$ping" in *'"method":"ping"'*) ;; *) exit 3 ;; esac;
                    case "$ping" in *'"id":2}'*|*'"id":2,'*) ;; *) exit 4 ;; esac;
                    case "$ping" in *'"params":{}'*) ;; *) exit 5 ;; esac;
                    printf 'ping:%s\n' "$$" >> "$FASTMCP_CONFIG_SPAWN_TRACE" || exit 91;
                    printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{}}';
                    IFS= read -r end ;;
                *) exit 1 ;;
            esac"#;
        let server = ServerConfig::new("sh")
            .with_args(["-c", script])
            .with_env(
                "FASTMCP_CONFIG_DISCOVERY_ERROR_ID",
                discovery_error_id.to_string(),
            )
            .with_env(
                "FASTMCP_CONFIG_SPAWN_TRACE",
                trace.to_str().expect("test trace path is UTF-8"),
            );
        (server, trace)
    }

    #[cfg(unix)]
    fn assert_launch_policy_refused_before_spawn(value: &str, diagnostic: &str) {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            let (server, trace) = legacy_fallback_config_fixture(1);
            let mut config = McpConfig::new();
            config.add_server("peer", server.with_env(FASTMCP_PROTOCOL_POLICY_ENV, value));
            // An invalid spelling cannot be serialized. Snapshot the actual
            // launch fields so even this refusal must leave them untouched.
            let before = config.get_server("peer").unwrap().clone();
            let error = match config.client(&cx, "peer").await {
                Err(ConfigError::ClientError(error)) => error,
                Err(other) => panic!("unexpected configuration error: {other}"),
                Ok(mut client) => {
                    let _ = client.close_with_cx(&cx).await;
                    panic!("invalid launch policy reached the child");
                }
            };
            assert_eq!(error.code, fastmcp_core::McpErrorCode::InvalidParams);
            assert!(error.message.contains(diagnostic));
            assert!(!error.to_string().contains("private-canary"));
            assert!(std::fs::read(trace).unwrap().is_empty());
            assert_eq!(config.mcp_servers.len(), 1);
            let after = config.get_server("peer").unwrap();
            assert_eq!(after.command, before.command);
            assert_eq!(after.args, before.args);
            assert_eq!(after.cwd, before.cwd);
            assert_eq!(after.env, before.env);
            assert_eq!(after.disabled, before.disabled);
            assert_eq!(after.http, before.http);
            assert_eq!(after.stdio_configured, before.stdio_configured);
        });
    }

    #[cfg(unix)]
    #[test]
    fn config_client_refuses_invalid_launch_policy_without_starting_a_child() {
        for value in ["", "modern-only ", "ModernOnly", "private-canary"] {
            assert_launch_policy_refused_before_spawn(value, "FASTMCP_PROTOCOL_POLICY");
        }
    }

    #[cfg(all(unix, not(feature = "legacy-2024-11-05")))]
    #[test]
    fn config_client_refuses_unavailable_launch_policies_before_spawn() {
        for value in ["legacy-only", "auto"] {
            assert_launch_policy_refused_before_spawn(
                value,
                "FeatureUnavailable: legacy-2024-11-05",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_client_modern_only_never_reopens_a_legacy_child() {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            let (server, trace) = legacy_fallback_config_fixture(1);
            let mut config = McpConfig::new();
            let server = server.with_env(FASTMCP_PROTOCOL_POLICY_ENV, "modern-only");
            config.add_server("peer", server);
            let before = config.to_json().unwrap();
            // The same correlated discovery error permits a fresh child under Auto.
            let error = match config.client(&cx, "peer").await {
                Err(ConfigError::ClientError(error)) => error,
                Err(other) => panic!("unexpected configuration error: {other}"),
                Ok(mut client) => {
                    let _ = client.close_with_cx(&cx).await;
                    panic!("pinned modern client fell back to legacy");
                }
            };
            assert_eq!(error.code, fastmcp_core::McpErrorCode::MethodNotFound);
            let events = std::fs::read_to_string(trace).unwrap();
            assert_eq!(events.lines().count(), 1);
            assert!(events.starts_with("spawn:"));
            assert_eq!(config.to_json().unwrap(), before);
        });
    }

    #[cfg(all(unix, feature = "legacy-2024-11-05"))]
    #[test]
    fn config_client_selects_legacy_directly_only_when_pinned() {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            for (launch, policy, children) in [
                ("legacy-only", ProtocolPolicy::LegacyOnly, 1),
                ("auto", ProtocolPolicy::Auto, 2),
            ] {
                let (server, trace) = legacy_fallback_config_fixture(1);
                let mut config = McpConfig::new();
                config.add_server("peer", server.with_env(FASTMCP_PROTOCOL_POLICY_ENV, launch));
                let before = config.to_json().unwrap();
                let mut client = config.client(&cx, "peer").await.unwrap();
                let negotiated = client.protocol_policy();
                let version = client.protocol_version().to_owned();
                let ping = client
                    .ping_with_cx(&cx, &fastmcp_core::McpRequestCancellation::new())
                    .await;
                client.close_with_cx(&cx).await.unwrap();
                assert_eq!(negotiated, policy);
                assert_eq!(version, "2024-11-05");
                ping.expect("the selected legacy peer answers ping");
                let trace = std::fs::read_to_string(trace).unwrap();
                let events: Vec<_> = trace.lines().collect();
                assert_eq!(events.len(), children + 1, "{launch}: {trace}");
                assert!(
                    events[..children]
                        .iter()
                        .all(|line| line.starts_with("spawn:"))
                );
                let peer = events[children - 1].strip_prefix("spawn:").unwrap();
                assert_eq!(events[children], format!("ping:{peer}"));
                assert_eq!(config.to_json().unwrap(), before);
            }
        });
    }

    #[cfg(all(unix, feature = "legacy-2024-11-05"))]
    #[test]
    fn config_client_auto_reopens_a_fresh_child_for_exact_legacy_fallback() {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            let (server, trace) = legacy_fallback_config_fixture(1);
            let mut config = McpConfig::new();
            config.add_server("legacy", server);

            let mut client = config
                .client(&cx, "legacy")
                .await
                .expect("the correlated refusal authorizes one fresh legacy child");

            assert_eq!(client.protocol_policy(), ProtocolPolicy::Auto);
            assert_eq!(
                client.selected_protocol_era(),
                Some(fastmcp_protocol::protocol_policy::ProtocolEra::Legacy2024)
            );
            client
                .ping_with_cx(&cx, &fastmcp_core::McpRequestCancellation::new())
                .await
                .expect("the fresh configured legacy child is usable");
            client
                .close_with_cx(&cx)
                .await
                .expect("configured legacy client cleanup");
            let trace = std::fs::read_to_string(trace).expect("read the complete child trace");
            let events: Vec<_> = trace.lines().collect();
            assert_eq!(
                events.len(),
                3,
                "exactly two children and one ping: {trace}"
            );
            let probe = events[0].strip_prefix("spawn:").expect("discovery child");
            let legacy = events[1]
                .strip_prefix("spawn:")
                .expect("fresh legacy child");
            assert_ne!(
                probe, legacy,
                "fallback must not reuse the discovery process"
            );
            assert_eq!(events[2], format!("ping:{legacy}"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn config_client_uses_modern_first_builder_with_identity_cwd_and_environment() {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            let cwd = std::env::current_dir().expect("current directory is available");
            let cwd = cwd
                .to_str()
                .expect("test workspace path is valid UTF-8")
                .to_owned();
            let script = r#"test "$PWD" = "$FASTMCP_CONFIG_EXPECTED_CWD" || exit 91;
            test "$FASTMCP_CONFIG_CANARY" = "Montréal office/phase=2" || exit 92;
            test "$#" -eq 2 && test -z "$1" && test "$2" = "$FASTMCP_CONFIG_CANARY" || exit 90;
            IFS= read -r discover || exit 93;
            case "$discover" in *server/discover*) ;; *) exit 94 ;; esac;
            case "$discover" in *fastmcp-client:modern*) ;; *) exit 95 ;; esac;
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"configured-modern","version":"1.0.0"}}}}';
            IFS= read -r ping || exit 96;
            case "$ping" in *'"method":"server/discover"'*) ;; *) exit 97 ;; esac;
            case "$ping" in *'"id":2}'*|*'"id":2,'*) ;; *) exit 98 ;; esac;
            case "$ping" in *2026-07-28*) ;; *) exit 99 ;; esac;
            printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete"}}';
            IFS= read -r end"#;
            let mut config = McpConfig::new();
            config.add_server(
                "modern",
                ServerConfig::new("sh")
                    .with_args(["-c", script, "review", "", "Montréal office/phase=2"])
                    .with_cwd(cwd.as_str())
                    .with_env("FASTMCP_CONFIG_EXPECTED_CWD", cwd.as_str())
                    .with_env("FASTMCP_CONFIG_CANARY", "Montréal office/phase=2"),
            );
            let config_before = config.to_json().unwrap();

            let mut default_client = config
                .client(&cx, "modern")
                .await
                .expect("default config client completes modern discovery");
            #[cfg(feature = "legacy-2024-11-05")]
            assert_eq!(default_client.protocol_policy(), ProtocolPolicy::Auto);
            #[cfg(not(feature = "legacy-2024-11-05"))]
            assert_eq!(default_client.protocol_policy(), ProtocolPolicy::ModernOnly);
            assert_eq!(
                default_client.request_timeout_policy(),
                RequestTimeoutPolicy::default()
            );
            assert_eq!(
                default_client.selected_protocol_era(),
                Some(fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026)
            );
            assert_eq!(default_client.protocol_version(), "2026-07-28");
            default_client
                .ping_with_cx(&cx, &fastmcp_core::McpRequestCancellation::new())
                .await
                .expect("default configured modern client is usable");
            default_client
                .close_with_cx(&cx)
                .await
                .expect("default configured modern client cleanup");

            let timeout_policy = RequestTimeoutPolicy::new(
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(4),
            )
            .expect("configured modern timeout policy is valid");

            let mut client = config
                .client_with_timeout_policy(&cx, "modern", timeout_policy)
                .await
                .expect("configured stdio client completes modern discovery");

            #[cfg(feature = "legacy-2024-11-05")]
            assert_eq!(client.protocol_policy(), ProtocolPolicy::Auto);
            #[cfg(not(feature = "legacy-2024-11-05"))]
            assert_eq!(client.protocol_policy(), ProtocolPolicy::ModernOnly);
            assert_eq!(
                client.selected_protocol_era(),
                Some(fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026)
            );
            assert_eq!(client.protocol_version(), "2026-07-28");
            assert_eq!(client.request_timeout_policy(), timeout_policy);
            client
                .ping_with_cx(&cx, &fastmcp_core::McpRequestCancellation::new())
                .await
                .expect("the configured modern session is usable");
            client
                .close_with_cx(&cx)
                .await
                .expect("configured modern client cleanup");
            assert_eq!(config.to_json().unwrap(), config_before);
        });
    }

    #[cfg(unix)]
    #[test]
    fn config_client_wrong_id_discovery_never_authorizes_legacy_fallback() {
        run_config_client_test(async {
            let cx = Cx::current().unwrap();
            let (server, trace) = legacy_fallback_config_fixture(2);
            let mut config = McpConfig::new();
            config.add_server("wrong-id", server);
            let config_before = config.to_json().unwrap();
            let timeout_policy = RequestTimeoutPolicy::new(
                std::time::Duration::from_millis(100),
                std::time::Duration::from_secs(1),
            )
            .expect("bounded wrong-ID policy is valid");

            let error = match config
                .client_with_timeout_policy(&cx, "wrong-id", timeout_policy)
                .await
            {
                Err(error) => error,
                Ok(mut client) => {
                    let _ = client.close_with_cx(&cx).await;
                    panic!("a wrong-ID discovery refusal must not open a legacy child")
                }
            };

            assert!(matches!(error, ConfigError::ClientError(_)));
            assert_eq!(config.to_json().unwrap(), config_before);
            let trace = std::fs::read_to_string(trace).expect("read the rejected discovery trace");
            let events: Vec<_> = trace.lines().collect();
            assert_eq!(
                events.len(),
                1,
                "wrong-ID refusal must spawn only one child: {trace}"
            );
            assert!(events[0].starts_with("spawn:"));
        });
    }

    #[test]
    fn test_config_error_into_mcp_error() {
        let err = ConfigError::ServerNotFound("test-srv".into());
        let mcp_err: McpError = err.into();
        assert_eq!(mcp_err.code, fastmcp_core::McpErrorCode::InternalError);
        assert!(mcp_err.message.contains("test-srv"));
    }

    #[test]
    fn test_server_config_disabled_builder() {
        let config = ServerConfig::new("echo").disabled();
        assert!(config.disabled);
    }

    #[test]
    fn test_config_json_round_trip() {
        let mut config = McpConfig::new();
        config.add_server(
            "srv",
            ServerConfig::new("cmd")
                .with_args(["a1", "a2"])
                .with_env("K", "V")
                .with_cwd("/tmp"),
        );

        let json = config.to_json().unwrap();
        let restored = McpConfig::from_json(&json).expect("round-trip parse");
        let srv = restored.get_server("srv").expect("server present");
        assert_eq!(srv.command, "cmd");
        assert_eq!(srv.args, vec!["a1", "a2"]);
        assert_eq!(srv.env.get("K"), Some(&"V".to_string()));
        assert_eq!(srv.cwd.as_deref(), Some("/tmp"));
    }

    #[test]
    fn test_config_toml_round_trip() {
        let mut config = McpConfig::new();
        config.add_server(
            "srv",
            ServerConfig::new("python").with_args(["-m", "server"]),
        );

        let toml_str = config.to_toml().unwrap();
        let restored = McpConfig::from_toml(&toml_str).expect("round-trip parse");
        let srv = restored.get_server("srv").expect("server present");
        assert_eq!(srv.command, "python");
        assert_eq!(srv.args, vec!["-m", "server"]);
    }

    #[test]
    fn test_parse_invalid_json() {
        let canary = "JSON-CONFIG-SECRET-CANARY";
        let error = McpConfig::from_json(&format!(r#"{{"secret":"{canary}",}}"#))
            .expect_err("invalid JSON must fail");
        assert!(matches!(&error, ConfigError::ParseError(_)));
        assert!(!error.to_string().contains(canary));
    }

    #[test]
    fn test_parse_invalid_toml() {
        let canary = "TOML-CONFIG-SECRET-CANARY";
        let error = McpConfig::from_toml(&format!("secret = \"{canary}\"\n[invalid toml = = ="))
            .expect_err("invalid TOML must fail");
        assert!(matches!(&error, ConfigError::ParseError(_)));
        assert!(!error.to_string().contains(canary));
    }

    #[test]
    fn test_from_file_not_found() {
        let result = McpConfig::from_file("/nonexistent/path/to/config.json");
        assert!(matches!(result, Err(ConfigError::NotFound(_))));
    }

    #[test]
    fn test_config_merge_empty() {
        let mut base = McpConfig::new();
        base.add_server("a", ServerConfig::new("cmd_a"));
        base.merge(McpConfig::new());
        assert_eq!(base.mcp_servers.len(), 1);
        assert!(base.get_server("a").is_some());
    }

    #[test]
    fn test_config_loader_from_path() {
        let loader = ConfigLoader::from_path("/specific/path.json");
        assert_eq!(loader.search_paths().len(), 1);
        assert_eq!(
            loader.search_paths()[0],
            PathBuf::from("/specific/path.json")
        );
    }

    #[test]
    fn test_config_loader_load_no_files_exist() {
        let loader =
            ConfigLoader::from_path("/nonexistent/a.json").with_path("/nonexistent/b.json");
        let result = loader.load();
        assert!(matches!(result, Err(ConfigError::NotFound(_))));
    }

    #[test]
    fn test_config_loader_load_all_no_files() {
        let loader = ConfigLoader::from_path("/nonexistent/a.json");
        let config = loader.load_all().expect("missing paths are skipped");
        assert!(config.mcp_servers.is_empty());
    }

    #[test]
    fn config_loader_load_all_surfaces_an_existing_malformed_file() {
        let path = config_test_directory().join("config.json");
        std::fs::write(&path, r#"{"mcpServers":{"fixture":{"command":"echo"}}}"#)
            .expect("write a valid config at the runtime path");
        let loader = ConfigLoader::from_path(&path);
        let valid = loader.load_all().expect("read the existing valid config");
        assert_eq!(valid.server_names(), vec!["fixture"]);
        assert_eq!(valid.get_server("fixture").unwrap().command, "echo");

        // Change only the contents of the same existing file. Its error must
        // propagate instead of being treated like a missing optional config.
        std::fs::write(&path, "{malformed JSON").expect("plant invalid config contents");
        let error = loader
            .load_all()
            .expect_err("an existing non-JSON file must not be silently omitted");

        assert!(matches!(error, ConfigError::ParseError(_)));
    }

    #[test]
    fn test_config_loader_existing_paths_empty() {
        let loader = ConfigLoader::from_path("/nonexistent/file.json");
        assert_eq!(loader.existing_paths().len(), 0);
    }

    #[test]
    fn test_config_loader_default() {
        let loader = ConfigLoader::default();
        assert_ne!(loader.search_paths().len(), 0);
    }

    #[test]
    fn test_enabled_servers_all_disabled() {
        let mut config = McpConfig::new();
        config.add_server("a", ServerConfig::new("cmd").disabled());
        config.add_server("b", ServerConfig::new("cmd").disabled());
        assert_eq!(config.enabled_servers().len(), 0);
    }

    #[test]
    fn test_claude_desktop_config_path_is_some() {
        #[cfg(target_os = "macos")]
        let base = dirs::home_dir().map(|home| home.join("Library/Application Support"));
        #[cfg(windows)]
        let base = dirs::data_dir();
        #[cfg(all(unix, not(target_os = "macos")))]
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| dirs::home_dir().map(|home| home.join(".config")));
        #[cfg(not(any(unix, windows)))]
        let base: Option<PathBuf> = None;
        let expected = base
            .filter(|path| path.is_absolute())
            .map(|path| path.join("Claude/claude_desktop_config.json"));
        assert_eq!(claude_desktop_config_path(), expected);
    }

    #[test]
    fn test_server_config_with_multiple_env_vars() {
        let config = ServerConfig::new("cmd")
            .with_env("A", "1")
            .with_env("B", "2")
            .with_env("C", "3");
        assert_eq!(config.env.len(), 3);
        assert_eq!(config.env.get("A"), Some(&"1".to_string()));
        assert_eq!(config.env.get("B"), Some(&"2".to_string()));
        assert_eq!(config.env.get("C"), Some(&"3".to_string()));
    }

    #[test]
    fn test_config_empty_json_object() {
        let config = McpConfig::from_json("{}").expect("parse empty object");
        assert!(config.mcp_servers.is_empty());
    }

    #[test]
    fn test_config_json_with_defaults() {
        let json = r#"{"mcpServers": {"srv": {"command": "echo"}}}"#;
        let config = McpConfig::from_json(json).expect("parse");
        let srv = config.get_server("srv").unwrap();
        assert_eq!(srv.args.len(), 0);
        assert!(srv.env.is_empty());
        assert!(srv.cwd.is_none());
        assert!(!srv.disabled);
    }
}
