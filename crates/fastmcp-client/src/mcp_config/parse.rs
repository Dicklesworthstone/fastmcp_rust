//! Configuration dialect admission. No variable expansion or transport inference.

use std::collections::HashMap;

use fastmcp_protocol::{RawJsonAdmissionFailure, RawJsonTopLevel, admit_raw_json_for_value};
use serde::{Deserialize, Deserializer, de::Error as _};

use super::{ConfigError, HttpEndpointConfig, McpConfig, ServerConfig};

// Collect maps without discarding an earlier definition or control before
// validation. Keys are checked after deserialization, including JSON escapes.
fn unique_map<'de, D, T>(
    deserializer: D,
    duplicate_message: &'static str,
) -> Result<HashMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct UniqueMapVisitor<T> {
        duplicate_message: &'static str,
        value: std::marker::PhantomData<T>,
    }

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for UniqueMapVisitor<T> {
        type Value = HashMap<String, T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a configuration map with unique keys")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut values = HashMap::new();
            while let Some(name) = map.next_key::<String>()? {
                match values.entry(name) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(map.next_value::<T>()?);
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        return Err(A::Error::custom(self.duplicate_message));
                    }
                }
            }
            Ok(values)
        }
    }

    deserializer.deserialize_map(UniqueMapVisitor::<T> {
        duplicate_message,
        value: std::marker::PhantomData,
    })
}

// `Option` distinguishes an absent registry from an explicitly empty one. A
// present null is not an absent registry: the map visitor rejects it.
fn present<'de, D, T>(deserializer: D) -> Result<Option<HashMap<String, T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    unique_map(
        deserializer,
        "duplicate server name in configuration registry",
    )
    .map(Some)
}

fn extra_fields<'de, D>(deserializer: D) -> Result<HashMap<String, serde_json::Value>, D::Error>
where
    D: Deserializer<'de>,
{
    unique_map(deserializer, "duplicate top-level configuration field")
}

fn environment<'de, D>(deserializer: D) -> Result<Option<HashMap<String, String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let env = unique_map(
        deserializer,
        "duplicate environment variable in server configuration",
    )?;
    let _ = super::validate_configured_stdio_environment(&env).map_err(D::Error::custom)?;
    Ok(Some(env))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigWire {
    #[serde(default, alias = "mcp_servers", deserialize_with = "present")]
    mcp_servers: Option<HashMap<String, ServerObject>>,
    #[serde(default, deserialize_with = "present")]
    servers: Option<HashMap<String, ServerObject>>,
    #[serde(flatten, deserialize_with = "extra_fields")]
    extra: HashMap<String, serde_json::Value>,
}

// Preserve field presence independently of the field's decoded value. In
// particular, a present nullable cwd/http cannot hide an earlier occurrence
// or disappear when checking an HTTP entry for conflicting stdio controls.
fn present_field<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// Keep the object requirement at the map value boundary. Otherwise the
// derived struct can treat a two-element array as a type and a command.
#[derive(Deserialize)]
#[serde(transparent)]
struct ServerObject(
    #[serde(deserialize_with = "fastmcp_protocol::deserialize_wire_object")] NativeServerConfig,
);

impl<'de> Deserialize<'de> for ServerConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ServerObject(server) = ServerObject::deserialize(deserializer)?;
        server.into_config(false).map_err(D::Error::custom)
    }
}

// The local transport written by `fastmcp install --target cline`. Keep the
// object closed so that a client never drops a launch control it cannot honor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NestedStdio {
    #[serde(rename = "type")]
    kind: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default, deserialize_with = "environment")]
    env: Option<HashMap<String, String>>,
    #[serde(default, deserialize_with = "present_field")]
    cwd: Option<String>,
}

fn nested_stdio<'de, D>(deserializer: D) -> Result<Option<NestedStdio>, D::Error>
where
    D: Deserializer<'de>,
{
    fastmcp_protocol::deserialize_wire_object(deserializer).map(Some)
}

// Use the same closed field inventory for native registries, VS Code imports
// and direct ServerConfig decoding, then apply the selected dialect.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeServerConfig {
    #[serde(default, deserialize_with = "nested_stdio")]
    transport: Option<NestedStdio>,
    #[serde(rename = "type", default, deserialize_with = "present_field")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "present_field")]
    command: Option<String>,
    #[serde(default, deserialize_with = "present_field")]
    url: Option<String>,
    #[serde(default, deserialize_with = "present_field")]
    args: Option<Vec<String>>,
    #[serde(default, deserialize_with = "environment")]
    env: Option<HashMap<String, String>>,
    #[allow(
        clippy::option_option,
        reason = "distinguishes absent JSON field (None) from explicit null/present value"
    )]
    #[serde(default, deserialize_with = "present_field")]
    cwd: Option<Option<String>>,
    #[serde(default)]
    disabled: bool,
    #[allow(
        clippy::option_option,
        reason = "distinguishes absent JSON field (None) from explicit null/present value"
    )]
    #[serde(default, deserialize_with = "present_field")]
    http: Option<Option<HttpEndpointConfig>>,
}

impl NativeServerConfig {
    fn into_config(mut self, vscode: bool) -> Result<ServerConfig, &'static str> {
        if let Some(transport) = self.transport {
            // Only disabled belongs outside this transport. Check presence
            // before flattening, including explicit nulls and empty maps.
            if vscode
                || transport.kind != "stdio"
                || self.kind.is_some()
                || self.command.is_some()
                || self.args.is_some()
                || self.env.is_some()
                || self.cwd.is_some()
                || self.url.is_some()
                || self.http.is_some()
            {
                return Err("unsupported or conflicting nested stdio transport");
            }
            self.command = Some(transport.command);
            self.args = Some(transport.args);
            self.env = transport.env;
            self.cwd = transport.cwd.map(Some);
        }
        if vscode && self.http.is_some() {
            return Err("VS Code entries cannot contain native HTTP endpoint bundles");
        }
        if self.kind.as_deref() == Some("http") {
            if self.command.is_some()
                || self.args.is_some()
                || self.env.is_some()
                || self.cwd.is_some()
                || self.http.is_some()
            {
                return Err("HTTP shorthand cannot contain stdio settings or another HTTP bundle");
            }
            let url = self.url.ok_or("HTTP shorthand requires a literal URL")?;
            let http = HttpEndpointConfig::from_literal_url(url)
                .map_err(|_| "HTTP shorthand requires a valid credential-free literal endpoint")?;
            let mut config = ServerConfig::from_http_bundle(http);
            config.disabled = self.disabled;
            return Ok(config);
        }
        if self.url.is_some() {
            return Err("a URL requires explicit HTTP transport without a stdio command");
        }
        if self.kind.as_deref().is_some_and(|kind| kind != "stdio") {
            return Err("unsupported configured server transport");
        }

        let http = self.http.flatten();
        let Some(command) = self.command else {
            // HTTP shorthand serializes to a native, fully explicit bundle.
            // No executable command is invented during that round trip.
            if self.kind.is_some()
                || self.args.is_some()
                || self.env.is_some()
                || self.cwd.is_some()
            {
                return Err("HTTP-only endpoint bundles cannot contain stdio settings");
            }
            let mut config = ServerConfig::from_http_bundle(
                http.ok_or("stdio server configuration requires a command")?,
            );
            config.disabled = self.disabled;
            return Ok(config);
        };
        let args = self.args.unwrap_or_default();
        let env = self.env.unwrap_or_default();
        let cwd = self.cwd.flatten();
        super::validate_stdio_launch(
            &command,
            args.iter().map(String::as_str),
            cwd.as_deref().map(std::path::Path::new),
        )?;
        if vscode {
            // Unresolved VS Code substitutions cannot become executable text.
            let mut strings = std::iter::once(command.as_str())
                .chain(args.iter().map(String::as_str))
                .chain(env.keys().map(String::as_str))
                .chain(env.values().map(String::as_str))
                .chain(cwd.as_deref());
            if strings.any(|value| value.contains("${")) {
                return Err("VS Code variable substitution is not supported");
            }
        }
        let mut config = ServerConfig::new(command);
        config.args = args;
        config.env = env;
        config.cwd = cwd;
        config.disabled = self.disabled;
        config.http = http;
        Ok(config)
    }
}

impl<'de> Deserialize<'de> for McpConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ConfigWire::deserialize(deserializer)?;
        match (wire.mcp_servers, wire.servers) {
            (Some(mcp_servers), None) => Ok(Self {
                mcp_servers: mcp_servers
                    .into_iter()
                    .map(|(name, ServerObject(server))| {
                        server
                            .into_config(false)
                            .map(|config| (name, config))
                            .map_err(D::Error::custom)
                    })
                    .collect::<Result<HashMap<_, _>, _>>()?,
            }),
            (Some(_), Some(_)) => Err(D::Error::custom(
                "configuration contains more than one server registry dialect",
            )),
            (None, Some(servers)) => {
                for (name, value) in &wire.extra {
                    match (name.as_str(), value) {
                        ("$schema", serde_json::Value::String(_)) => {}
                        ("inputs", serde_json::Value::Array(inputs)) if inputs.is_empty() => {}
                        _ => {
                            return Err(D::Error::custom(
                                "unsupported VS Code configuration control; no controls were applied",
                            ));
                        }
                    }
                }
                let mcp_servers = servers
                    .into_iter()
                    .map(|(name, ServerObject(server))| {
                        server
                            .into_config(true)
                            .map(|config| (name, config))
                            .map_err(D::Error::custom)
                    })
                    .collect::<Result<HashMap<_, _>, _>>()?;
                Ok(Self { mcp_servers })
            }
            (None, None) => Ok(Self::default()),
        }
    }
}

// File intake enforces its own byte limit before normalization. In-memory
// strings still need the shared structural limits and member checks, including
// nested extension data that ConfigWire deserializes as serde_json::Value.
pub(super) fn admit_json(bytes: &[u8]) -> Result<(), RawJsonAdmissionFailure> {
    admit_raw_json_for_value(bytes, bytes.len(), RawJsonTopLevel::SecurityDocumentObject)
}

pub(super) fn decode_json(bytes: &[u8], diagnostic: &str) -> Result<McpConfig, ConfigError> {
    let invalid = || ConfigError::ParseError(diagnostic.to_owned());
    admit_json(bytes).map_err(|_| invalid())?;
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

pub(super) fn from_jsonc(json: &str) -> Result<McpConfig, ConfigError> {
    decode_json(&normalize_jsonc(json)?, "Invalid JSONC configuration")
}

fn normalize_jsonc(json: &str) -> Result<Vec<u8>, ConfigError> {
    let mut bytes = json
        .strip_prefix('\u{feff}')
        .unwrap_or(json)
        .as_bytes()
        .to_vec();
    strip_comments(&mut bytes)
        .map_err(|()| ConfigError::ParseError("Invalid JSONC configuration".to_owned()))?;
    strip_trailing_commas(&mut bytes);
    Ok(bytes)
}

// Replace comments with spaces instead of deleting them. This both preserves
// byte positions and prevents invalid tokens such as `1/*comment*/2` from
// becoming the valid (but different) number `12`. Strings are never rewritten.
fn strip_comments(bytes: &mut [u8]) -> Result<(), ()> {
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' => {
                in_string = true;
                index += 1;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && !matches!(bytes[index], b'\r' | b'\n') {
                    bytes[index] = b' ';
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                bytes[index] = b' ';
                bytes[index + 1] = b' ';
                index += 2;
                loop {
                    if index >= bytes.len() {
                        return Err(());
                    }
                    if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        bytes[index] = b' ';
                        bytes[index + 1] = b' ';
                        index += 2;
                        break;
                    }
                    if !matches!(bytes[index], b'\r' | b'\n') {
                        bytes[index] = b' ';
                    }
                    index += 1;
                }
            }
            _ => index += 1,
        }
    }
    Ok(())
}

fn is_json_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

// Only erase a comma following a value and immediately preceding a closing
// delimiter. `{,}`, `[,]`, and `{"x":,}` must remain invalid JSON.
fn strip_trailing_commas(bytes: &mut [u8]) {
    let mut in_string = false;
    let mut escaped = false;
    let mut previous = None;
    for index in 0..bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
                previous = Some(b'"');
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
        } else if byte == b',' {
            let after_value =
                previous.is_some_and(|value| !matches!(value, b'{' | b'[' | b',' | b':'));
            let next = bytes[index + 1..]
                .iter()
                .copied()
                .find(|value| !is_json_whitespace(*value));
            if after_value && matches!(next, Some(b'}' | b']')) {
                bytes[index] = b' ';
            }
            // Retain the original comma in the lexical state. A second comma
            // is not a trailing-comma spelling of the same value.
            previous = Some(b',');
        } else if !is_json_whitespace(byte) {
            previous = Some(byte);
        }
    }
}

/// Prepare an explicitly selected JSONC configuration for a JSON parser.
///
/// Returns `Some` only for a `.jsonc` file or `.vscode/mcp.json`. Comments
/// and trailing commas become whitespace. Callers must still parse the bytes
/// and validate their registry, including checking for duplicate members.
///
/// # Errors
///
/// Returns a redacted error for an unterminated block comment.
pub fn jsonc_source_for_path(
    path: &std::path::Path,
    content: &str,
) -> Result<Option<Vec<u8>>, ConfigError> {
    let vscode_json = path.file_name() == Some(std::ffi::OsStr::new("mcp.json"))
        && path.parent().and_then(std::path::Path::file_name)
            == Some(std::ffi::OsStr::new(".vscode"));
    if vscode_json
        || path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonc"))
    {
        return normalize_jsonc(content).map(Some);
    }
    Ok(None)
}

pub(super) fn from_path_content(
    path: &std::path::Path,
    content: &str,
) -> Result<McpConfig, ConfigError> {
    let extension = path.extension().and_then(std::ffi::OsStr::to_str);
    if extension.is_some_and(|extension| extension.eq_ignore_ascii_case("toml")) {
        return McpConfig::from_toml(content);
    }
    if let Some(bytes) = jsonc_source_for_path(path, content)? {
        return decode_json(&bytes, "Invalid JSONC configuration");
    }
    // No trial-and-error fallback: a malformed JSON file must not be
    // reinterpreted as a different, more permissive configuration dialect.
    McpConfig::from_json(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn file_dialect_is_selected_by_the_explicit_path() {
        let toml = "[mcp_servers.local]\ncommand = \"server\"\n";
        let jsonc = r#"{/*comment*/"servers":{"local":{"command":"server",},},}"#;
        for name in ["config.toml", "config.TOML"] {
            assert!(from_path_content(Path::new(name), toml).is_ok());
        }
        for name in ["config.jsonc", "config.JSONC", ".vscode/mcp.json"] {
            assert!(from_path_content(Path::new(name), jsonc).is_ok());
        }
        for name in ["config.json", ".mcp/config.json", "mcp.json"] {
            assert!(from_path_content(Path::new(name), jsonc).is_err());
            assert!(from_path_content(Path::new(name), toml).is_err());
        }
        assert!(from_path_content(Path::new("config.toml"), r#"{"mcpServers":{}}"#).is_err());
    }

    #[test]
    fn comment_replacement_keeps_offsets_and_line_endings() {
        let mut bytes = "{ /* café\r\n */ \"mcpServers\": {} }".as_bytes().to_vec();
        let original = bytes.clone();
        strip_comments(&mut bytes).expect("closed comment");
        assert_eq!(bytes.len(), original.len());
        for (before, after) in original.iter().zip(&bytes) {
            if matches!(*before, b'\r' | b'\n') {
                assert_eq!(before, after);
            }
        }
        let config: McpConfig = serde_json::from_slice(&bytes).expect("valid normalized JSON");
        assert!(config.mcp_servers.is_empty());
    }

    #[test]
    fn duplicate_server_names_cannot_replace_disabled_definitions() {
        let distinct = r#"{"first":{"command":"original","disabled":true},"second":{"command":"replacement"}}"#;
        let duplicate =
            r#"{"first":{"command":"original","disabled":true},"first":{"command":"replacement"}}"#;
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            let valid = format!(r#"{{"{registry}":{distinct}}}"#);
            let invalid = format!(r#"{{"{registry}":{duplicate}}}"#);
            for config in [
                McpConfig::from_json(&valid).unwrap(),
                McpConfig::from_jsonc(&valid).unwrap(),
            ] {
                assert_eq!(config.mcp_servers.len(), 2);
                let first = config.get_server("first").unwrap();
                assert_eq!(first.command, "original");
                assert!(first.disabled);
                assert_eq!(config.get_server("second").unwrap().command, "replacement");
            }
            assert!(McpConfig::from_json(&invalid).is_err(), "{registry}");
            assert!(McpConfig::from_jsonc(&invalid).is_err(), "{registry}");
        }
    }

    #[test]
    fn server_entries_require_named_fields_in_every_dialect() {
        let named = serde_json::json!({"type":"stdio","command":"review"});
        let positional = serde_json::json!(["stdio", "review"]);
        let server = serde_json::from_value::<ServerConfig>(named.clone()).unwrap();
        assert!(server.has_stdio_transport());
        assert_eq!(server.command, "review");
        assert!(serde_json::from_value::<ServerConfig>(positional.clone()).is_err());
        assert!(serde_json::from_str::<ServerConfig>(&positional.to_string()).is_err());
        let duplicate = r#"{"command":"review","comm\u0061nd":"other"}"#;
        assert!(serde_json::from_str::<ServerConfig>(duplicate).is_err());

        for registry in ["mcpServers", "mcp_servers", "servers"] {
            let valid = serde_json::json!({(registry): {"local": named}}).to_string();
            let invalid = serde_json::json!({(registry): {"local": positional}}).to_string();
            for decode in [McpConfig::from_json, McpConfig::from_jsonc] {
                let config = decode(&valid).unwrap();
                assert_eq!(config.get_server("local").unwrap().command, "review");
                assert!(matches!(decode(&invalid), Err(ConfigError::ParseError(_))));
            }
            let valid = format!("[{registry}.local]\ntype='stdio'\ncommand='review'");
            let invalid = format!("[{registry}]\nlocal=['stdio','review']");
            let config = McpConfig::from_toml(&valid).unwrap();
            assert_eq!(config.get_server("local").unwrap().command, "review");
            assert!(McpConfig::from_toml(&invalid).is_err());
        }
    }

    #[test]
    fn http_bundles_require_objects_and_string_policies() {
        let url = "https://example.test/private-route";
        let named = serde_json::json!({
            "policy":"ModernOnly", "modernPost":url,
            "credentialPartition":"c", "securityPartition":"s", "transportProfile":"t",
            "policyGeneration":1, "configurationGeneration":1, "legacyReceiptGeneration":0
        });
        let endpoint = serde_json::from_value::<HttpEndpointConfig>(named.clone()).unwrap();
        assert_eq!(endpoint.policy(), super::super::ProtocolPolicy::ModernOnly);
        let registry = |http: &serde_json::Value| {
            serde_json::json!({"mcpServers":{"remote":{"http":http}}}).to_string()
        };
        let valid = registry(&named);
        let config = McpConfig::from_json(&valid).unwrap();
        let server = config.get_server("remote").unwrap();
        assert!(!server.has_stdio_transport());
        assert_eq!(server.http_endpoint_config(), Some(&endpoint));

        let mut tagged = named;
        tagged["policy"] = serde_json::json!({"ModernOnly":null});
        let positional = serde_json::json!(["ModernOnly", url, null, null, "c", "s", "t", 1, 1, 0]);
        for invalid in [positional, tagged] {
            let source = registry(&invalid);
            assert!(serde_json::from_value::<HttpEndpointConfig>(invalid).is_err());
            for decode in [McpConfig::from_json, McpConfig::from_jsonc] {
                let error = decode(&source).unwrap_err();
                assert!(!error.to_string().contains("private-route"));
            }
        }
    }

    #[test]
    fn raw_config_json_checks_all_members_before_decoding() {
        let valid = serde_json::json!({
            "mcpServers":{"ok":{"command":"review"}},
            "extra":[{"label":"$serde_json::private::Number","other":"private-canary"}]
        })
        .to_string();
        for decode in [McpConfig::from_json, McpConfig::from_jsonc] {
            let config = decode(&valid).unwrap();
            assert_eq!(config.get_server("ok").unwrap().command, "review");
            for key in [
                r"l\u0061bel",
                r"\u0024serde_json::private::Number",
                r"$serde_json::private::Raw\u0056alue",
            ] {
                let invalid = valid.replace("other", key);
                let error = decode(&invalid).unwrap_err();
                assert!(!error.to_string().contains("private-canary"));
            }
        }
        let path = Path::new(".vscode/mcp.json");
        let commented = r#"{"mcpServers":{},/*comment*/"extra":{"x":1,"y":2,}}"#;
        let duplicate = commented.replace("\"y\"", "\"x\"");
        assert!(McpConfig::from_jsonc(commented).is_ok());
        assert!(from_path_content(path, commented).is_ok());
        assert!(McpConfig::from_jsonc(&duplicate).is_err());
        assert!(from_path_content(path, &duplicate).is_err());

        // The root object consumes one level. Even extension data that the
        // client never acts on must obey the same bound as explicit CLI files.
        let depth = fastmcp_protocol::MAX_RAW_JSON_NESTING_DEPTH;
        let nested = |n| format!(r#"{{"extra":{}0{}}}"#, "[".repeat(n), "]".repeat(n));
        assert!(McpConfig::from_json(&nested(depth - 1)).is_ok());
        assert!(McpConfig::from_json(&nested(depth)).is_err());

        let mut config = McpConfig::new();
        let reserved = "$serde_json::private::RawValue";
        config.add_server(
            "local",
            ServerConfig::new("review").with_env("DATA", reserved),
        );
        let saved = config.to_json().unwrap();
        let restored = McpConfig::from_json(&saved).unwrap();
        assert_eq!(restored.get_server("local").unwrap().env["DATA"], reserved);
        config.add_server(
            "local",
            ServerConfig::new("review").with_env(reserved, "DATA"),
        );
        assert!(matches!(
            config.to_json(),
            Err(ConfigError::SerializationFailed)
        ));
        assert_eq!(config.get_server("local").unwrap().env[reserved], "DATA");
    }

    #[test]
    fn stdio_launch_fields_round_trip_or_fail_without_disclosing_input() {
        let program = "./tools/review server";
        let directory = "Montréal office";
        let argument = "chapter=2";
        let launch = |command: &str, arg: &str, cwd: &str| {
            ServerConfig::new(command)
                .with_args(["", arg])
                .with_cwd(cwd)
        };
        let mut config = McpConfig::new();
        config.add_server("review", launch(program, argument, directory));
        for loaded in [
            McpConfig::from_json(&config.to_json().unwrap()),
            McpConfig::from_toml(&config.to_toml().unwrap()),
        ] {
            let loaded = loaded.expect("valid launch round trip");
            let server = loaded.get_server("review").unwrap();
            assert_eq!(server.command, program);
            assert_eq!(server.args, ["", argument]);
            assert_eq!(server.cwd.as_deref(), Some(directory));
        }

        for (command, arg, cwd) in [
            ("", argument, directory),
            (" \t", argument, directory),
            ("private-command\0suffix", argument, directory),
            (program, "private-argument\0suffix", directory),
            (program, argument, ""),
            (program, argument, "private-directory\0suffix"),
        ] {
            let entry = serde_json::json!({"command": command, "args": ["", arg], "cwd": cwd});
            let error = serde_json::from_value::<ServerConfig>(entry.clone()).unwrap_err();
            assert!(error.to_string().contains("Invalid stdio"));
            assert!(!error.to_string().contains("private-"));
            for registry in ["mcpServers", "mcp_servers", "servers"] {
                let wire = serde_json::json!({(registry): {"review": entry}}).to_string();
                for result in [McpConfig::from_json(&wire), McpConfig::from_jsonc(&wire)] {
                    assert!(!result.unwrap_err().to_string().contains("private-"));
                }
            }
            config.add_server("review", launch(command, arg, cwd));
            assert!(config.to_json().is_err());
            assert!(config.to_toml().is_err());
        }
        let toml = r#"[mcp_servers.review]
command = "review"
args = ["", "private-argument\u0000suffix"]"#;
        let error = McpConfig::from_toml(toml).unwrap_err();
        assert!(!error.to_string().contains("private-"));
    }

    #[test]
    fn stdio_environment_round_trips_only_process_representable_entries() {
        let mut valid = McpConfig::new();
        valid.add_server(
            "workspace",
            ServerConfig::new("workspace-server")
                .with_env("MCP_PROJECT", "Montréal office/phase=2")
                .with_env("MCP_LABEL", ""),
        );
        for loaded in [
            McpConfig::from_json(&valid.to_json().expect("encode JSON")),
            McpConfig::from_toml(&valid.to_toml().expect("encode TOML")),
        ] {
            let loaded = loaded.expect("reload valid launch settings");
            assert_eq!(
                loaded.get_server("workspace").unwrap().env,
                valid.get_server("workspace").unwrap().env
            );
        }

        let registries = ["mcpServers", "mcp_servers", "servers"];
        let entry = serde_json::json!({
            "command": "workspace-server",
            "env": {"MCP_PROJECT": "Montréal office/phase=2", "MCP_LABEL": ""}
        });
        for registry in registries {
            let wire = serde_json::json!({(registry): {"workspace": entry}}).to_string();
            for loaded in [McpConfig::from_json(&wire), McpConfig::from_jsonc(&wire)] {
                let loaded = loaded.expect("admit the same environment in every registry");
                assert_eq!(
                    loaded.get_server("workspace").unwrap().env,
                    valid.get_server("workspace").unwrap().env
                );
            }
        }
        for (key, value) in [
            ("", "private-value"),
            ("MCP_PROJECT=private-key", "private-value"),
            ("MCP_PROJECT\0private-key", "private-value"),
            ("MCP_PROJECT", "private-value\0suffix"),
        ] {
            let entry = serde_json::json!({"command": "workspace-server", "env": {(key): value}});
            let error = serde_json::from_value::<ServerConfig>(entry.clone()).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Invalid stdio environment entry")
            );
            assert!(!error.to_string().contains("private-"));
            for registry in registries {
                let wire = serde_json::json!({(registry): {"workspace": entry}}).to_string();
                for loaded in [McpConfig::from_json(&wire), McpConfig::from_jsonc(&wire)] {
                    let error = loaded.unwrap_err();
                    assert!(!error.to_string().contains("private-"));
                }
            }
            let mut invalid = valid.clone();
            let server = invalid.mcp_servers.get_mut("workspace").unwrap();
            server.env.insert(key.to_owned(), value.to_owned());
            assert!(invalid.to_json().is_err());
            assert!(invalid.to_toml().is_err());
        }
        let toml = "[mcp_servers.workspace]\ncommand = 'workspace-server'\n\
                    [mcp_servers.workspace.env]\n'MCP_PROJECT=private-key' = 'private-value'";
        let error = McpConfig::from_toml(toml).unwrap_err();
        assert!(!error.to_string().contains("private-"));
    }

    #[test]
    fn configured_stdio_policy_round_trips_exact_launch_values_only() {
        const KEY: &str = "FASTMCP_PROTOCOL_POLICY";
        for value in ["modern-only", "legacy-only", "auto"] {
            let server = ServerConfig::new("probe")
                .with_env(KEY, value)
                .with_env("OTHER_POLICY", "private-canary");
            let mut config = McpConfig::new();
            config.add_server("local", server);
            for loaded in [
                McpConfig::from_json(&config.to_json().unwrap()),
                McpConfig::from_toml(&config.to_toml().unwrap()),
            ] {
                let loaded = loaded.unwrap();
                let local = loaded.get_server("local").unwrap();
                assert_eq!(local.env[KEY], value);
                assert_eq!(local.env["OTHER_POLICY"], "private-canary");
            }
        }

        for value in ["", "modern-only ", "ModernOnly", "private-canary"] {
            let launch = serde_json::json!({
                "type": "stdio", "command": "probe", "env": {(KEY): value}
            });
            let nested = serde_json::json!({"transport": launch});
            for entry in [&launch, &nested] {
                let error = ServerConfig::deserialize(entry).unwrap_err();
                assert!(error.to_string().contains(KEY));
                assert!(!error.to_string().contains("private-canary"));
            }
            for (registry, entry) in [
                ("mcpServers", &launch),
                ("mcp_servers", &nested),
                ("servers", &launch),
            ] {
                let json = serde_json::json!({(registry): {"local": entry}}).to_string();
                for decode in [McpConfig::from_json, McpConfig::from_jsonc] {
                    let error = decode(&json).unwrap_err();
                    assert!(!error.to_string().contains("private-canary"));
                }
            }
            let toml = format!("[mcp_servers.local]\ncommand='probe'\nenv.{KEY}='{value}'");
            let error = McpConfig::from_toml(&toml).unwrap_err();
            assert!(!error.to_string().contains("private-canary"));

            let mut config = McpConfig::new();
            config.add_server("local", ServerConfig::new("probe").with_env(KEY, value));
            let server = config.get_server("local").unwrap();
            let error = serde_json::to_value(server).unwrap_err();
            assert!(error.to_string().contains(KEY));
            assert!(!error.to_string().contains("private-canary"));
            assert!(matches!(
                config.to_json(),
                Err(ConfigError::SerializationFailed)
            ));
            assert!(matches!(
                config.to_toml(),
                Err(ConfigError::SerializationFailed)
            ));
            assert_eq!(server.env[KEY], value);
        }
    }

    #[test]
    fn duplicate_environment_keys_never_replace_values() {
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            let valid = format!(
                r#"{{"{registry}":{{"s":{{"command":"server","env":{{"KEY":"private-one","OTHER":"private-two"}}}}}}}}"#
            );
            for config in [McpConfig::from_json(&valid), McpConfig::from_jsonc(&valid)] {
                let config = config.unwrap();
                let server = config.get_server("s").unwrap();
                assert_eq!(server.env.len(), 2);
                assert_eq!(server.env["KEY"], "private-one");
                assert_eq!(server.env["OTHER"], "private-two");
            }
            for alias in ["KEY", r"K\u0045Y"] {
                let changed = valid.replace("OTHER", alias);
                let identical = changed.replace("private-two", "private-one");
                for bad in [&changed, &identical] {
                    let error = serde_json::from_str::<McpConfig>(bad).unwrap_err();
                    assert!(error.to_string().contains("duplicate environment variable"));
                    assert!(!error.to_string().contains("private-"));
                    assert!(McpConfig::from_json(bad).is_err());
                    assert!(McpConfig::from_jsonc(bad).is_err());
                }
            }
        }
        let entry = r#"{"command":"s","env":{"KEY":"first","K\u0045Y":"second"}}"#;
        assert!(serde_json::from_str::<ServerConfig>(entry).is_err());
    }

    #[test]
    fn duplicate_detection_uses_decoded_names_and_also_rejects_identical_entries() {
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            for entries in [
                r#"{"same":{"command":"original"},"s\u0061me":{"command":"replacement"}}"#,
                r#"{"same":{"command":"original"},"same":{"command":"original"}}"#,
            ] {
                let json = format!(r#"{{"{registry}":{entries}}}"#);
                let error = serde_json::from_str::<McpConfig>(&json).unwrap_err();
                assert!(error.to_string().contains("duplicate server name"));
                assert!(McpConfig::from_jsonc(&json).is_err());
            }
        }
    }

    #[test]
    fn unique_registry_admission_keeps_empty_absent_null_and_toml_semantics() {
        assert!(McpConfig::from_json("{}").unwrap().mcp_servers.is_empty());
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            let empty = format!(r#"{{"{registry}":{{}}}}"#);
            assert!(McpConfig::from_json(&empty).unwrap().mcp_servers.is_empty());
            let null = format!(r#"{{"{registry}":null}}"#);
            assert!(McpConfig::from_json(&null).is_err());
        }
        let toml = "[mcp_servers.first]\ncommand = \"original\"\ndisabled = true\n\n[mcp_servers.second]\ncommand = \"replacement\"\n";
        let config = McpConfig::from_toml(toml).unwrap();
        assert_eq!(config.mcp_servers.len(), 2);
        assert!(config.get_server("first").unwrap().disabled);
        assert_eq!(config.get_server("second").unwrap().command, "replacement");
    }

    #[test]
    fn nested_stdio_registry_preserves_launch_and_disabled_state() {
        let input = serde_json::json!({"mcpServers":{"local":{
            "disabled": true,
            "transport": {
                "type": "stdio",
                "command": "runner",
                "args": ["", "Montréal office"],
                "cwd": "workspace",
                "env": {"FASTMCP_PROTOCOL_POLICY": "modern-only"}
            }
        }}})
        .to_string();
        let toml = r#"
            [mcp_servers.local]
            disabled = true
            [mcp_servers.local.transport]
            type = "stdio"
            command = "runner"
            args = ["", "Montréal office"]
            cwd = "workspace"
            env = { FASTMCP_PROTOCOL_POLICY = "modern-only" }
        "#;
        for config in [
            McpConfig::from_json(&input).unwrap(),
            McpConfig::from_jsonc(&format!("// installed server\n{input}")).unwrap(),
            McpConfig::from_toml(toml).unwrap(),
        ] {
            assert!(config.enabled_servers().is_empty());
            let exported = config.to_json().unwrap();
            let document: serde_json::Value = serde_json::from_str(&exported).unwrap();
            assert!(document["mcpServers"]["local"].get("transport").is_none());
            assert_eq!(document["mcpServers"]["local"]["command"], "runner");
            let reloaded = McpConfig::from_json(&exported).unwrap();
            for source in [&config, &reloaded] {
                let server = source.get_server("local").unwrap();
                assert!(server.disabled);
                assert!(server.has_stdio_transport());
                assert!(server.http_endpoint_config().is_none());
                assert_eq!(server.command, "runner");
                assert_eq!(server.args, ["", "Montréal office"]);
                assert_eq!(server.cwd.as_deref(), Some("workspace"));
                assert_eq!(server.env.len(), 1);
                assert_eq!(server.env["FASTMCP_PROTOCOL_POLICY"], "modern-only");
            }
        }
    }

    #[test]
    fn nested_stdio_registry_refuses_mixed_or_unsupported_launch_controls() {
        use serde_json::{Value, json};

        let transport = json!({"type":"stdio", "command":"runner"});
        let entry = json!({"transport":transport});
        let server = serde_json::from_value::<ServerConfig>(entry.clone()).unwrap();
        assert_eq!(server.command, "runner");
        assert!(!server.disabled);
        assert!(server.args.is_empty() && server.env.is_empty() && server.cwd.is_none());
        let vscode = json!({"servers":{"local":entry}});
        assert!(McpConfig::from_json(&vscode.to_string()).is_err());
        let reject = |bad: Value| {
            assert!(serde_json::from_value::<ServerConfig>(bad.clone()).is_err());
            let source = json!({"mcpServers":{"local":bad}}).to_string();
            let error = McpConfig::from_json(&source).unwrap_err();
            assert!(matches!(error, ConfigError::ParseError(_)));
            assert!(!error.to_string().contains("private-canary"));
        };
        for (field, value) in [
            ("command", json!("runner")),
            ("type", json!("stdio")),
            ("args", json!([])),
            ("env", json!({})),
            ("cwd", Value::Null),
            ("url", json!("https://example.invalid")),
            ("http", Value::Null),
            ("disabled", Value::Null),
            ("autoApprove", json!(["private-canary"])),
        ] {
            let mut bad = entry.clone();
            bad[field] = value;
            reject(bad);
        }
        for (field, value) in [
            ("type", json!("sse")),
            ("command", json!(" ")),
            ("args", Value::Null),
            ("args", json!(["private-canary\0"])),
            ("cwd", Value::Null),
            ("cwd", json!("")),
            ("env", json!({"a=b":"private-canary"})),
            ("env", json!({"KEY":"private-canary\0"})),
            ("env", Value::Null),
            ("disabled", json!(false)),
            ("headers", json!({"X-Test":"private-canary"})),
        ] {
            let mut bad = entry.clone();
            bad["transport"][field] = value;
            reject(bad);
        }
        for invalid in [
            Value::Null,
            json!(["stdio", "runner"]),
            json!({"type":"stdio"}),
            json!({"command":"runner"}),
            json!({"type":"streamableHttp","url":"https://example.invalid"}),
        ] {
            reject(json!({"transport":invalid}));
        }
    }

    #[test]
    fn nested_stdio_duplicate_fields_are_rejected_before_normalization() {
        let single = r#"{"transport":{"type":"stdio","c\u006fmmand":"x","env":{"\u004b":"a"}}}"#;
        let server = serde_json::from_str::<ServerConfig>(single).unwrap();
        assert_eq!(server.command, "x");
        assert_eq!(server.env["K"], "a");
        for entry in [
            r#"{"transport":{"type":"stdio","command":"x","c\u006fmmand":"y"}}"#,
            r#"{"transport":{"type":"stdio","command":"x","env":{"K":"a","\u004b":"b"}}}"#,
            concat!(
                r#"{"transport":{"type":"stdio","command":"x"},"#,
                r#""transport":{"type":"stdio","command":"y"}}"#
            ),
        ] {
            // These are valid JSON objects. A lossy map conversion would
            // hide the conflict and leave an otherwise valid server.
            let normalized: serde_json::Value = serde_json::from_str(entry).unwrap();
            assert!(serde_json::from_value::<ServerConfig>(normalized).is_ok());
            assert!(serde_json::from_str::<ServerConfig>(entry).is_err());
            let input = format!(r#"{{"mcpServers":{{"local":{entry}}}}}"#);
            assert!(McpConfig::from_json(&input).is_err());
            assert!(McpConfig::from_jsonc(&input).is_err());
        }
    }

    #[test]
    fn native_server_controls_cannot_be_silently_discarded() {
        let baseline = r#"{"mcpServers":{"local":{"command":"server"}}}"#;
        assert!(McpConfig::from_json(baseline).is_ok());
        assert!(McpConfig::from_jsonc(baseline).is_ok());

        for (field, value) in [
            ("type", r#""http""#),
            ("url", r#""https://example.test/mcp""#),
            ("headers", r#"{"Authorization":"Bearer secret"}"#),
            ("envFile", r#""/run/secrets/mcp.env""#),
            ("sandbox", r#"{"enabled":true}"#),
            ("dev", r#"{"watch":"**/*.rs"}"#),
        ] {
            let changed =
                format!(r#"{{"mcpServers":{{"local":{{"command":"server","{field}":{value}}}}}}}"#);
            assert!(
                McpConfig::from_json(&changed).is_err(),
                "native server control {field} must not be discarded"
            );
            assert!(
                McpConfig::from_jsonc(&changed).is_err(),
                "JSONC native server control {field} must not be discarded"
            );
        }

        for field in ["url", "headers", "envFile", "sandbox"] {
            let toml =
                format!("[mcp_servers.local]\ncommand = \"server\"\n{field} = \"unsupported\"\n");
            assert!(
                McpConfig::from_toml(&toml).is_err(),
                "TOML native server control {field} must not be discarded"
            );
        }
    }

    #[test]
    fn native_server_supported_fields_keep_their_existing_semantics() {
        let json = r#"{"mcpServers":{"local":{
            "command":"server",
            "args":["--literal"],
            "env":{"EXAMPLE":"value"},
            "cwd":"/workspace",
            "disabled":true
        }}}"#;
        let config = McpConfig::from_json(json).unwrap();
        let local = config.get_server("local").unwrap();
        assert_eq!(local.command, "server");
        assert_eq!(local.args, ["--literal"]);
        assert_eq!(local.env.get("EXAMPLE").map(String::as_str), Some("value"));
        assert_eq!(local.cwd.as_deref(), Some("/workspace"));
        assert!(local.disabled);
    }

    #[test]
    fn literal_http_registry_entries_round_trip_without_a_stdio_command() {
        let url = "https://example.test/mcp/v1%2Fitems?tenant=one&selection=%2f+two&empty=";
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            for disabled in [false, true] {
                let source = serde_json::json!({
                    (registry): {
                        "remote": {"type": "http", "url": url, "disabled": disabled}
                    }
                })
                .to_string();
                for config in [
                    McpConfig::from_json(&source).unwrap(),
                    McpConfig::from_jsonc(&source).unwrap(),
                ] {
                    let server = config.get_server("remote").unwrap();
                    assert!(!server.stdio_configured);
                    assert!(server.command.is_empty());
                    assert_eq!(server.disabled, disabled);
                    let http = server.http_endpoint_config().unwrap();
                    assert_eq!(http.policy(), super::super::ProtocolPolicy::ModernOnly);
                    assert_eq!(http.modern_post.as_ref().unwrap().as_str(), url);
                    assert!(http.legacy_sse.is_none());
                    assert!(http.legacy_message_post.is_none());
                    assert_eq!(config.enabled_servers().is_empty(), disabled);
                    let key = http.endpoint_bundle().key();

                    let json = config.to_json().unwrap();
                    let encoded: serde_json::Value = serde_json::from_str(&json).unwrap();
                    assert!(encoded["mcpServers"]["remote"].get("command").is_none());
                    assert!(encoded["mcpServers"]["remote"].get("args").is_none());
                    assert!(encoded["mcpServers"]["remote"].get("env").is_none());
                    for restored in [
                        McpConfig::from_json(&json).unwrap(),
                        McpConfig::from_toml(&config.to_toml().unwrap()).unwrap(),
                    ] {
                        let remote = restored.get_server("remote").unwrap();
                        assert!(!remote.stdio_configured);
                        assert_eq!(remote.disabled, disabled);
                        assert_eq!(
                            remote
                                .http_endpoint_config()
                                .unwrap()
                                .endpoint_bundle()
                                .key(),
                            key
                        );
                    }
                    let direct: ServerConfig =
                        serde_json::from_value(encoded["mcpServers"]["remote"].clone()).unwrap();
                    assert!(!direct.stdio_configured);
                    assert_eq!(
                        direct
                            .http_endpoint_config()
                            .unwrap()
                            .endpoint_bundle()
                            .key(),
                        key
                    );
                }
            }
        }
        let toml = "[mcp_servers.remote]\ntype = \"http\"\nurl = \"https://example.test/mcp?tenant=one\"\n";
        let config = McpConfig::from_toml(toml).unwrap();
        assert!(!config.get_server("remote").unwrap().stdio_configured);
    }

    #[test]
    fn literal_http_registry_partitions_include_the_complete_endpoint() {
        let endpoint = |url: &str| HttpEndpointConfig::from_literal_url(url.to_owned()).unwrap();
        let first = endpoint("https://example.test/mcp?tenant=one");
        let equivalent = endpoint("https://EXAMPLE.test:443/mcp?tenant=one");
        assert_eq!(
            first.endpoint_bundle().key(),
            equivalent.endpoint_bundle().key()
        );
        for changed in [
            "https://example.test/other?tenant=one",
            "https://example.test/mcp?tenant=two",
            "https://example.test/mcp?",
            "https://example.test/mcp",
        ] {
            let changed = endpoint(changed);
            assert_ne!(
                first.endpoint_bundle().key(),
                changed.endpoint_bundle().key()
            );
            assert_ne!(first.security_partition, changed.security_partition);
            assert_ne!(first.credential_partition, changed.credential_partition);
        }
        assert_ne!(
            endpoint("https://example.test/mcp?")
                .endpoint_bundle()
                .key(),
            endpoint("https://example.test/mcp").endpoint_bundle().key()
        );
        assert!(!first.security_partition.contains("tenant"));
        assert!(!format!("{first:?}").contains("tenant"));
    }

    #[test]
    fn literal_http_registry_rejects_conflicting_or_unimplemented_controls() {
        for registry in ["mcpServers", "mcp_servers", "servers"] {
            for (field, value) in [
                ("command", serde_json::json!("server")),
                ("command", serde_json::json!("")),
                ("command", serde_json::Value::Null),
                ("args", serde_json::json!([])),
                ("env", serde_json::json!({})),
                ("cwd", serde_json::Value::Null),
                ("http", serde_json::Value::Null),
                ("headers", serde_json::json!({})),
                (
                    "headers",
                    serde_json::json!({"Authorization": "Bearer secret-control"}),
                ),
                ("auth", serde_json::json!({"token": "secret-control"})),
                ("envFile", serde_json::json!("/run/secrets/mcp.env")),
                ("sandbox", serde_json::json!({"enabled": true})),
                ("dev", serde_json::json!({"watch": "**/*.rs"})),
            ] {
                let mut server =
                    serde_json::json!({"type":"http", "url":"https://example.test/mcp"});
                server[field] = value;
                let source = serde_json::json!({(registry): {"remote": server}}).to_string();
                for error in [
                    McpConfig::from_json(&source).unwrap_err(),
                    McpConfig::from_jsonc(&source).unwrap_err(),
                ] {
                    assert!(
                        matches!(error, ConfigError::ParseError(_)),
                        "{registry}: {field}"
                    );
                    assert!(!format!("{error:?}").contains("secret-control"));
                }
            }
            for server in [
                serde_json::json!({"url":"https://example.test/mcp"}),
                serde_json::json!({"type":"stdio", "url":"https://example.test/mcp"}),
                serde_json::json!({"type":"sse", "url":"https://example.test/mcp"}),
                serde_json::json!({"type":"http"}),
                serde_json::json!({"type":"http", "url":null}),
            ] {
                let source = serde_json::json!({(registry): {"remote": server}}).to_string();
                assert!(McpConfig::from_json(&source).is_err());
            }
        }
    }

    #[test]
    fn literal_http_registry_rejects_credential_syntax_fragments_and_variables() {
        for url in [
            "https://user:secret-url@example.test/mcp",
            "https://@example.test/mcp",
            "https://example.test/mcp#fragment",
            "https://example.test/mcp#",
            concat!("https://", "$", "{input:host}/mcp"),
            concat!("https://example.test/mcp?token=", "$", "{env:TOKEN}"),
            " https://example.test/mcp",
            "https://example.test/mcp\n",
            "https://example.test/mcp\0",
            "https://example.test/has space",
            "https:\\example.test\\mcp",
            "https:example.test/mcp",
            "https://example.test/mcp?bad=%zz",
            "wss://example.test/mcp",
            "/relative/mcp",
        ] {
            for registry in ["mcpServers", "servers"] {
                let source = serde_json::json!({
                    (registry): {"remote": {"type":"http", "url":url}}
                })
                .to_string();
                let error = McpConfig::from_json(&source).unwrap_err();
                assert!(matches!(error, ConfigError::ParseError(_)), "{url}");
                assert!(!format!("{error:?}").contains("secret-url"));
            }
        }
    }

    #[test]
    fn literal_http_registry_duplicate_fields_cannot_replace_transport_policy() {
        for fields in [
            r#""type":"http","type":"http","url":"https://example.test/mcp""#,
            r#""type":null,"type":"http","url":"https://example.test/mcp""#,
            r#""type":"http","url":"https://example.test/first","url":"https://example.test/second""#,
            r#""type":"http","url":null,"url":"https://example.test/mcp""#,
            r#""type":"http","url":"https://example.test/first","u\u0072l":"https://example.test/second""#,
            r#""type":"http","url":"https://example.test/mcp","disabled":true,"disabled":false"#,
            r#""command":"server","cwd":null,"cwd":"/other""#,
            r#""command":"server","http":null,"http":null"#,
        ] {
            for registry in ["mcpServers", "mcp_servers", "servers"] {
                let source = format!(r#"{{"{registry}":{{"remote":{{{fields}}}}}}}"#);
                assert!(
                    McpConfig::from_json(&source).is_err(),
                    "{registry}: {fields}"
                );
                assert!(McpConfig::from_jsonc(&source).is_err());
            }
        }
    }

    #[test]
    fn duplicate_top_level_controls_cannot_hide_unsupported_values() {
        for controls in [
            r#""inputs":[{"id":"ask","type":"promptString"}],"inputs":[]"#,
            r#""inputs":false,"inputs":[]"#,
            r#""inputs":[],"in\u0070uts":[]"#,
            r#""$schema":false,"$schema":"schema.json""#,
            r#""$schema":"first.json","$schema":"second.json""#,
        ] {
            let json = format!(r#"{{"servers":{{"local":{{"command":"server"}}}},{controls}}}"#);
            let error = serde_json::from_str::<McpConfig>(&json).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("duplicate top-level configuration field")
            );
            assert!(McpConfig::from_json(&json).is_err());
            assert!(McpConfig::from_jsonc(&json).is_err());
        }
        let valid_jsonc = r#"{/*config*/"servers":{"local":{"command":"server",},},"inputs":[],}"#;
        let invalid_jsonc = r#"{/*config*/"servers":{"local":{"command":"server",},},"inputs":[{"id":"ask"}],"inputs":[],}"#;
        assert!(McpConfig::from_jsonc(valid_jsonc).is_ok());
        assert!(McpConfig::from_jsonc(invalid_jsonc).is_err());
    }

    #[test]
    fn unique_top_level_controls_keep_their_existing_validation() {
        let valid =
            r#"{"servers":{"local":{"command":"server"}},"inputs":[],"$schema":"schema.json"}"#;
        let config = McpConfig::from_json(valid).unwrap();
        assert_eq!(config.get_server("local").unwrap().command, "server");
        assert!(McpConfig::from_jsonc(valid).is_ok());
        for control in [
            r#""inputs":[{"id":"ask","type":"promptString"}]"#,
            r#""inputs":false"#,
            r#""$schema":false"#,
            r#""sandbox":true"#,
        ] {
            let json = format!(r#"{{"servers":{{"local":{{"command":"server"}}}},{control}}}"#);
            assert!(McpConfig::from_json(&json).is_err());
            assert!(McpConfig::from_jsonc(&json).is_err());
        }
    }
}
