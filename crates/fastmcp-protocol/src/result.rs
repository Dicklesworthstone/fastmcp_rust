//! Bounded, lossless MCP result envelopes.
//!
//! This module deliberately keeps result decoding separate from the legacy MCP
//! message structs.  It admits one JSON object, preserves open members in their
//! received order, and does not activate an unrecognised discriminator.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use fastmcp_core::crypto::{Sha256Digest, sha256_bounded};

use crate::common_types::{Implementation, JsonInteger, OpenMetadata};
use crate::jsonrpc::{RawJsonAdmissionError, admit_raw_jsonrpc_document};
use crate::protocol_policy::ProtocolEra;

/// Maximum encoded bytes accepted by the result codec (LIMIT-01 guarded
/// default for complete result content, excluding the JSON-RPC envelope).
pub const MAX_RESULT_ENCODED_BYTES: usize = 6 * 1024 * 1024;
/// Maximum nesting depth accepted by the result codec.
pub const MAX_RESULT_DEPTH: usize = 64;
/// Maximum members/elements accepted by one JSON object or array.
pub const MAX_RESULT_CONTAINER_MEMBERS: usize = 1_024;
/// Maximum decoded bytes in one JSON string value. This admits one LIMIT-01
/// decoded binary content block (3 MiB) as Base64, `4 * ceil(3 MiB / 3)`
/// bytes. Text blocks share the bound.
pub const MAX_RESULT_STRING_BYTES: usize = 4 * 1024 * 1024;
/// Maximum decoded bytes in one JSON object key. No LIMIT-01 row asks for a
/// larger key, so keys keep the narrow bound.
pub const MAX_RESULT_KEY_BYTES: usize = 64 * 1024;
/// Maximum source bytes in one JSON number lexeme.
pub const MAX_RESULT_NUMBER_BYTES: usize = 1_024;

/// A recursively bounded JSON value which preserves each number's source
/// lexeme. This is the result codec's exact-value boundary; it never uses an
/// `f64` or a fixed-width integer for an admitted JSON number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExactJsonValue {
    /// JSON `null`.
    Null,
    /// A JSON boolean.
    Bool(bool),
    /// A decoded JSON string.
    String(String),
    /// The exact source lexeme of a syntactically valid JSON number.
    Number(String),
    /// An ordered JSON array.
    Array(Vec<ExactJsonValue>),
    /// An ordered JSON object with duplicate names rejected at admission.
    Object(ExactJsonObject),
}

/// One JSON object member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactJsonMember {
    /// Member name as decoded from JSON.
    pub name: String,
    /// Member value.
    pub value: ExactJsonValue,
}

/// An ordered JSON object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExactJsonObject {
    members: Vec<ExactJsonMember>,
}

impl ExactJsonObject {
    /// Returns the object's members in their admitted order.
    #[must_use]
    pub fn members(&self) -> &[ExactJsonMember] {
        &self.members
    }

    /// Finds one member by its exact decoded name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ExactJsonValue> {
        self.members
            .iter()
            .find(|member| member.name == name)
            .map(|member| &member.value)
    }

    /// Updates a selected typed member without rebuilding unrelated exact
    /// values through a lossy JSON representation.
    pub(crate) fn get_mut(&mut self, name: &str) -> Option<&mut ExactJsonValue> {
        self.members
            .iter_mut()
            .find(|member| member.name == name)
            .map(|member| &mut member.value)
    }

    /// Adds a newly admitted optional trace carrier without rebuilding any
    /// existing exact sibling. Callers have already checked carrier capacity.
    pub(crate) fn insert_trace_metadata(&mut self, metadata: Self) {
        if self.get("_meta").is_none() {
            self.members.push(ExactJsonMember {
                name: "_meta".to_owned(),
                value: ExactJsonValue::Object(metadata),
            });
        }
    }

    pub(crate) fn remove_empty_trace_metadata(&mut self) {
        if matches!(self.get("_meta"), Some(ExactJsonValue::Object(metadata)) if metadata.members.is_empty())
        {
            self.take("_meta");
        }
    }

    fn take(&mut self, name: &str) -> Option<ExactJsonValue> {
        self.members
            .iter()
            .position(|member| member.name == name)
            .map(|index| self.members.remove(index).value)
    }
}

/// An error raised while admitting or decoding a result envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultDecodeError {
    kind: ResultDecodeErrorKind,
    path: String,
    raw_envelope: Option<RawResultEnvelope>,
}

/// Stable result-decoding failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultDecodeErrorKind {
    /// The input did not contain exactly one complete JSON value.
    InvalidJson,
    /// A configured result bound was exceeded.
    BoundExceeded,
    /// An object contained the same member name more than once.
    DuplicateMember,
    /// The result envelope was not a JSON object.
    ExpectedObject,
    /// A selected, known field has the wrong JSON kind.
    InvalidKnownMember,
    /// `resultType` was explicit `null` or another non-string value.
    InvalidDiscriminator,
    /// A modern result omitted its required `resultType` discriminator.
    MissingDiscriminator,
    /// `input_required` had neither `inputRequests` nor `requestState`.
    MissingInputRequest,
    /// A deferred extension was rejected by the supplied discriminator policy.
    RejectedExtension,
    /// A local custom-extra request collided with a known member name.
    KnownMemberCollision,
    /// A typed complete decoder was given a non-complete core result.
    UnexpectedResultType,
}

impl ResultDecodeError {
    fn new(kind: ResultDecodeErrorKind, path: impl Into<String>) -> Self {
        Self {
            kind,
            path: path.into(),
            raw_envelope: None,
        }
    }

    fn rejected_extension(raw_envelope: RawResultEnvelope) -> Self {
        Self {
            kind: ResultDecodeErrorKind::RejectedExtension,
            path: "$.resultType".to_owned(),
            raw_envelope: Some(raw_envelope),
        }
    }

    /// Returns the stable category of this error.
    #[must_use]
    pub const fn kind(&self) -> ResultDecodeErrorKind {
        self.kind
    }

    /// Returns the bounded logical path at which admission failed.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Constructs a precise selected-known-member failure for a typed decoder.
    #[must_use]
    pub fn invalid_known_member(path: impl Into<String>) -> Self {
        Self::new(ResultDecodeErrorKind::InvalidKnownMember, path)
    }

    /// Returns the bounded raw envelope retained when a discriminator policy
    /// rejected an otherwise structurally admitted extension result.
    #[must_use]
    pub fn raw_envelope(&self) -> Option<&RawResultEnvelope> {
        self.raw_envelope.as_ref()
    }
}

impl fmt::Display for ResultDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "result decode error {:?} at {}",
            self.kind, self.path
        )
    }
}

impl std::error::Error for ResultDecodeError {}

/// Parses one bounded exact JSON value.
pub fn parse_exact_json(input: &str) -> Result<ExactJsonValue, ResultDecodeError> {
    if input.len() > MAX_RESULT_ENCODED_BYTES {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::BoundExceeded,
            "$",
        ));
    }
    let mut parser = ExactJsonParser::new(input);
    parser.skip_whitespace();
    let value = parser.value(0, "$")?;
    parser.skip_whitespace();
    if parser.offset != input.len() {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::InvalidJson,
            "$",
        ));
    }
    Ok(value)
}

/// Converts an ordinary serde value into the result algebra's bounded exact
/// representation before it is attached to a locally authored result.
pub fn exact_json_from_serde(
    value: &serde_json::Value,
) -> Result<ExactJsonValue, ResultDecodeError> {
    let exact = exact_json_from_serde_unchecked(value);
    let _ = exact_json_value_len(&exact, 0)?;
    Ok(exact)
}

fn exact_json_from_serde_unchecked(value: &serde_json::Value) -> ExactJsonValue {
    match value {
        serde_json::Value::Null => ExactJsonValue::Null,
        serde_json::Value::Bool(value) => ExactJsonValue::Bool(*value),
        serde_json::Value::String(value) => ExactJsonValue::String(value.clone()),
        serde_json::Value::Number(value) => ExactJsonValue::Number(value.to_string()),
        serde_json::Value::Array(values) => {
            ExactJsonValue::Array(values.iter().map(exact_json_from_serde_unchecked).collect())
        }
        serde_json::Value::Object(values) => ExactJsonValue::Object(ExactJsonObject {
            members: values
                .iter()
                .map(|(name, value)| ExactJsonMember {
                    name: name.clone(),
                    value: exact_json_from_serde_unchecked(value),
                })
                .collect(),
        }),
    }
}

/// Converts one exact result value into a serde value for a selected typed
/// method payload. Open result siblings remain exact and are never converted
/// unless that payload explicitly owns their member name.
pub fn exact_json_to_serde(value: &ExactJsonValue) -> Result<serde_json::Value, ResultDecodeError> {
    match value {
        ExactJsonValue::Null => Ok(serde_json::Value::Null),
        ExactJsonValue::Bool(value) => Ok(serde_json::Value::Bool(*value)),
        ExactJsonValue::String(value) => Ok(serde_json::Value::String(value.clone())),
        ExactJsonValue::Number(value) => serde_json::from_str(value)
            .map_err(|_| ResultDecodeError::new(ResultDecodeErrorKind::InvalidJson, "$")),
        ExactJsonValue::Array(values) => values
            .iter()
            .map(exact_json_to_serde)
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
        ExactJsonValue::Object(object) => object
            .members()
            .iter()
            .map(|member| Ok((member.name.clone(), exact_json_to_serde(&member.value)?)))
            .collect::<Result<serde_json::Map<_, _>, ResultDecodeError>>()
            .map(serde_json::Value::Object),
    }
}

/// Parses one bounded, duplicate-free exact final-result object.
///
/// Method-specific direct decoders use this same admission boundary before
/// validating their typed fields, so their public replay paths retain the
/// source object rather than reserializing it through `serde_json::Value`.
pub(crate) fn parse_exact_result_object(input: &str) -> Result<ExactJsonObject, ResultDecodeError> {
    admit_raw_jsonrpc_document(input.as_bytes(), MAX_RESULT_ENCODED_BYTES)
        .map_err(result_raw_admission_error)?;
    let ExactJsonValue::Object(object) = parse_exact_json(input)? else {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::ExpectedObject,
            "$",
        ));
    };
    Ok(object)
}

fn result_raw_admission_error(error: RawJsonAdmissionError) -> ResultDecodeError {
    let kind = match error {
        RawJsonAdmissionError::DuplicateObjectMember => ResultDecodeErrorKind::DuplicateMember,
        RawJsonAdmissionError::DocumentTooLarge
        | RawJsonAdmissionError::NestingTooDeep
        | RawJsonAdmissionError::TooManyContainerEntries
        | RawJsonAdmissionError::NumberTooLong
        | RawJsonAdmissionError::TooManyNumberBytes
        | RawJsonAdmissionError::ExponentTooLarge
        | RawJsonAdmissionError::TooManyDecodedStringBytes => ResultDecodeErrorKind::BoundExceeded,
        RawJsonAdmissionError::InvalidUtf8
        | RawJsonAdmissionError::ByteOrderMark
        | RawJsonAdmissionError::InvalidSyntax
        | RawJsonAdmissionError::ReservedObjectMember
        | RawJsonAdmissionError::TopLevelBatch
        | RawJsonAdmissionError::TopLevelNotObject => ResultDecodeErrorKind::InvalidJson,
    };
    ResultDecodeError::new(kind, "$")
}

/// Result metadata common to complete and input-required results.
#[derive(Debug, Clone)]
pub struct ResultMeta {
    /// Compatibility view of a locally authored server identity.
    ///
    /// Final encoding moves this identity into
    /// `_meta.io.modelcontextprotocol/serverInfo`; it is never emitted as a
    /// top-level result member.
    pub server_info: Option<Implementation>,
    meta: Option<OpenMetadata>,
    exact_meta: Option<ExactJsonObject>,
}

impl ResultMeta {
    pub(crate) fn has_metadata_carrier(&self) -> bool {
        self.meta.is_some() || self.exact_meta.is_some() || self.server_info.is_some()
    }

    pub(crate) fn discard_empty_trace_carrier(&mut self) {
        if self.server_info.is_none()
            && self
                .meta
                .as_ref()
                .is_none_or(|meta| meta.entries().is_empty())
            && self
                .exact_meta
                .as_ref()
                .is_none_or(|meta| meta.members.is_empty())
        {
            self.meta = None;
            self.exact_meta = None;
        }
    }
    /// Creates empty metadata for a locally authored result.
    ///
    /// This preserves the absence of the optional `_meta` member on the wire.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            server_info: None,
            meta: None,
            exact_meta: None,
        }
    }

    /// Creates metadata for a locally constructed successful result.
    #[must_use]
    pub fn server_generated(server_info: Implementation) -> Self {
        let value = serde_json::to_value(server_info)
            .expect("final implementation identity always serializes");
        let metadata = OpenMetadata::try_from_entries([(
            "io.modelcontextprotocol/serverInfo".to_owned(),
            value,
        )])
        .expect("final implementation identity is valid result metadata");
        Self {
            server_info: None,
            meta: None,
            exact_meta: None,
        }
        .with_metadata(metadata)
    }

    /// Attaches final common metadata without synthesizing it when absent.
    ///
    /// Preserves a server-generated `io.modelcontextprotocol/serverInfo` entry
    /// already present on `self` when `metadata` does not explicitly supply one.
    #[must_use]
    pub fn with_metadata(mut self, metadata: OpenMetadata) -> Self {
        let mut entries = metadata.entries().clone();
        if !entries.contains_key("io.modelcontextprotocol/serverInfo")
            && let Some(server_info) = self
                .meta
                .as_ref()
                .and_then(|existing| existing.entries().get("io.modelcontextprotocol/serverInfo"))
        {
            entries.insert(
                "io.modelcontextprotocol/serverInfo".to_owned(),
                server_info.clone(),
            );
        }
        let merged = OpenMetadata::try_from_entries(entries).unwrap_or(metadata);
        let object = merged.entries().clone().into_iter().collect();
        let exact = exact_json_from_serde_unchecked(&serde_json::Value::Object(object));
        let ExactJsonValue::Object(exact_meta) = exact else {
            unreachable!("metadata always encodes as an object");
        };
        self.meta = Some(merged);
        self.exact_meta = Some(exact_meta);
        self
    }

    /// Returns a view that behaves as an empty metadata object when `_meta` was
    /// absent, without causing serialization to synthesize `_meta`.
    #[must_use]
    pub fn metadata(&self) -> MetadataView<'_> {
        MetadataView {
            object: self.exact_meta.as_ref(),
        }
    }

    /// Returns syntactically admitted telemetry without granting forwarding
    /// authority. This never interprets application metadata as authentication.
    #[must_use]
    pub fn trace_context(&self) -> fastmcp_core::TraceContext {
        self.meta
            .as_ref()
            .map(OpenMetadata::trace_context)
            .unwrap_or_default()
    }

    /// Replaces only reserved trace fields with an explicitly evaluated hop.
    ///
    /// `None` strips all three fields. Unrelated exact member order, numeric
    /// spellings and payloads remain unchanged. Optional telemetry is dropped
    /// as one unit when it would exceed the metadata carrier's bounds; `false`
    /// reports that local capacity refusal without failing the result.
    pub fn apply_outbound_trace_context(
        &mut self,
        decision: Option<&fastmcp_core::OutboundTraceDecision>,
    ) -> bool {
        let present = self.meta.is_some() || self.exact_meta.is_some();
        let mut entries = self
            .meta
            .as_ref()
            .map(|meta| meta.entries().clone())
            .unwrap_or_default();
        let retained = apply_trace_metadata_entries(
            &mut entries,
            decision,
            usize::from(self.server_info.is_some()),
        );
        if present || !entries.is_empty() {
            self.meta = Some(
                OpenMetadata::try_from_notification_entries(entries.clone())
                    .expect("replacing bounded trace fields preserves admitted metadata"),
            );
            let exact = self.exact_meta.get_or_insert_with(ExactJsonObject::default);
            apply_exact_trace_metadata(exact, &entries);
        }
        if retained && decision.is_some_and(|decision| !decision.context().is_empty()) {
            let mut members = Vec::new();
            append_result_meta(&mut members, self);
            if members
                .iter()
                .find(|member| member.name == "_meta")
                .is_some_and(|member| {
                    exact_json_value_len(&member.value, 0).map_or(true, |bytes| {
                        bytes > fastmcp_core::limits::DEFAULT_METADATA_MAX_BYTES
                    })
                })
            {
                self.apply_outbound_trace_context(None);
                return false;
            }
        }
        retained
    }

    /// Decodes the final server identity from its reserved metadata location.
    pub fn final_server_info(&self) -> Result<Option<Implementation>, ResultDecodeError> {
        self.meta.as_ref().map_or(Ok(None), |metadata| {
            metadata.server_info().map_err(|_| {
                ResultDecodeError::new(ResultDecodeErrorKind::InvalidKnownMember, "$._meta")
            })
        })
    }
}

/// One carrier admission shared by exact ordinary/discovery result encoders.
/// Count independently stored reserved entries before adding optional fields.
pub(crate) fn apply_trace_metadata_entries(
    entries: &mut BTreeMap<String, Value>,
    decision: Option<&fastmcp_core::OutboundTraceDecision>,
    reserved_entries: usize,
) -> bool {
    for key in ["traceparent", "tracestate", "baggage"] {
        entries.remove(key);
    }
    let Some(decision) = decision else {
        return true;
    };
    let context = decision.context();
    let fields = [
        ("traceparent", context.traceparent()),
        ("tracestate", context.tracestate()),
        ("baggage", context.baggage()),
    ];
    let count = fields.iter().filter(|(_, value)| value.is_some()).count();
    if entries
        .len()
        .saturating_add(reserved_entries)
        .saturating_add(count)
        > crate::common_types::MAX_METADATA_ENTRIES
        || fields.iter().any(|(_, value)| {
            value.is_some_and(|value| {
                serde_json::to_vec(value).map_or(true, |value| {
                    value.len() > crate::common_types::MAX_METADATA_VALUE_BYTES
                })
            })
        })
    {
        return false;
    }
    for (name, value) in fields {
        if let Some(value) = value {
            entries.insert(name.to_owned(), Value::String(value.to_owned()));
        }
    }
    if serde_json::to_writer(
        &mut TraceMetadataByteBudget(fastmcp_core::limits::DEFAULT_METADATA_MAX_BYTES),
        &entries,
    )
    .is_err()
    {
        for name in ["traceparent", "tracestate", "baggage"] {
            entries.remove(name);
        }
        return false;
    }
    true
}

struct TraceMetadataByteBudget(usize);
impl std::io::Write for TraceMetadataByteBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("trace metadata capacity exceeded"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn trace_metadata_within_budget(metadata: &impl Serialize) -> bool {
    serde_json::to_writer(
        &mut TraceMetadataByteBudget(fastmcp_core::limits::DEFAULT_METADATA_MAX_BYTES),
        metadata,
    )
    .is_ok()
}

pub(crate) fn apply_exact_trace_metadata(
    exact: &mut ExactJsonObject,
    entries: &BTreeMap<String, Value>,
) {
    exact.members.retain(|member| {
        !matches!(
            member.name.as_str(),
            "traceparent" | "tracestate" | "baggage"
        )
    });
    for name in ["traceparent", "tracestate", "baggage"] {
        if let Some(Value::String(value)) = entries.get(name) {
            exact.members.push(ExactJsonMember {
                name: name.to_owned(),
                value: ExactJsonValue::String(value.clone()),
            });
        }
    }
}

#[cfg(feature = "tasks")]
pub(crate) fn apply_open_trace_metadata(
    metadata: &mut Option<OpenMetadata>,
    decision: Option<&fastmcp_core::OutboundTraceDecision>,
) -> bool {
    let present = metadata.is_some();
    let mut entries = metadata
        .as_ref()
        .map(|meta| meta.entries().clone())
        .unwrap_or_default();
    let retained = apply_trace_metadata_entries(&mut entries, decision, 0);
    if present || !entries.is_empty() {
        *metadata = Some(
            OpenMetadata::try_from_notification_entries(entries)
                .expect("replacing bounded trace fields preserves admitted metadata"),
        );
    }
    retained
}

/// Read-only view of optional result metadata.
#[derive(Debug, Clone, Copy)]
pub struct MetadataView<'a> {
    object: Option<&'a ExactJsonObject>,
}

impl MetadataView<'_> {
    /// Looks up one metadata member.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ExactJsonValue> {
        self.object.and_then(|object| object.get(name))
    }

    /// Returns whether `_meta` was absent or had no members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.object.is_none_or(|object| object.members().is_empty())
    }
}

/// Bounded, inert open members retained after known-field consumption.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnknownResultMembers {
    members: Vec<ExactJsonMember>,
}

impl UnknownResultMembers {
    /// Constructs locally authored extras while refusing collisions with the
    /// selected composition's common and method-specific member names.
    pub fn try_new(
        members: Vec<ExactJsonMember>,
        known_names: &[&str],
    ) -> Result<Self, ResultDecodeError> {
        if members.len() > MAX_RESULT_CONTAINER_MEMBERS {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::BoundExceeded,
                "$",
            ));
        }
        for (index, member) in members.iter().enumerate() {
            if COMMON_RESULT_MEMBER_NAMES.contains(&member.name.as_str())
                || known_names.contains(&member.name.as_str())
            {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::KnownMemberCollision,
                    member.name.clone(),
                ));
            }
            if members[..index]
                .iter()
                .any(|preceding| preceding.name == member.name)
            {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::DuplicateMember,
                    member.name.clone(),
                ));
            }
        }
        validate_local_result_members(&members)?;
        Ok(Self { members })
    }

    /// Returns the retained members in their admitted order.
    #[must_use]
    pub fn members(&self) -> &[ExactJsonMember] {
        &self.members
    }

    /// Returns the retained members for a selected typed composition.
    #[must_use]
    pub fn into_members(self) -> Vec<ExactJsonMember> {
        self.members
    }
}

const COMMON_RESULT_MEMBER_NAMES: [&str; 3] = ["resultType", "_meta", "serverInfo"];

/// Reserved `_meta` members introduced by the final protocol era.
///
/// Legacy envelopes may retain application-defined metadata, but cannot carry
/// any of these protocol-defined members without crossing protocol eras.
const FINAL_ONLY_METADATA_MEMBER_NAMES: [&str; 6] = [
    "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/clientInfo",
    "io.modelcontextprotocol/logLevel",
    "io.modelcontextprotocol/serverInfo",
    "io.modelcontextprotocol/subscriptionId",
];

/// Reserved final metadata members that do not belong on an ordinary result.
///
/// The protocol version and client facts select and constrain a request; a
/// peer response must not be allowed to echo or redefine them as open result
/// metadata. `logLevel` is likewise request-only, while `subscriptionId`
/// belongs to notification metadata except for the dedicated
/// `subscriptions/listen` terminal result.
const FINAL_ORDINARY_RESULT_FORBIDDEN_METADATA_MEMBER_NAMES: [&str; 5] = [
    "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/clientInfo",
    "io.modelcontextprotocol/logLevel",
    "io.modelcontextprotocol/subscriptionId",
];

/// The method-owned metadata shape selected for a final result.
///
/// Ordinary final results reject request and notification metadata. Only the
/// terminal `subscriptions/listen` result has the schema-defined
/// `subscriptionId` exception.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FinalResultMetadataRole {
    /// Every ordinary final result, including `server/discover`.
    Ordinary,
    /// The terminal `subscriptions/listen` result.
    SubscriptionsListen,
}

/// Returns whether an otherwise legacy result envelope carries a reserved
/// final-era metadata member.
///
/// A legacy decoder must reject these rather than silently dropping them
/// through an open legacy result payload.
pub(crate) fn has_final_only_metadata(value: &Value) -> bool {
    value
        .as_object()
        .and_then(|object| object.get("_meta"))
        .and_then(Value::as_object)
        .is_some_and(|metadata| {
            FINAL_ONLY_METADATA_MEMBER_NAMES
                .iter()
                .any(|member| metadata.contains_key(*member))
        })
}

fn exact_result_carries_final_only_metadata(members: &ExactJsonObject) -> bool {
    matches!(
        members.get("_meta"),
        Some(ExactJsonValue::Object(metadata))
            if FINAL_ONLY_METADATA_MEMBER_NAMES
                .iter()
                .any(|member| metadata.get(member).is_some())
    )
}

fn exact_result_metadata_entries(
    metadata: &ExactJsonObject,
) -> Result<BTreeMap<String, Value>, ResultDecodeError> {
    let Value::Object(entries) = exact_json_to_serde(&ExactJsonValue::Object(metadata.clone()))?
    else {
        unreachable!("exact result metadata always converts to an object");
    };
    Ok(entries.into_iter().collect())
}

/// Validates the reserved members of final result metadata without assigning
/// behavior to schema-open names. Exact callers retain the original metadata
/// object separately, so this typed check never rewrites member order or
/// number lexemes.
pub(crate) fn validate_final_result_metadata_entries(
    entries: &BTreeMap<String, Value>,
    role: FinalResultMetadataRole,
) -> Result<(), ResultDecodeError> {
    if let Some(member) = FINAL_ORDINARY_RESULT_FORBIDDEN_METADATA_MEMBER_NAMES
        .iter()
        .copied()
        .find(|member| {
            entries.contains_key(*member)
                && (role == FinalResultMetadataRole::Ordinary
                    || *member != "io.modelcontextprotocol/subscriptionId")
        })
    {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::InvalidKnownMember,
            format!("$._meta.{member}"),
        ));
    }
    if let Some(server_info) = entries.get("io.modelcontextprotocol/serverInfo") {
        serde_json::from_value::<Implementation>(server_info.clone()).map_err(|_| {
            ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidKnownMember,
                "$._meta.io.modelcontextprotocol/serverInfo",
            )
        })?;
    }
    Ok(())
}

fn validate_local_result_members(members: &[ExactJsonMember]) -> Result<(), ResultDecodeError> {
    let encoded_bytes = exact_json_members_len(members, 0)?;
    if encoded_bytes > MAX_RESULT_ENCODED_BYTES {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::BoundExceeded,
            "$",
        ));
    }
    Ok(())
}

fn exact_json_members_len(
    members: &[ExactJsonMember],
    depth: usize,
) -> Result<usize, ResultDecodeError> {
    if depth > MAX_RESULT_DEPTH || members.len() > MAX_RESULT_CONTAINER_MEMBERS {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::BoundExceeded,
            "$",
        ));
    }
    let mut encoded_bytes = 2_usize;
    for (index, member) in members.iter().enumerate() {
        if member.name.len() > MAX_RESULT_KEY_BYTES {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::BoundExceeded,
                "$.<extra-name>",
            ));
        }
        if members[..index]
            .iter()
            .any(|preceding| preceding.name == member.name)
        {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::DuplicateMember,
                member.name.clone(),
            ));
        }
        let value_bytes = exact_json_value_len(&member.value, depth + 1)?;
        let member_bytes = encoded_json_string_len(&member.name)?
            .checked_add(1)
            .and_then(|size| size.checked_add(value_bytes))
            .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::BoundExceeded, "$"))?;
        encoded_bytes = encoded_bytes
            .checked_add(usize::from(index != 0))
            .and_then(|size| size.checked_add(member_bytes))
            .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::BoundExceeded, "$"))?;
        if encoded_bytes > MAX_RESULT_ENCODED_BYTES {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::BoundExceeded,
                "$",
            ));
        }
    }
    Ok(encoded_bytes)
}

fn exact_json_value_len(value: &ExactJsonValue, depth: usize) -> Result<usize, ResultDecodeError> {
    if depth > MAX_RESULT_DEPTH {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::BoundExceeded,
            "$",
        ));
    }
    match value {
        ExactJsonValue::Null => Ok(4),
        ExactJsonValue::Bool(true) => Ok(4),
        ExactJsonValue::Bool(false) => Ok(5),
        ExactJsonValue::String(value) => {
            if value.len() > MAX_RESULT_STRING_BYTES {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    "$",
                ));
            }
            encoded_json_string_len(value)
        }
        ExactJsonValue::Number(value) => {
            if value.len() > MAX_RESULT_NUMBER_BYTES {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    "$",
                ));
            }
            match parse_exact_json(value)? {
                ExactJsonValue::Number(parsed) if parsed == *value => Ok(value.len()),
                _ => Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    "$",
                )),
            }
        }
        ExactJsonValue::Array(values) => {
            if values.len() > MAX_RESULT_CONTAINER_MEMBERS {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    "$",
                ));
            }
            let mut encoded_bytes = 2_usize;
            for (index, value) in values.iter().enumerate() {
                let separator_bytes = usize::from(index != 0);
                let value_bytes = exact_json_value_len(value, depth + 1)?;
                encoded_bytes = encoded_bytes
                    .checked_add(separator_bytes)
                    .and_then(|size| size.checked_add(value_bytes))
                    .ok_or_else(|| {
                        ResultDecodeError::new(ResultDecodeErrorKind::BoundExceeded, "$")
                    })?;
                if encoded_bytes > MAX_RESULT_ENCODED_BYTES {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::BoundExceeded,
                        "$",
                    ));
                }
            }
            Ok(encoded_bytes)
        }
        ExactJsonValue::Object(object) => exact_json_members_len(&object.members, depth + 1),
    }
}

fn encoded_json_string_len(value: &str) -> Result<usize, ResultDecodeError> {
    // UTF-8 is copied unchanged except for JSON's ASCII escape bytes. Start
    // with the original byte length instead of decoding every scalar and
    // doing checked arithmetic for every ordinary byte of a large result.
    let mut encoded_bytes = value
        .len()
        .checked_add(2)
        .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::BoundExceeded, "$"))?;
    for byte in value
        .bytes()
        .filter(|byte| *byte < 0x20 || matches!(byte, b'"' | b'\\'))
    {
        let extra_bytes = match byte {
            b'"' | b'\\' | b'\x08' | b'\x0c' | b'\n' | b'\r' | b'\t' => 1,
            _ => 5,
        };
        encoded_bytes = encoded_bytes
            .checked_add(extra_bytes)
            .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::BoundExceeded, "$"))?;
    }
    Ok(encoded_bytes)
}

/// A typed core `complete` result with inert open siblings.
#[derive(Debug, Clone)]
pub struct CompleteResult<T> {
    /// Method-specific complete payload.
    pub payload: T,
    /// Common result metadata.
    pub meta: ResultMeta,
    /// Open siblings that did not belong to the selected complete composition.
    pub extras: UnknownResultMembers,
}

impl<T> CompleteResult<T> {
    /// Creates a strict complete result. Serialization always emits
    /// `resultType: "complete"`.
    #[must_use]
    pub fn new(payload: T, meta: ResultMeta) -> Self {
        Self {
            payload,
            meta,
            extras: UnknownResultMembers::default(),
        }
    }
}

/// Guarded access to one selected complete composition's declared members.
pub struct TypedCompleteMembers<'a> {
    members: &'a mut ExactJsonObject,
    declared_names: &'static [&'static str],
}

impl TypedCompleteMembers<'_> {
    /// Removes one declared method-specific member.
    ///
    /// An implementation cannot consume an undeclared open member; it remains
    /// inert and is preserved in `UnknownResultMembers` instead.
    pub fn take(&mut self, name: &str) -> Result<Option<ExactJsonValue>, ResultDecodeError> {
        if !self.declared_names.contains(&name) {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::KnownMemberCollision,
                format!("$.{name}"),
            ));
        }
        Ok(self.members.take(name))
    }
}

/// Method-specific decoder for a selected core `complete` result composition.
///
/// Implementations declare every method-specific name they own, consume those
/// names from the raw object, and reject an invalid value at that exact member.
/// The result codec verifies that no declared name remains before it retains
/// all other members as inert `UnknownResultMembers`.
pub trait CompleteResultPayload: Sized {
    /// All method-specific names owned by this selected complete composition.
    const KNOWN_MEMBER_NAMES: &'static [&'static str];

    /// Consumes and validates this composition's method-specific members.
    fn decode_known_members(
        members: &mut TypedCompleteMembers<'_>,
    ) -> Result<Self, ResultDecodeError>;
}

/// A typed core `input_required` result with inert open siblings.
#[derive(Debug, Clone)]
pub struct InputRequiredResult {
    /// Final input requests supplied by the server, when present.
    input_requests: Option<ExactJsonObject>,
    /// Opaque state supplied for the final retry, when present.
    request_state: Option<String>,
    /// Common result metadata.
    pub meta: ResultMeta,
    /// Open siblings, including standard names from another composition.
    pub extras: UnknownResultMembers,
}

impl InputRequiredResult {
    /// Creates an input-required result using final retry members only.
    pub fn new(
        input_requests: Option<ExactJsonObject>,
        request_state: Option<String>,
        meta: ResultMeta,
    ) -> Result<Self, ResultDecodeError> {
        if input_requests.is_none() && request_state.is_none() {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::MissingInputRequest,
                "$",
            ));
        }
        Ok(Self {
            input_requests,
            request_state,
            meta,
            extras: UnknownResultMembers::default(),
        })
    }

    /// Returns final input requests without converting their exact members.
    #[must_use]
    pub fn input_requests(&self) -> Option<&ExactJsonObject> {
        self.input_requests.as_ref()
    }

    /// Returns the opaque final retry state, if supplied.
    #[must_use]
    pub fn request_state(&self) -> Option<&str> {
        self.request_state.as_deref()
    }
}

/// A nonnegative final cache TTL that retains its exact JSON-integer spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheTtl(JsonInteger);

/// Failure while validating or converting a final cache TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTtlConversionError {
    /// The wire integer is mathematically negative.
    Negative,
    /// The wire integer is valid but exceeds the local `u64` runtime domain.
    RuntimeOutOfRange,
}

impl fmt::Display for CacheTtlConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Negative => "cache ttlMs must be a nonnegative JSON integer",
            Self::RuntimeOutOfRange => "cache ttlMs exceeds the local u64 runtime domain",
        })
    }
}

impl std::error::Error for CacheTtlConversionError {}

impl CacheTtl {
    /// Creates a nonnegative TTL in milliseconds.
    #[must_use]
    pub fn milliseconds(value: u64) -> Self {
        Self(JsonInteger::from(value))
    }

    /// Returns the exact nonnegative JSON-integer wire spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Converts this wire value into the bounded local millisecond domain.
    ///
    /// This is intentionally checked: the final schema has no maximum, while
    /// local duration APIs accept at most `u64` milliseconds.
    pub fn try_as_millis(&self) -> Result<u64, CacheTtlConversionError> {
        let (width, digits) = self.magnitude();
        if width > 20 {
            return Err(CacheTtlConversionError::RuntimeOutOfRange);
        }
        digits
            .bytes()
            .chain(std::iter::repeat(b'0'))
            .take(width)
            .try_fold(0_u64, |value, digit| {
                value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            })
            .ok_or(CacheTtlConversionError::RuntimeOutOfRange)
    }

    /// Selects the shorter lifetime without narrowing either wire integer to
    /// a machine duration. Equal values retain the original hint's spelling.
    #[must_use]
    pub fn capped_by<'a>(&'a self, ceiling: &'a Self) -> &'a Self {
        if self.magnitude() > ceiling.magnitude() {
            ceiling
        } else {
            self
        }
    }

    // Compare by integer width, then by significant digits with implicit
    // trailing zeros. Once trailing zeros are removed, ordinary lexicographic
    // prefix ordering gives the same result as zero-padding.
    fn magnitude(&self) -> (usize, String) {
        let lexeme = self.as_str().trim_start_matches('-');
        let (mantissa, exponent) = lexeme.split_once(['e', 'E']).unwrap_or((lexeme, "0"));
        let exponent: i32 = exponent.parse().expect("admitted bounded JSON exponent");
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = format!("{whole}{fraction}");
        let digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            return (0, String::new());
        }
        // A JsonInteger is bounded to 4096 bytes and |exponent| <= 10000.
        let width = i32::try_from(digits.len()).expect("bounded mantissa") + exponent
            - i32::try_from(fraction.len()).expect("bounded fraction");
        (
            usize::try_from(width).expect("nonzero integer has positive width"),
            digits.trim_end_matches('0').to_owned(),
        )
    }
}

impl TryFrom<JsonInteger> for CacheTtl {
    type Error = CacheTtlConversionError;

    fn try_from(value: JsonInteger) -> Result<Self, Self::Error> {
        if cache_ttl_is_negative(value.as_str()) {
            return Err(CacheTtlConversionError::Negative);
        }
        Ok(Self(value))
    }
}

impl Serialize for CacheTtl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CacheTtl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        JsonInteger::deserialize(deserializer)
            .and_then(|value| Self::try_from(value).map_err(serde::de::Error::custom))
    }
}

fn cache_ttl_is_negative(lexeme: &str) -> bool {
    let Some(absolute) = lexeme.strip_prefix('-') else {
        return false;
    };
    absolute
        .split(['e', 'E'])
        .next()
        .is_some_and(|mantissa| mantissa.bytes().any(|byte| matches!(byte, b'1'..=b'9')))
}

/// Why a peer's required cache TTL carried no usable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCacheTtlDeviation {
    /// The peer sent a mathematically negative JSON integer.
    Negative,
    /// The peer omitted the required member entirely.
    Missing,
}

/// A peer-supplied `ttlMs` on a result family that requires cache hints.
///
/// This is the tolerant *ingestion* type and has no server-side counterpart.
/// Safe modern constructors and every FastMCP server emission require a
/// nonnegative [`CacheTtl`]; that strictness is not relaxed here. What this
/// type adds is an explicit place to put two documented peer deviations —
/// the dated caching prose says a client SHOULD treat a received negative TTL
/// as zero and SHOULD assume zero when an older server omits the field, while
/// the generated schema requires a nonnegative value.
///
/// Both deviations land in [`Self::ImmediatelyStale`], carry a bounded
/// conformance diagnostic, and grant exactly zero freshness. Crucially there
/// is deliberately **no** conversion from `ImmediatelyStale` into a
/// [`CacheTtl`]: a tolerated deviation can never re-enter the system as a
/// valid server-constructible TTL, so it cannot cause cache reuse.
///
/// Fractional, nonnumeric, explicit-null and overflowing values are *not*
/// tolerated deviations — they remain protocol errors. This rule covers
/// final-core cache hints only; TASK-01 still rejects a missing required Task
/// TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCacheTtl {
    /// A conforming nonnegative peer TTL.
    Conforming(CacheTtl),
    /// A tolerated deviation with exactly zero freshness.
    ImmediatelyStale {
        /// Which documented deviation was tolerated.
        reason: PeerCacheTtlDeviation,
    },
}

impl PeerCacheTtl {
    /// Returns the usable TTL, and only when the peer actually conformed.
    ///
    /// This is the sole accessor that can yield a [`CacheTtl`]. A tolerated
    /// deviation returns `None` here by construction, which is what keeps it
    /// out of every server-constructible path.
    #[must_use]
    pub const fn conforming(&self) -> Option<&CacheTtl> {
        match self {
            Self::Conforming(ttl) => Some(ttl),
            Self::ImmediatelyStale { .. } => None,
        }
    }

    /// Returns the tolerated deviation, if this value is one.
    #[must_use]
    pub const fn deviation(&self) -> Option<PeerCacheTtlDeviation> {
        match self {
            Self::Conforming(_) => None,
            Self::ImmediatelyStale { reason } => Some(*reason),
        }
    }

    /// Returns the freshness this TTL grants, in milliseconds.
    ///
    /// A tolerated deviation grants exactly zero, so an entry admitted under
    /// one is already stale and can never be served from cache.
    pub fn freshness_millis(&self) -> Result<u64, CacheTtlConversionError> {
        match self {
            Self::Conforming(ttl) => ttl.try_as_millis(),
            Self::ImmediatelyStale { .. } => Ok(0),
        }
    }
}

/// Decodes one peer `ttlMs` for a result family that requires cache hints.
///
/// Pass the member as admitted, using `None` for an absent member and
/// `Some(&ExactJsonValue::Null)` for an explicit null — the two are different
/// facts on the wire and are answered differently here: absence is a tolerated
/// earlier-era deviation, explicit null is a protocol error.
pub fn decode_peer_cache_ttl(
    member: Option<&ExactJsonValue>,
) -> Result<(PeerCacheTtl, Option<ResultPeerDiagnostic>), ResultDecodeError> {
    let invalid = || ResultDecodeError::new(ResultDecodeErrorKind::InvalidKnownMember, "$.ttlMs");
    let Some(value) = member else {
        return Ok((
            PeerCacheTtl::ImmediatelyStale {
                reason: PeerCacheTtlDeviation::Missing,
            },
            Some(ResultPeerDiagnostic::PeerMissingCacheTtl),
        ));
    };
    // Explicit null, booleans, strings, arrays and objects are nonconforming
    // in a way the dated prose never blessed; only a JSON number continues.
    let ExactJsonValue::Number(lexeme) = value else {
        return Err(invalid());
    };
    let number: serde_json::Number = serde_json::from_str(lexeme).map_err(|_| invalid())?;
    // Rejects a fractional value while accepting integral spellings such as
    // `6e4`, matching how every other final integer member is admitted.
    let integer = JsonInteger::try_from_number(number).map_err(|_| invalid())?;
    match CacheTtl::try_from(integer) {
        Ok(ttl) => {
            // An overflowing value is a protocol error, not a tolerated
            // deviation: nothing in the dated prose licenses assuming zero for
            // a TTL the peer genuinely meant.
            ttl.try_as_millis().map_err(|_| invalid())?;
            Ok((PeerCacheTtl::Conforming(ttl), None))
        }
        Err(CacheTtlConversionError::Negative) => Ok((
            PeerCacheTtl::ImmediatelyStale {
                reason: PeerCacheTtlDeviation::Negative,
            },
            Some(ResultPeerDiagnostic::PeerNegativeCacheTtl),
        )),
        Err(CacheTtlConversionError::RuntimeOutOfRange) => Err(invalid()),
    }
}

/// Peer cache scope. `Public` is a wire value, not an authority grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheScope {
    /// Shareable only when a separately sealed cache registration permits it.
    Public,
    /// The safe default for locally generated cache hints.
    Private,
}

/// A complete-result composition with strict cache hints.
#[derive(Debug, Clone)]
pub struct CacheableResult<T> {
    /// The wrapped complete result.
    pub result: CompleteResult<T>,
    /// Server-generated nonnegative cache TTL.
    pub ttl: CacheTtl,
    /// Server-generated cache scope, defaulting to private.
    pub scope: CacheScope,
}

/// A complete-result composition with a pagination cursor.
#[derive(Debug, Clone)]
pub struct PaginatedResult<T> {
    /// The wrapped complete result.
    pub result: CompleteResult<T>,
    /// Cursor for the following page.
    pub next_cursor: String,
}

/// A raw result envelope for a non-core discriminator. It is diagnostic data,
/// not an activated extension result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResultEnvelope {
    discriminator: String,
    members: ExactJsonObject,
}

impl RawResultEnvelope {
    /// Returns the losslessly retained non-core discriminator.
    #[must_use]
    pub fn discriminator(&self) -> &str {
        &self.discriminator
    }

    /// Returns every admitted member of the raw envelope.
    #[must_use]
    pub fn members(&self) -> &[ExactJsonMember] {
        self.members.members()
    }
}

/// Result-discriminator decision made after raw structural admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultDiscriminatorDecision {
    /// Decode one of the core result discriminators.
    Core,
    /// Retain the raw envelope for a later negotiated extension decoder.
    DeferredExtension,
    /// Reject the raw envelope without activating it.
    Rejected,
}

mod sealed {
    pub trait Sealed {}
}

/// Registry-agnostic policy seam for already-admitted non-core result types.
/// No policy in this module owns a descriptor registry or activates extensions.
pub trait ResultDiscriminatorPolicy: sealed::Sealed {
    /// Decides whether an admitted discriminator is core, deferred, or rejected.
    fn decide(&self, discriminator: &str) -> ResultDiscriminatorDecision;
}

/// The default policy: only core discriminators are accepted locally.
#[derive(Debug, Clone, Copy, Default)]
pub struct CoreResultDiscriminatorPolicy;

impl sealed::Sealed for CoreResultDiscriminatorPolicy {}

impl ResultDiscriminatorPolicy for CoreResultDiscriminatorPolicy {
    fn decide(&self, discriminator: &str) -> ResultDiscriminatorDecision {
        match discriminator {
            "complete" | "input_required" => ResultDiscriminatorDecision::Core,
            _ => ResultDiscriminatorDecision::Rejected,
        }
    }
}

/// The retaining policy: a non-core discriminator is deferred, never refused.
///
/// `CoreResultDiscriminatorPolicy` is the right seam for a terminal consumer
/// that must not proceed on a result it cannot interpret. It is the wrong seam
/// for a transparent proxy or for a client decoding a peer result before any
/// extension has been negotiated: for those roles an unrecognised `resultType`
/// is not a protocol error, because they are carrying the envelope rather than
/// acting on it. Without this policy the [`ResultDiscriminatorDecision::
/// DeferredExtension`] arm of the seam has no shipped producer at all, and a
/// bounded raw envelope can only ever be reached through a decode failure.
///
/// Deferring is not activating. This type supplies a *decision* and nothing
/// else: it holds no descriptor registry, performs no negotiation, and selects
/// no decoder. A deferred envelope is returned as [`DecodedResult::Deferred`],
/// which carries no typed payload, no metadata view, and no core semantics —
/// it has exactly the same (zero) behavioural authority as an inert open
/// sibling. EXT-01 later supplies the frozen negotiated policy and the typed
/// extension decoders; neither exists here.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeferringResultDiscriminatorPolicy;

impl sealed::Sealed for DeferringResultDiscriminatorPolicy {}

impl ResultDiscriminatorPolicy for DeferringResultDiscriminatorPolicy {
    fn decide(&self, discriminator: &str) -> ResultDiscriminatorDecision {
        match discriminator {
            "complete" | "input_required" => ResultDiscriminatorDecision::Core,
            _ => ResultDiscriminatorDecision::DeferredExtension,
        }
    }
}

/// Protocol era used only for peer-ingress compatibility diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultPeerEra {
    /// A peer negotiated an earlier initialize-handshake era.
    Legacy,
    /// A peer negotiated the modern per-request-metadata era.
    Modern,
}

impl From<ProtocolEra> for ResultPeerEra {
    fn from(era: ProtocolEra) -> Self {
        match era {
            ProtocolEra::Legacy2024 => Self::Legacy,
            ProtocolEra::Modern2026 => Self::Modern,
        }
    }
}

/// Bounded diagnostics reserved for peer-result compatibility handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultPeerDiagnostic {
    /// A legacy peer used a compatibility result shape.
    LegacyCompatibilityShape,
    /// A modern peer omitted the required final `resultType` discriminator.
    ///
    /// The peer result still decodes as a complete result for the pinned
    /// compatibility rule, but locally authored modern results always emit the
    /// discriminator explicitly.
    ModernMissingResultType,
    /// A modern complete result omitted `resultType` and also carried an
    /// unusable cache hint. Both deviations belong to the same result.
    ModernMissingResultTypeWithCacheTtlDeviation(PeerCacheTtlDeviation),
    /// A peer sent a mathematically negative `ttlMs` on a result family that
    /// requires cache hints. The dated caching prose says a client SHOULD
    /// treat it as zero; the generated schema requires a nonnegative value, so
    /// the deviation is recorded rather than silently normalised.
    PeerNegativeCacheTtl,
    /// An earlier-era peer omitted a required `ttlMs` entirely. The dated
    /// prose says a client SHOULD assume zero.
    PeerMissingCacheTtl,
}

/// Core or deferred result decoded from a peer envelope.
#[derive(Debug, Clone)]
pub enum DecodedResult {
    /// A complete result with all non-common members retained as inert extras.
    Complete(CompleteResult<ExactJsonObject>),
    /// An input-required result.
    InputRequired(InputRequiredResult),
    /// A policy-deferred, non-activated raw extension envelope.
    Deferred(RawResultEnvelope),
}

/// Decodes one peer result through the public result codec.
///
/// A final peer must provide `resultType`, but peer ingestion preserves the
/// pinned compatibility rule by decoding an absent discriminator as
/// `complete` in either era. A modern omission receives a bounded diagnostic;
/// locally authored modern results still emit `resultType: "complete"`.
/// Explicit null and non-string discriminators are rejected instead of
/// conflating them with absence.
pub fn decode_peer_result(
    input: &str,
    era: ResultPeerEra,
    policy: &dyn ResultDiscriminatorPolicy,
) -> Result<(DecodedResult, Option<ResultPeerDiagnostic>), ResultDecodeError> {
    decode_admitted_peer_result(
        parse_exact_result_object(input)?,
        era,
        policy,
        FinalResultMetadataRole::Ordinary,
    )
}

/// Consumes the object from [`parse_exact_result_object`] after method dispatch
/// has inspected its discriminator. Keep the original members and lexemes.
///
/// This remains crate-visible because core method decoding is the sole caller
/// permitted to select the `subscriptions/listen` terminal-result exception.
pub(crate) fn decode_admitted_peer_result(
    mut members: ExactJsonObject,
    era: ResultPeerEra,
    policy: &dyn ResultDiscriminatorPolicy,
    metadata_role: FinalResultMetadataRole,
) -> Result<(DecodedResult, Option<ResultPeerDiagnostic>), ResultDecodeError> {
    let result_type = match members.get("resultType") {
        None if era == ResultPeerEra::Legacy => ("complete".to_owned(), None),
        None => (
            "complete".to_owned(),
            Some(ResultPeerDiagnostic::ModernMissingResultType),
        ),
        Some(ExactJsonValue::String(value)) => (value.clone(), None),
        Some(_) => {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidDiscriminator,
                "$.resultType",
            ));
        }
    };
    if era == ResultPeerEra::Legacy && exact_result_carries_final_only_metadata(&members) {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::InvalidKnownMember,
            "$._meta",
        ));
    }
    if era == ResultPeerEra::Modern
        && let Some(ExactJsonValue::Object(metadata)) = members.get("_meta")
    {
        let metadata_entries = exact_result_metadata_entries(metadata)?;
        validate_final_result_metadata_entries(&metadata_entries, metadata_role)?;
        if metadata_role == FinalResultMetadataRole::SubscriptionsListen
            && let Some(subscription_id) =
                metadata_entries.get("io.modelcontextprotocol/subscriptionId")
            && serde_json::from_value::<crate::jsonrpc::RequestId>(subscription_id.clone()).is_err()
        {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidKnownMember,
                "$._meta.io.modelcontextprotocol/subscriptionId",
            ));
        }
    }
    match policy.decide(&result_type.0) {
        ResultDiscriminatorDecision::Rejected => {
            recover_deferred_result_trace(&mut members)?;
            return Err(ResultDecodeError::rejected_extension(RawResultEnvelope {
                discriminator: result_type.0,
                members,
            }));
        }
        ResultDiscriminatorDecision::DeferredExtension => {
            recover_deferred_result_trace(&mut members)?;
            return Ok((
                DecodedResult::Deferred(RawResultEnvelope {
                    discriminator: result_type.0,
                    members,
                }),
                result_type.1,
            ));
        }
        ResultDiscriminatorDecision::Core => {}
    }
    let _ = members.take("resultType");
    let meta = decode_result_meta(&mut members, metadata_role)?;
    match result_type.0.as_str() {
        "complete" => Ok((
            DecodedResult::Complete(CompleteResult {
                payload: ExactJsonObject::default(),
                meta,
                extras: UnknownResultMembers {
                    members: members.members,
                },
            }),
            result_type.1,
        )),
        "input_required" => {
            if members.get("input").is_some() {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidKnownMember,
                    "$.input",
                ));
            }
            if members.get("request").is_some() {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidKnownMember,
                    "$.request",
                ));
            }
            let input_requests = match members.take("inputRequests") {
                None => None,
                Some(ExactJsonValue::Object(value)) => Some(value),
                Some(_) => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidKnownMember,
                        "$.inputRequests",
                    ));
                }
            };
            let request_state = match members.take("requestState") {
                None => None,
                Some(ExactJsonValue::String(value)) => Some(value),
                Some(_) => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidKnownMember,
                        "$.requestState",
                    ));
                }
            };
            let input_required = InputRequiredResult::new(input_requests, request_state, meta)?;
            Ok((
                DecodedResult::InputRequired(InputRequiredResult {
                    extras: UnknownResultMembers {
                        members: members.members,
                    },
                    ..input_required
                }),
                result_type.1,
            ))
        }
        _ => Err(ResultDecodeError::new(
            ResultDecodeErrorKind::InvalidDiscriminator,
            "$.resultType",
        )),
    }
}

/// Decodes one peer result using the protocol era selected for its request.
///
/// This is the dispatch-facing entry point. It keeps the older
/// [`ResultPeerEra`] spelling available for existing callers while ensuring
/// that request and result selection share one exact era source of truth.
pub fn decode_peer_result_for_era(
    input: &str,
    era: ProtocolEra,
    policy: &dyn ResultDiscriminatorPolicy,
) -> Result<(DecodedResult, Option<ResultPeerDiagnostic>), ResultDecodeError> {
    decode_peer_result(input, era.into(), policy)
}

/// Decodes a selected method-specific `complete` composition.
///
/// The core result envelope is admitted first. The selected payload then
/// consumes precisely its declared members; any declared member that remains
/// is rejected as a known-field failure, never demoted to an inert extra.
pub fn decode_typed_complete<T: CompleteResultPayload>(
    input: &str,
    era: ResultPeerEra,
) -> Result<(CompleteResult<T>, Option<ResultPeerDiagnostic>), ResultDecodeError> {
    validate_complete_payload_names::<T>()?;
    let (decoded, diagnostic) = decode_peer_result(input, era, &CoreResultDiscriminatorPolicy)?;
    let DecodedResult::Complete(complete) = decoded else {
        return Err(ResultDecodeError::new(
            ResultDecodeErrorKind::UnexpectedResultType,
            "$.resultType",
        ));
    };
    let CompleteResult { meta, extras, .. } = complete;
    let mut members = ExactJsonObject {
        members: extras.members,
    };
    let payload = {
        let mut typed_members = TypedCompleteMembers {
            members: &mut members,
            declared_names: T::KNOWN_MEMBER_NAMES,
        };
        T::decode_known_members(&mut typed_members)?
    };
    for name in T::KNOWN_MEMBER_NAMES {
        if members.get(name).is_some() {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidKnownMember,
                format!("$.{name}"),
            ));
        }
    }
    Ok((
        CompleteResult {
            payload,
            meta,
            extras: UnknownResultMembers {
                members: members.members,
            },
        },
        diagnostic,
    ))
}

fn validate_complete_payload_names<T: CompleteResultPayload>() -> Result<(), ResultDecodeError> {
    validate_known_member_names(T::KNOWN_MEMBER_NAMES)
}

fn validate_known_member_names(names: &[&str]) -> Result<(), ResultDecodeError> {
    for (index, name) in names.iter().enumerate() {
        if COMMON_RESULT_MEMBER_NAMES.contains(name)
            || names[..index].iter().any(|previous| previous == name)
        {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::KnownMemberCollision,
                (*name).to_owned(),
            ));
        }
    }
    Ok(())
}

fn remove_rejected_exact_trace(
    metadata: &mut ExactJsonObject,
    report: fastmcp_core::TraceContextRecovery,
) {
    for (name, rejected) in [
        ("traceparent", report.traceparent_rejected()),
        ("tracestate", report.tracestate_rejected()),
        ("baggage", report.baggage_rejected()),
    ] {
        if rejected {
            metadata.take(name);
        }
    }
}

fn recover_deferred_result_trace(members: &mut ExactJsonObject) -> Result<(), ResultDecodeError> {
    if let Some(ExactJsonValue::Object(metadata)) = members.get_mut("_meta") {
        let entries = exact_result_metadata_entries(metadata)?;
        let (_, report) = fastmcp_core::TraceContext::recover(
            entries.get("traceparent"),
            entries.get("tracestate"),
            entries.get("baggage"),
        );
        remove_rejected_exact_trace(metadata, report);
    }
    Ok(())
}

fn decode_result_meta(
    members: &mut ExactJsonObject,
    metadata_role: FinalResultMetadataRole,
) -> Result<ResultMeta, ResultDecodeError> {
    let (meta, exact_meta) = match members.take("_meta") {
        None => (None, None),
        Some(ExactJsonValue::Object(mut value)) => {
            let entries = exact_result_metadata_entries(&value)?;
            validate_final_result_metadata_entries(&entries, metadata_role)?;
            let metadata = OpenMetadata::try_from_notification_entries(entries).map_err(|_| {
                ResultDecodeError::new(ResultDecodeErrorKind::InvalidKnownMember, "$._meta")
            })?;
            // Re-encoding and proxy forwarding use exact_meta, so removing a
            // rejected value from only the typed view would resurrect it.
            // Keep every unrelated member and numeric lexeme byte-faithful.
            remove_rejected_exact_trace(&mut value, metadata.trace_recovery());
            (Some(metadata), Some(value))
        }
        Some(_) => {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidKnownMember,
                "$._meta",
            ));
        }
    };
    // A top-level serverInfo is admitted as the compatibility view of the
    // peer identity; re-encoding normalizes it into result metadata. It is
    // rejected when metadata already carries the final identity — two
    // divergent identities in one result are ambiguous — and typed method
    // dispatch layers keep their own stricter rejection.
    let server_info = match members.take("serverInfo") {
        None => None,
        Some(value) => {
            let metadata_has_final_identity =
                meta.as_ref()
                    .is_some_and(|metadata: &crate::common_types::OpenMetadata| {
                        matches!(metadata.server_info(), Ok(Some(_)))
                    });
            if metadata_has_final_identity {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidKnownMember,
                    "$.serverInfo",
                ));
            }
            let value = exact_json_to_serde(&value)?;
            Some(
                serde_json::from_value::<Implementation>(value).map_err(|_| {
                    ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidKnownMember,
                        "$.serverInfo",
                    )
                })?,
            )
        }
    };
    Ok(ResultMeta {
        server_info,
        meta,
        exact_meta,
    })
}

/// Re-emits a result without discarding or semantically rewriting any retained
/// open member. Safe complete and input-required variants always emit their
/// explicit core discriminator.
#[must_use]
pub fn encode_result(result: &DecodedResult) -> String {
    let mut members = Vec::new();
    match result {
        DecodedResult::Complete(complete) => {
            members.push(ExactJsonMember {
                name: "resultType".to_owned(),
                value: ExactJsonValue::String("complete".to_owned()),
            });
            append_result_meta(&mut members, &complete.meta);
            members.extend(complete.payload.members.clone());
            members.extend(complete.extras.members.clone());
        }
        DecodedResult::InputRequired(input_required) => {
            members.push(ExactJsonMember {
                name: "resultType".to_owned(),
                value: ExactJsonValue::String("input_required".to_owned()),
            });
            append_result_meta(&mut members, &input_required.meta);
            if let Some(input_requests) = &input_required.input_requests {
                members.push(ExactJsonMember {
                    name: "inputRequests".to_owned(),
                    value: ExactJsonValue::Object(input_requests.clone()),
                });
            }
            if let Some(request_state) = &input_required.request_state {
                members.push(ExactJsonMember {
                    name: "requestState".to_owned(),
                    value: ExactJsonValue::String(request_state.clone()),
                });
            }
            members.extend(input_required.extras.members.clone());
        }
        DecodedResult::Deferred(deferred) => return encode_exact_object(&deferred.members),
    }
    encode_exact_object(&ExactJsonObject { members })
}

/// Encodes one selected typed `complete` result through the final result
/// algebra. Method dispatch supplies exactly the members it owns; every other
/// admitted member remains an inert [`UnknownResultMembers`] sibling.
pub fn encode_complete_result(
    meta: &ResultMeta,
    known_members: Vec<ExactJsonMember>,
    known_names: &[&str],
    extras: &UnknownResultMembers,
) -> Result<String, ResultDecodeError> {
    validate_known_member_names(known_names)?;
    for (index, member) in known_members.iter().enumerate() {
        if !known_names.contains(&member.name.as_str())
            || known_members[..index]
                .iter()
                .any(|previous| previous.name == member.name)
        {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::KnownMemberCollision,
                member.name.clone(),
            ));
        }
    }
    let checked_extras = UnknownResultMembers::try_new(extras.members.clone(), known_names)?;
    let mut members = vec![ExactJsonMember {
        name: "resultType".to_owned(),
        value: ExactJsonValue::String("complete".to_owned()),
    }];
    // Canonical local layout: method-owned members first, then `_meta`, then
    // inert open siblings — matching the frozen final wires end to end.
    members.extend(known_members);
    append_result_meta(&mut members, meta);
    members.extend(checked_extras.members);
    validate_local_result_members(&members)?;
    Ok(encode_exact_object(&ExactJsonObject { members }))
}

/// Maximum bytes accepted when digesting a PRT-04 evaluator manifest.
pub const MAX_PRT_04_MANIFEST_BYTES: usize = 4 * 1024;

/// The canonical `prt_04_evaluator_manifest_v1` rows owned by PRT-04
/// implementation A: ordered cases `PRT-04.01` through `PRT-04.09`.
///
/// This is an executable acceptance input, not a hash of this source file. It
/// is LF-canonical and LF-terminated, carries no CR, no blank line, and no
/// trailing whitespace, and its four header rows bind the producer revision,
/// the producer tree, and the shipped public entrypoint this slice is proved
/// through. Each case row is exactly `<id> <name> floor=<N>`, where `floor` is
/// the minimum number of observations an integrating evaluator must actually
/// perform for that case. The floors are this producer's own case definitions,
/// never a count borrowed back from a consumer: a gate whose reference values
/// come from the thing being gated confirms arithmetic rather than agreement.
/// Raising a floor here raises what integration must demonstrate; reordering,
/// omitting, or renaming a row changes [`prt_04_a_manifest_digest`] and fails
/// the join.
///
/// The `B` half (`PRT-04.10`..) is owned by the PRT-04 B slice and is
/// deliberately not declared here.
pub const PRT_04_A_EVALUATOR_MANIFEST_V1: &str = concat!(
    "PRT-04-A evaluator manifest v1\n",
    "producer-revision 028482181e82864812b3a4062329619a15e3d3cf\n",
    "producer-tree 6866cb5d5af7994b2c5c56764058a254f3e9b694\n",
    "entrypoint fastmcp_protocol::decode_peer_result\n",
    "PRT-04.01 core-discriminator-selection floor=2\n",
    "PRT-04.02 absent-discriminator-defaults-complete floor=2\n",
    "PRT-04.03 nonstring-discriminator-refused floor=3\n",
    "PRT-04.04 policy-seam-core-deferred-rejected floor=3\n",
    "PRT-04.05 deferred-envelope-never-activated floor=3\n",
    "PRT-04.06 open-member-kind-and-order-preservation floor=6\n",
    "PRT-04.07 open-member-byte-faithful-reencode floor=2\n",
    "PRT-04.08 common-name-never-demoted-to-extras floor=3\n",
    "PRT-04.09 foreign-composition-names-inert floor=3\n",
);

/// The canonical `prt_04_evaluator_manifest_v1` rows owned by PRT-04
/// implementation B: ordered cases `PRT-04.10` through `PRT-04.18`.
///
/// Same contract as the A half: LF-canonical, LF-terminated, no CR, no blank
/// line, no trailing whitespace, four header rows binding the producer
/// revision, the producer tree, and the shipped public entrypoint, then one
/// `<id> <name> floor=<N>` row per case. The ordinals continue the A half
/// without gap or overlap and the case names are unique across both halves, so
/// the integration join can check that the ordered union is contiguous.
///
/// The `A` half (`PRT-04.01`..`PRT-04.09`) is owned by the PRT-04 A slice and
/// is deliberately not declared here.
pub const PRT_04_B_EVALUATOR_MANIFEST_V1: &str = concat!(
    "PRT-04-B evaluator manifest v1\n",
    "producer-revision 7d078d2cbd277fb763a40cd7350722dcfceeca68\n",
    "producer-tree 2510ce26ee519d056daacb1f8c1bddbd0e5cd317\n",
    "entrypoint fastmcp_protocol::decode_typed_complete\n",
    "PRT-04.10 typed-known-member-selection floor=2\n",
    "PRT-04.11 unknown-preserved-through-typed-decode floor=6\n",
    "PRT-04.12 typed-reencode-byte-faithful floor=2\n",
    "PRT-04.13 invalid-known-member-not-smuggled-into-extras floor=3\n",
    "PRT-04.14 undeclared-name-unconsumable floor=2\n",
    "PRT-04.15 payload-declaration-collision-refused floor=3\n",
    "PRT-04.16 wrong-core-composition-refused floor=2\n",
    "PRT-04.17 local-extra-collision-refused floor=3\n",
    "PRT-04.18 absent-meta-and-server-info-valid floor=3\n",
);

/// Returns the canonical PRT-04 B evaluator manifest digest.
///
/// The digest binds the exact published bytes of
/// [`PRT_04_B_EVALUATOR_MANIFEST_V1`]. An integrating consumer recomputes it
/// over those same bytes, so a digest that no longer reproduces means the
/// published rows and the digest have drifted apart.
#[must_use]
pub fn prt_04_b_manifest_digest() -> Sha256Digest {
    sha256_bounded(
        PRT_04_B_EVALUATOR_MANIFEST_V1.as_bytes(),
        MAX_PRT_04_MANIFEST_BYTES,
    )
    .expect("the fixed PRT-04 B manifest is within its exact byte bound")
}

/// Returns the canonical PRT-04 A evaluator manifest digest.
///
/// The digest binds the exact published bytes of
/// [`PRT_04_A_EVALUATOR_MANIFEST_V1`]. An integrating consumer recomputes it
/// over those same bytes, so a digest that no longer reproduces means the
/// published rows and the digest have drifted apart.
#[must_use]
pub fn prt_04_a_manifest_digest() -> Sha256Digest {
    sha256_bounded(
        PRT_04_A_EVALUATOR_MANIFEST_V1.as_bytes(),
        MAX_PRT_04_MANIFEST_BYTES,
    )
    .expect("the fixed PRT-04 A manifest is within its exact byte bound")
}

fn append_result_meta(members: &mut Vec<ExactJsonMember>, meta: &ResultMeta) {
    let mut exact_meta = meta.exact_meta.clone();
    if let Some(server_info) = &meta.server_info {
        let exact_server_info = exact_json_from_serde_unchecked(
            &serde_json::to_value(server_info)
                .expect("final implementation identity always serializes"),
        );
        let object = exact_meta.get_or_insert_with(ExactJsonObject::default);
        if object.get("io.modelcontextprotocol/serverInfo").is_none() {
            object.members.push(ExactJsonMember {
                name: "io.modelcontextprotocol/serverInfo".to_owned(),
                value: exact_server_info,
            });
        }
    }
    if let Some(exact_meta) = exact_meta {
        members.push(ExactJsonMember {
            name: "_meta".to_owned(),
            value: ExactJsonValue::Object(exact_meta),
        });
    } else if let Some(value) = &meta.meta {
        let object = value.entries().clone().into_iter().collect();
        members.push(ExactJsonMember {
            name: "_meta".to_owned(),
            value: exact_json_from_serde_unchecked(&serde_json::Value::Object(object)),
        });
    }
}

/// Encodes one admitted exact object without normalizing member order or JSON
/// number lexemes. Protocol extension envelopes use this internally when a
/// nested result must survive a typed decode/re-encode boundary unchanged.
pub(crate) fn encode_exact_object(object: &ExactJsonObject) -> String {
    let mut output = String::from("{");
    for (index, member) in object.members.iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        encode_json_string(&member.name, &mut output);
        output.push(':');
        encode_exact_value(&member.value, &mut output);
    }
    output.push('}');
    output
}

/// Deserializes one already-admitted set of exact object members without
/// routing number tokens through `serde_json::Value` first.
///
/// Selected typed result members use this boundary so a declared numeric
/// field retains the peer's exact spelling (for example `7.3e1`) while the
/// ordinary typed deserializer still enforces its schema.
pub(crate) fn deserialize_exact_object<T>(
    members: Vec<ExactJsonMember>,
) -> Result<T, ResultDecodeError>
where
    T: serde::de::DeserializeOwned,
{
    deserialize_exact_value(&ExactJsonValue::Object(ExactJsonObject { members }))
}

/// Deserializes one already-admitted exact value of any shape from its compact
/// encoding, which keeps member order and number lexemes. The typed decode
/// then reads only the value, not the whitespace or escape spellings of the
/// source it was admitted from.
pub(crate) fn deserialize_exact_value<T>(value: &ExactJsonValue) -> Result<T, ResultDecodeError>
where
    T: serde::de::DeserializeOwned,
{
    let mut source = String::new();
    encode_exact_value(value, &mut source);
    serde_json::from_str(&source).map_err(|_| ResultDecodeError::invalid_known_member("$"))
}

fn encode_exact_value(value: &ExactJsonValue, output: &mut String) {
    match value {
        ExactJsonValue::Null => output.push_str("null"),
        ExactJsonValue::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        ExactJsonValue::String(value) => encode_json_string(value, output),
        ExactJsonValue::Number(value) => output.push_str(value),
        ExactJsonValue::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                encode_exact_value(value, output);
            }
            output.push(']');
        }
        ExactJsonValue::Object(object) => output.push_str(&encode_exact_object(object)),
    }
}

fn encode_json_string(value: &str, output: &mut String) {
    output.push('"');
    let mut remaining = value;
    while let Some(index) = remaining
        .as_bytes()
        .iter()
        .position(|byte| *byte < 0x20 || matches!(byte, b'"' | b'\\'))
    {
        // Every delimiter is ASCII, so both ends of the unchanged span are
        // UTF-8 boundaries even when it contains multibyte characters.
        output.push_str(&remaining[..index]);
        match remaining.as_bytes()[index] {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            b'\x08' => output.push_str("\\b"),
            b'\x0c' => output.push_str("\\f"),
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            byte => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{byte:04x}");
            }
        }
        remaining = &remaining[index + 1..];
    }
    output.push_str(remaining);
    output.push('"');
}

struct ExactJsonParser<'a> {
    input: &'a str,
    offset: usize,
}

impl<'a> ExactJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self { input, offset: 0 }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.offset += 1;
        }
    }

    fn byte(&self) -> Option<u8> {
        self.input.as_bytes().get(self.offset).copied()
    }

    fn value(&mut self, depth: usize, path: &str) -> Result<ExactJsonValue, ResultDecodeError> {
        if depth > MAX_RESULT_DEPTH {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::BoundExceeded,
                path,
            ));
        }
        match self.byte() {
            Some(b'n') if self.consume(b"null") => Ok(ExactJsonValue::Null),
            Some(b't') if self.consume(b"true") => Ok(ExactJsonValue::Bool(true)),
            Some(b'f') if self.consume(b"false") => Ok(ExactJsonValue::Bool(false)),
            Some(b'"') => self
                .string(path, MAX_RESULT_STRING_BYTES)
                .map(ExactJsonValue::String),
            Some(b'[') => self.array(depth, path),
            Some(b'{') => self.object(depth, path),
            Some(b'-' | b'0'..=b'9') => self.number(path).map(ExactJsonValue::Number),
            _ => Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidJson,
                path,
            )),
        }
    }

    fn consume(&mut self, token: &[u8]) -> bool {
        if self
            .input
            .as_bytes()
            .get(self.offset..self.offset + token.len())
            == Some(token)
        {
            self.offset += token.len();
            true
        } else {
            false
        }
    }

    fn string(&mut self, path: &str, max_bytes: usize) -> Result<String, ResultDecodeError> {
        self.offset += 1;
        let mut value = String::new();
        loop {
            let Some(byte) = self.byte() else {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            };
            match byte {
                b'"' => {
                    self.offset += 1;
                    if value.len() > max_bytes {
                        return Err(ResultDecodeError::new(
                            ResultDecodeErrorKind::BoundExceeded,
                            path,
                        ));
                    }
                    return Ok(value);
                }
                0x00..=0x1f => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidJson,
                        path,
                    ));
                }
                b'\\' => {
                    self.offset += 1;
                    let escaped = self.byte().ok_or_else(|| {
                        ResultDecodeError::new(ResultDecodeErrorKind::InvalidJson, path)
                    })?;
                    self.offset += 1;
                    let character = match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape(path)?,
                        _ => {
                            return Err(ResultDecodeError::new(
                                ResultDecodeErrorKind::InvalidJson,
                                path,
                            ));
                        }
                    };
                    if character.len_utf8() > max_bytes.saturating_sub(value.len()) {
                        return Err(ResultDecodeError::new(
                            ResultDecodeErrorKind::BoundExceeded,
                            path,
                        ));
                    }
                    value.push(character);
                }
                _ => {
                    let tail = &self.input[self.offset..];
                    let bytes = tail
                        .as_bytes()
                        .iter()
                        .position(|byte| *byte < 0x20 || matches!(byte, b'"' | b'\\'))
                        .unwrap_or(tail.len());
                    // An ASCII delimiter cannot split a UTF-8 character.
                    // Enforce the decoded byte budget before copying the run,
                    // retaining the same bound for raw and escaped strings.
                    if bytes > max_bytes.saturating_sub(value.len()) {
                        return Err(ResultDecodeError::new(
                            ResultDecodeErrorKind::BoundExceeded,
                            path,
                        ));
                    }
                    value.push_str(&tail[..bytes]);
                    self.offset += bytes;
                }
            }
            if value.len() > max_bytes {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    path,
                ));
            }
        }
    }

    fn unicode_escape(&mut self, path: &str) -> Result<char, ResultDecodeError> {
        let unit = self.hex_unit(path)?;
        if !(0xd800..=0xdbff).contains(&unit) {
            return char::from_u32(u32::from(unit))
                .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::InvalidJson, path));
        }
        if !self.consume(b"\\u") {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidJson,
                path,
            ));
        }
        let low = self.hex_unit(path)?;
        if !(0xdc00..=0xdfff).contains(&low) {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::InvalidJson,
                path,
            ));
        }
        let codepoint = 0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00);
        char::from_u32(codepoint)
            .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::InvalidJson, path))
    }

    fn hex_unit(&mut self, path: &str) -> Result<u16, ResultDecodeError> {
        let bytes = self
            .input
            .as_bytes()
            .get(self.offset..self.offset + 4)
            .ok_or_else(|| ResultDecodeError::new(ResultDecodeErrorKind::InvalidJson, path))?;
        self.offset += 4;
        bytes.iter().try_fold(0_u16, |value, byte| {
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidJson,
                        path,
                    ));
                }
            };
            Ok((value << 4) | u16::from(digit))
        })
    }

    fn number(&mut self, path: &str) -> Result<String, ResultDecodeError> {
        let start = self.offset;
        if self.byte() == Some(b'-') {
            self.offset += 1;
        }
        match self.byte() {
            Some(b'0') => self.offset += 1,
            Some(b'1'..=b'9') => {
                self.offset += 1;
                while matches!(self.byte(), Some(b'0'..=b'9')) {
                    self.offset += 1;
                }
            }
            _ => {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            }
        }
        if self.byte() == Some(b'.') {
            self.offset += 1;
            let fraction = self.offset;
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.offset += 1;
            }
            if self.offset == fraction {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            }
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            self.offset += 1;
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.offset += 1;
            }
            let exponent = self.offset;
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.offset += 1;
            }
            if self.offset == exponent {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            }
        }
        let value = &self.input[start..self.offset];
        if value.len() > MAX_RESULT_NUMBER_BYTES {
            return Err(ResultDecodeError::new(
                ResultDecodeErrorKind::BoundExceeded,
                path,
            ));
        }
        Ok(value.to_owned())
    }

    fn array(&mut self, depth: usize, path: &str) -> Result<ExactJsonValue, ResultDecodeError> {
        self.offset += 1;
        self.skip_whitespace();
        let mut values = Vec::new();
        if self.byte() == Some(b']') {
            self.offset += 1;
            return Ok(ExactJsonValue::Array(values));
        }
        loop {
            if values.len() == MAX_RESULT_CONTAINER_MEMBERS {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    path,
                ));
            }
            let item_path = format!("{path}/{}", values.len());
            values.push(self.value(depth + 1, &item_path)?);
            self.skip_whitespace();
            match self.byte() {
                Some(b',') => {
                    self.offset += 1;
                    self.skip_whitespace();
                }
                Some(b']') => {
                    self.offset += 1;
                    return Ok(ExactJsonValue::Array(values));
                }
                _ => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidJson,
                        path,
                    ));
                }
            }
        }
    }

    fn object(&mut self, depth: usize, path: &str) -> Result<ExactJsonValue, ResultDecodeError> {
        self.offset += 1;
        self.skip_whitespace();
        let mut members = Vec::new();
        if self.byte() == Some(b'}') {
            self.offset += 1;
            return Ok(ExactJsonValue::Object(ExactJsonObject { members }));
        }
        loop {
            if members.len() == MAX_RESULT_CONTAINER_MEMBERS {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::BoundExceeded,
                    path,
                ));
            }
            if self.byte() != Some(b'"') {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            }
            let name = self.string(path, MAX_RESULT_KEY_BYTES)?;
            if members
                .iter()
                .any(|member: &ExactJsonMember| member.name == name)
            {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::DuplicateMember,
                    format!("{path}/{name}"),
                ));
            }
            self.skip_whitespace();
            if self.byte() != Some(b':') {
                return Err(ResultDecodeError::new(
                    ResultDecodeErrorKind::InvalidJson,
                    path,
                ));
            }
            self.offset += 1;
            self.skip_whitespace();
            let member_path = format!("{path}/{name}");
            let value = self.value(depth + 1, &member_path)?;
            members.push(ExactJsonMember { name, value });
            self.skip_whitespace();
            match self.byte() {
                Some(b',') => {
                    self.offset += 1;
                    self.skip_whitespace();
                }
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(ExactJsonValue::Object(ExactJsonObject { members }));
                }
                _ => {
                    return Err(ResultDecodeError::new(
                        ResultDecodeErrorKind::InvalidJson,
                        path,
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obs_01_result_trace_projection_preserves_exact_metadata_and_drops_on_capacity() {
        use fastmcp_core::{
            BaggageForwardingLimits, OutboundTracePolicy, TraceContext, TraceEndpoint,
            TracePropagationRule, TraceTransport,
        };
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let source =
            TraceEndpoint::local(TraceTransport::Memory, "upstream", "tenant", "domain").unwrap();
        let destination =
            TraceEndpoint::local(TraceTransport::Memory, "downstream", "tenant", "domain").unwrap();
        let policy = OutboundTracePolicy::new(9)
            .unwrap()
            .with_rule(
                TracePropagationRule::new(source.clone(), destination.clone())
                    .with_traceparent()
                    .with_baggage_keys(["public"], BaggageForwardingLimits::default())
                    .unwrap(),
            )
            .unwrap();
        let context = TraceContext::try_from_fields(
            Some(parent),
            Some("vendor=private"),
            Some("public=kept,private=hidden"),
        )
        .unwrap();
        let decision = policy.evaluate(&source, &destination, &context, "2026-07-28");
        for (kind, tail) in [
            ("complete", ""),
            ("input_required", ",\"requestState\":\"opaque\""),
        ] {
            let input = format!(
                r#"{{"resultType":"{kind}","_meta":{{"com.example/first":1.20e+4,"traceparent":"{parent}","tracestate":"vendor=private","baggage":"public=kept,private=hidden","com.example/last":1e10000,"com.example/nested":{{"traceparent":"application"}}}}{tail},"extra":-7.30E-12}}"#
            );
            let (mut decoded, _) = decode_peer_result(
                &input,
                ResultPeerEra::Modern,
                &CoreResultDiscriminatorPolicy,
            )
            .unwrap();
            let meta = match &mut decoded {
                DecodedResult::Complete(result) => &mut result.meta,
                DecodedResult::InputRequired(result) => &mut result.meta,
                _ => unreachable!(),
            };
            assert!(meta.apply_outbound_trace_context(Some(&decision)));
            assert_eq!(meta.trace_context().baggage(), Some("public=kept"));
            let expected = format!(
                r#"{{"resultType":"{kind}","_meta":{{"com.example/first":1.20e+4,"com.example/last":1e10000,"com.example/nested":{{"traceparent":"application"}},"traceparent":"{parent}","baggage":"public=kept"}}{tail},"extra":-7.30E-12}}"#
            );
            assert_eq!(encode_result(&decoded), expected);
            let meta = match &mut decoded {
                DecodedResult::Complete(result) => &mut result.meta,
                DecodedResult::InputRequired(result) => &mut result.meta,
                _ => unreachable!(),
            };
            assert!(meta.apply_outbound_trace_context(None));
            assert!(meta.trace_context().is_empty());
            assert!(
                encode_result(&decoded)
                    .contains(r#""com.example/nested":{"traceparent":"application"}"#)
            );
        }
        let entries = (0..crate::common_types::MAX_METADATA_ENTRIES).map(|index| {
            (
                format!("com.example/value-{index}"),
                Value::String("kept".to_owned()),
            )
        });
        let mut full =
            ResultMeta::empty().with_metadata(OpenMetadata::try_from_entries(entries).unwrap());
        let before = full.exact_meta.clone();
        assert!(!full.apply_outbound_trace_context(Some(&decision)));
        assert_eq!(
            full.exact_meta, before,
            "capacity refusal changes no application metadata"
        );
        assert!(full.trace_context().is_empty());

        // A new _meta carrier cannot displace an application member from a
        // result already at its enclosing object limit. Dropping the optional
        // projection must also remove the newly introduced empty carrier.
        let request = crate::CoreRequest::decode(
            ProtocolEra::Modern2026,
            "tools/call",
            Some(&serde_json::json!({
                "name":"trace", "arguments":{}, "_meta":{
                    "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities":{}
                }
            })),
        )
        .unwrap();
        let mut saturated = serde_json::Map::from_iter([
            (
                "resultType".to_owned(),
                Value::String("complete".to_owned()),
            ),
            ("content".to_owned(), Value::Array(Vec::new())),
        ]);
        for index in 2..MAX_RESULT_CONTAINER_MEMBERS {
            saturated.insert(format!("extra-{index}"), Value::Null);
        }
        let mut decoded = request
            .decode_result(&serde_json::to_string(&saturated).unwrap())
            .unwrap();
        let before = decoded.encode().unwrap();
        let crate::CoreResult::Final(result) = &mut decoded else {
            unreachable!();
        };
        assert!(!result.apply_outbound_trace_context(Some(&decision)));
        assert_eq!(decoded.encode().unwrap(), before);
    }

    #[test]
    fn exact_json_string_runs_preserve_unicode_and_every_ascii_escape() {
        let ascii: String = (0_u8..=127).map(char::from).collect();
        let prefix = "plain-\u{00e9}-\u{4e2d}-\u{1f642}".repeat(512);
        for value in [
            String::new(),
            prefix.clone(),
            format!("{prefix}{ascii}{prefix}\u{2028}\u{2029}"),
        ] {
            let expected = serde_json::to_string(&value).expect("reference string encoding");
            let mut encoded = String::new();
            encode_json_string(&value, &mut encoded);
            assert_eq!(encoded, expected);
            assert_eq!(encoded_json_string_len(&value).unwrap(), expected.len());
            assert_eq!(
                parse_exact_json(&encoded).expect("valid UTF-8 and JSON escapes are admitted"),
                ExactJsonValue::String(value)
            );
        }

        assert_eq!(
            parse_exact_json(r#""before-\u00e9-\u4e2d-\ud83d\ude42-after\/\n""#).unwrap(),
            ExactJsonValue::String("before-\u{00e9}-\u{4e2d}-\u{1f642}-after/\n".to_owned())
        );
    }

    #[test]
    fn exact_json_string_runs_reject_controls_and_malformed_escapes() {
        let prefix = "plain-\u{00e9}-\u{4e2d}-\u{1f642}".repeat(512);
        let accepted = format!("\"{prefix}\\nend\"");
        let before = parse_exact_json(&accepted).expect("escaped newline is valid");
        for suffix in [
            "\nend\"",
            "\0end\"",
            "\\qend\"",
            "\\u00xz\"",
            "\\ud800x\"",
            "\\ud800\\u0041\"",
            "\\udc00\"",
            "\\",
            "",
        ] {
            let error = parse_exact_json(&format!("\"{prefix}{suffix}"))
                .expect_err("changing only the suffix must reject invalid JSON strings");
            assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidJson);
        }
        assert_eq!(parse_exact_json(&accepted).unwrap(), before);
    }

    #[test]
    fn exact_json_string_runs_enforce_decoded_unicode_byte_bounds() {
        for (limit, object_key) in [
            (MAX_RESULT_STRING_BYTES, false),
            (MAX_RESULT_KEY_BYTES, true),
        ] {
            for (tail, decoded_bytes) in [
                ("\u{1f642}", 4),
                ("\\ud83d\\ude42", 4),
                ("\\\"", 1),
                ("\\n", 1),
            ] {
                let document = |extra: usize| {
                    let value = format!("{}{}", "a".repeat(limit - decoded_bytes + extra), tail);
                    if object_key {
                        format!("{{\"{value}\":0}}")
                    } else {
                        format!("{{\"text\":\"{value}\"}}")
                    }
                };
                parse_exact_json(&document(0)).expect("exact decoded UTF-8 byte bound is admitted");
                let error = parse_exact_json(&document(1))
                    .expect_err("one decoded byte over the same bound is refused");
                assert_eq!(error.kind(), ResultDecodeErrorKind::BoundExceeded);
                let error = parse_exact_json(&document(decoded_bytes))
                    .expect_err("an escape cannot grow an already full decoded string");
                assert_eq!(error.kind(), ResultDecodeErrorKind::BoundExceeded);
            }
        }
    }

    #[test]
    fn large_result_string_runs_preserve_payload_and_number_lexemes() {
        let source = format!(
            "{{\"resultType\":\"complete\",\"first\":\"{}\",\"second\":\"{}\",\"integer\":123456789012345678901234567890,\"decimal\":-7.30E-12}}",
            "x".repeat(3 * 1024 * 1024),
            "y".repeat(2 * 1024 * 1024),
        );
        let (decoded, diagnostic) = decode_peer_result(
            &source,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("large content inside the per-string and document bounds is admitted");
        assert_eq!(diagnostic, None);
        assert_eq!(encode_result(&decoded), source);
    }

    // LIMIT-01: one string value admits a 3 MiB decoded binary block as
    // Base64 (4 MiB). One more byte is refused.
    #[test]
    fn exact_json_string_value_admits_its_bound_and_refuses_one_more_byte() {
        let document = |bytes: usize| format!("{{\"text\":\"{}\"}}", "a".repeat(bytes));
        parse_exact_json(&document(MAX_RESULT_STRING_BYTES))
            .expect("a string value at its bound is admitted");
        let error = parse_exact_json(&document(MAX_RESULT_STRING_BYTES + 1))
            .expect_err("one byte past the string bound is refused");
        assert_eq!(error.kind(), ResultDecodeErrorKind::BoundExceeded);
    }

    // Object keys keep the narrow bound; only string values grew.
    #[test]
    fn exact_json_object_key_keeps_its_narrow_bound() {
        let document = |bytes: usize| format!("{{\"{}\":1}}", "k".repeat(bytes));
        parse_exact_json(&document(MAX_RESULT_KEY_BYTES)).expect("a key at its bound is admitted");
        let error = parse_exact_json(&document(MAX_RESULT_KEY_BYTES + 1))
            .expect_err("one byte past the key bound is refused");
        assert_eq!(error.kind(), ResultDecodeErrorKind::BoundExceeded);
    }

    // LIMIT-01: complete result content is 6 MiB. Two string values, each
    // under the string bound, fill the document to exactly that size.
    #[test]
    fn exact_json_document_admits_its_bound_and_refuses_one_more_byte() {
        let document = |bytes: usize| {
            // `{"a":"` + `","b":"` + `"}` is 15 bytes of structure.
            let payload = bytes - 15;
            let first = payload / 2;
            format!(
                "{{\"a\":\"{}\",\"b\":\"{}\"}}",
                "a".repeat(first),
                "b".repeat(payload - first)
            )
        };
        let at_bound = document(MAX_RESULT_ENCODED_BYTES);
        assert_eq!(at_bound.len(), MAX_RESULT_ENCODED_BYTES);
        parse_exact_json(&at_bound).expect("a document at its bound is admitted");
        let error = parse_exact_json(&document(MAX_RESULT_ENCODED_BYTES + 1))
            .expect_err("one byte past the document bound is refused");
        assert_eq!(error.kind(), ResultDecodeErrorKind::BoundExceeded);
    }

    #[test]
    fn cache_ttl_retains_the_unbounded_wire_value_until_runtime_conversion() {
        let boundary = CacheTtl::milliseconds(u64::MAX);
        assert_eq!(boundary.as_str(), "18446744073709551615");
        assert_eq!(boundary.try_as_millis(), Ok(u64::MAX));

        let exponent: JsonInteger = serde_json::from_str("1.0e3")
            .expect("an exponent spelling for an integer is valid JSON");
        assert_eq!(
            CacheTtl::try_from(exponent)
                .expect("a nonnegative exponent integer is admitted")
                .try_as_millis(),
            Ok(1_000)
        );

        let over_boundary: JsonInteger = serde_json::from_str("18446744073709551616")
            .expect("the one-over-u64 boundary is a JSON integer");
        let over_boundary = CacheTtl::try_from(over_boundary)
            .expect("the unbounded final wire integer is admitted");
        assert_eq!(over_boundary.as_str(), "18446744073709551616");
        assert_eq!(
            over_boundary.try_as_millis(),
            Err(CacheTtlConversionError::RuntimeOutOfRange),
            "only the checked runtime conversion rejects the one-over-u64 boundary"
        );
        assert_eq!(
            serde_json::to_string(&over_boundary).expect("unbounded TTL re-encodes"),
            "18446744073709551616"
        );
        assert!(
            serde_json::from_str::<CacheTtl>("-1").is_err(),
            "the final minimum rejects a negative integer TTL"
        );
        assert!(
            serde_json::from_str::<CacheTtl>("18446744073709551616.5").is_err(),
            "changing only the unbounded integer TTL to a fraction violates the final integer schema"
        );
    }

    #[test]
    fn cache_ttl_ceiling_compares_arbitrary_width_and_preserves_winning_lexeme() {
        for (source, ceiling, expected) in [
            ("-0.00e4", "0", "-0.00e4"),
            ("0", "1e10000", "0"),
            ("1.20e+3", "1200", "1.20e+3"),
            ("1210", "1.201e+3", "1.201e+3"),
            ("0.001e+5", "99", "99"),
            (
                "18446744073709551617",
                "18446744073709551616",
                "18446744073709551616",
            ),
            ("1000000000000000000001", "1e21", "1e21"),
            ("1.00001e+9999", "1e10000", "1.00001e+9999"),
        ] {
            let hint: CacheTtl = serde_json::from_str(source).unwrap();
            let cap: CacheTtl = serde_json::from_str(ceiling).unwrap();
            assert_eq!(hint.capped_by(&cap).as_str(), expected);
        }
    }

    #[test]
    fn cache_ttl_runtime_conversion_uses_magnitude_not_mantissa_length() {
        for (source, expected) in [
            ("0.000000000000000000001e21", 1),
            ("0.000000000000000000001e23", 100),
            ("0.00000000000000000000100e21", 1),
            ("0.18446744073709551615e20", u64::MAX),
            ("0.00018446744073709551615e23", u64::MAX),
        ] {
            let ttl: CacheTtl = serde_json::from_str(source).unwrap();
            assert_eq!(ttl.try_as_millis(), Ok(expected), "{source}");
            assert_eq!(serde_json::to_string(&ttl).unwrap(), source);
        }
        for source in [
            "0.18446744073709551616e20",
            "0.00018446744073709551616e23",
            "0.000000000000000000001e41",
        ] {
            let ttl: CacheTtl = serde_json::from_str(source).unwrap();
            assert_eq!(
                ttl.try_as_millis(),
                Err(CacheTtlConversionError::RuntimeOutOfRange),
                "{source}"
            );
        }
    }

    #[test]
    fn result_unit_a_positive_round_trip() {
        let source = r#"{"resultType":"complete","_meta":{"trace":true,"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}},"first":{"integer":123456789012345678901234567890,"decimal":1.20e+4,"nil":null,"array":[false,"text"]},"second":{"nested":{"ok":true}}}"#;
        let (decoded, diagnostic) = decode_peer_result(
            source,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("complete result must round-trip through the public codec");
        assert_eq!(diagnostic, None);
        let DecodedResult::Complete(complete) = decoded else {
            panic!("complete result");
        };
        assert!(complete.meta.server_info.is_none());
        assert!(matches!(
            complete.meta.metadata().get("trace"),
            Some(ExactJsonValue::Bool(true))
        ));
        assert!(matches!(
            complete
                .meta
                .metadata()
                .get("io.modelcontextprotocol/serverInfo"),
            Some(ExactJsonValue::Object(server_info))
                if server_info.get("name") == Some(&ExactJsonValue::String("FastMCP".to_owned()))
        ));
        let extras = complete.extras.members();
        assert_eq!(
            extras
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        let Some(ExactJsonValue::Object(first)) = complete
            .extras
            .members()
            .first()
            .map(|member| &member.value)
        else {
            panic!("first extra");
        };
        assert_eq!(
            first.get("integer"),
            Some(&ExactJsonValue::Number(
                "123456789012345678901234567890".to_owned()
            ))
        );
        assert_eq!(
            first.get("decimal"),
            Some(&ExactJsonValue::Number("1.20e+4".to_owned()))
        );
        assert_eq!(encode_result(&DecodedResult::Complete(complete)), source);
    }

    #[test]
    fn exact_object_encoding_preserves_admitted_member_order_and_number_lexemes() {
        let source = r#"{"resultType":"complete","z-last":1.20e+4,"a-first":{"second":2,"first":1},"middle":[-7.30E-12,0]}"#;
        let (decoded, diagnostic) = decode_peer_result(
            source,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("ordered exact result object with exponent lexemes is admitted");
        assert_eq!(diagnostic, None);
        let DecodedResult::Complete(complete) = &decoded else {
            panic!("fixture is a complete result");
        };

        assert_eq!(
            complete
                .extras
                .members()
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>(),
            ["z-last", "a-first", "middle"]
        );
        assert_eq!(encode_result(&decoded), source);

        let planted = r#"{"resultType":"complete","z-last":1.,"a-first":{"second":2,"first":1},"middle":[-7.30E-12,0]}"#;
        let error = decode_peer_result(
            planted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("changing only the number grammar must reject the result object");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidJson);
        assert_eq!(
            encode_result(&decoded),
            source,
            "the rejected near-identical object cannot mutate the admitted raw result"
        );
    }

    #[test]
    fn generic_peer_result_missing_type_compatibility_is_era_diagnostic_only() {
        let accepted = r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}},"extension":true}"#;
        let (baseline, diagnostic) = decode_peer_result(
            accepted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("final result with a metadata serverInfo is admitted");
        assert_eq!(diagnostic, None);

        let missing = r#"{"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}},"extension":true}"#;
        let (modern_compatibility, diagnostic) = decode_peer_result(
            missing,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("a modern peer omission follows the pinned complete-result compatibility rule");
        assert_eq!(
            diagnostic,
            Some(ResultPeerDiagnostic::ModernMissingResultType)
        );
        assert_eq!(encode_result(&modern_compatibility), accepted);

        let wrong_type = r#"{"resultType":null,"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}},"extension":true}"#;
        let error = decode_peer_result(
            wrong_type,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("only resultType changes from the exact wire string to null");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidDiscriminator);
        assert_eq!(error.path(), "$.resultType");

        #[cfg(feature = "legacy-2024-11-05")]
        {
            let legacy_missing = r#"{"extension":true}"#;
            let legacy_complete = r#"{"resultType":"complete","extension":true}"#;
            let (legacy_compatibility, diagnostic) = decode_peer_result(
                legacy_missing,
                ResultPeerEra::Legacy,
                &CoreResultDiscriminatorPolicy,
            )
            .expect("generic legacy peer ingestion defaults an omitted discriminator to complete");
            assert_eq!(diagnostic, None);
            assert_eq!(encode_result(&legacy_compatibility), legacy_complete);

            let legacy_dispatch = crate::messages::CoreRequest::decode(
                ProtocolEra::Legacy2024,
                crate::methods::TOOLS_LIST,
                None,
            )
            .expect("legacy tools/list request");
            assert!(legacy_dispatch.decode_result(r#"{"tools":[]}"#).is_ok());
            assert!(matches!(
                legacy_dispatch.decode_result(r#"{"tools":[],"resultType":"complete"}"#),
                Err(crate::messages::CoreDispatchError::CrossEraResultType {
                    method: crate::methods::TOOLS_LIST
                })
            ));
        }

        let top_level_server_info = r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}},"serverInfo":{"name":"legacy-location","version":"0.1"},"extension":true}"#;
        let error = decode_peer_result(
            top_level_server_info,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("final serverInfo is never admitted as a top-level result member");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
        assert_eq!(error.path(), "$.serverInfo");

        let (reaccepted, _) = decode_peer_result(
            accepted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("rejections do not mutate final result admission");
        assert_eq!(encode_result(&baseline), accepted);
        assert_eq!(encode_result(&reaccepted), accepted);
    }

    #[test]
    fn final_result_metadata_roles_preserve_open_entries_and_reject_one_field_variants() {
        let accepted = r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"},"io.modelcontextprotocol/futureResult":{"second":1.20e+4,"first":null},"com.example/trace":"retained"},"extension":true}"#;
        let (baseline, diagnostic) = decode_peer_result(
            accepted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("response-only final metadata is admitted");
        assert_eq!(diagnostic, None);
        let baseline_wire = encode_result(&baseline);
        assert_eq!(
            baseline_wire, accepted,
            "open metadata retains its exact source"
        );

        for (member, value) in [
            (
                "io.modelcontextprotocol/protocolVersion",
                Value::String("2026-07-28".to_owned()),
            ),
            (
                "io.modelcontextprotocol/clientCapabilities",
                serde_json::json!({}),
            ),
            (
                "io.modelcontextprotocol/clientInfo",
                serde_json::json!({"name": "client", "version": "1"}),
            ),
            (
                "io.modelcontextprotocol/logLevel",
                Value::String("notice".to_owned()),
            ),
            (
                "io.modelcontextprotocol/subscriptionId",
                Value::String("subscription-7".to_owned()),
            ),
        ] {
            let mut planted: Value = serde_json::from_str(accepted).expect("baseline is JSON");
            planted["_meta"][member] = value;
            let error = decode_peer_result(
                &serde_json::to_string(&planted).expect("one-field variant encodes"),
                ResultPeerEra::Modern,
                &CoreResultDiscriminatorPolicy,
            )
            .expect_err("one wrong-role metadata member rejects a final response");
            assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
            assert_eq!(error.path(), format!("$._meta.{member}"));
        }

        let mut invalid_server_info: Value =
            serde_json::from_str(accepted).expect("baseline is JSON");
        invalid_server_info["_meta"]["io.modelcontextprotocol/serverInfo"] = Value::Null;
        let error = decode_peer_result(
            &serde_json::to_string(&invalid_server_info).expect("null variant encodes"),
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("only a null serverInfo type rejects the otherwise valid response");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
        assert_eq!(error.path(), "$._meta.io.modelcontextprotocol/serverInfo");

        let (reaccepted, diagnostic) = decode_peer_result(
            accepted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("rejection does not mutate subsequent final result admission");
        assert_eq!(diagnostic, None);
        assert_eq!(encode_result(&reaccepted), baseline_wire);
    }

    #[test]
    fn obs_01_result_recovery_cannot_resurrect_rejected_exact_metadata() {
        for (kind, tail) in [
            ("complete", r#","extension":-7.30E-12"#),
            (
                "input_required",
                r#","requestState":"resume","extension":-7.30E-12"#,
            ),
        ] {
            // These fragments are kept raw so the assertions cover the exact
            // sidecar, including numeric spellings that Value may normalize.
            let expected = format!(
                r#"{{"resultType":"{kind}","_meta":{{"baggage":"user=opaque;flag","com.example/decimal":1.20e+4,"com.example/huge":1e10000,"com.example/nested":{{"traceparent":"application data"}}}}{tail}}}"#
            );
            for invalid in [
                r#""private-invalid-parent""#.to_owned(),
                "null".to_owned(),
                "true".to_owned(),
                "1e10000".to_owned(),
                r#"{"nested":[1e10000]}"#.to_owned(),
                format!(
                    "\"{}\"",
                    "x".repeat(crate::common_types::MAX_METADATA_VALUE_BYTES + 1)
                ),
            ] {
                let source = format!(
                    r#"{{"resultType":"{kind}","_meta":{{"traceparent":{invalid},"tracestate":"vendor=private-state","baggage":"user=opaque;flag","com.example/decimal":1.20e+4,"com.example/huge":1e10000,"com.example/nested":{{"traceparent":"application data"}}}}{tail}}}"#
                );
                let (decoded, diagnostic) = decode_peer_result(
                    &source,
                    ResultPeerEra::Modern,
                    &CoreResultDiscriminatorPolicy,
                )
                .expect("malformed optional trace cannot fail an admitted application result");
                assert_eq!(diagnostic, None);
                let meta = match &decoded {
                    DecodedResult::Complete(result) => &result.meta,
                    DecodedResult::InputRequired(result) => &result.meta,
                    DecodedResult::Deferred(_) => panic!("a core result keeps its discriminator"),
                };
                assert_eq!(meta.metadata().get("traceparent"), None);
                assert_eq!(meta.metadata().get("tracestate"), None);
                assert_eq!(
                    meta.metadata().get("baggage"),
                    Some(&ExactJsonValue::String("user=opaque;flag".to_owned()))
                );
                assert_eq!(
                    meta.metadata().get("com.example/decimal"),
                    Some(&ExactJsonValue::Number("1.20e+4".to_owned()))
                );
                assert_eq!(
                    meta.metadata().get("com.example/huge"),
                    Some(&ExactJsonValue::Number("1e10000".to_owned()))
                );
                assert_eq!(encode_result(&decoded), expected);
                let (redecoded, _) = decode_peer_result(
                    &encode_result(&decoded),
                    ResultPeerEra::Modern,
                    &CoreResultDiscriminatorPolicy,
                )
                .expect("recovered output remains admissible");
                assert_eq!(encode_result(&redecoded), expected);
                assert!(!format!("{decoded:?}").contains("private-invalid-parent"));
                assert!(!format!("{decoded:?}").contains("private-state"));
            }
        }
    }

    #[test]
    fn obs_01_result_recovery_preserves_valid_parent_when_other_fields_fail() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        for (state, baggage, retained) in [
            (
                r#""vendor=one,vendor=two""#,
                r#""k=v""#,
                r#","baggage":"k=v""#,
            ),
            (
                r#""vendor=value""#,
                "1e10000",
                r#","tracestate":"vendor=value""#,
            ),
            ("1e10000", r#"{"nested":1e10000}"#, ""),
        ] {
            let source = format!(
                r#"{{"resultType":"complete","_meta":{{"traceparent":"{parent}","tracestate":{state},"baggage":{baggage},"com.example/decimal":1.20e+4}},"answer":7}}"#
            );
            let expected = format!(
                r#"{{"resultType":"complete","_meta":{{"traceparent":"{parent}"{retained},"com.example/decimal":1.20e+4}},"answer":7}}"#
            );
            let (decoded, _) = decode_peer_result(
                &source,
                ResultPeerEra::Modern,
                &CoreResultDiscriminatorPolicy,
            )
            .expect("invalid state and baggage recover independently from a valid parent");
            assert_eq!(encode_result(&decoded), expected);
        }
    }

    #[test]
    fn obs_01_deferred_and_rejected_results_drop_trace_without_rewriting_open_values() {
        let expected = r#"{"before":1.20e+4,"resultType":"example/extension","_meta":{"baggage":"user=opaque","com.example/number":-7.30E-12,"com.example/huge":1e10000},"after":123456789012345678901234567890}"#;
        for invalid in [
            r#""private-invalid-parent""#,
            "1e10000",
            r#"{"nested":1e10000}"#,
        ] {
            let source = format!(
                r#"{{"before":1.20e+4,"resultType":"example/extension","_meta":{{"traceparent":{invalid},"tracestate":"vendor=private-state","baggage":"user=opaque","com.example/number":-7.30E-12,"com.example/huge":1e10000}},"after":123456789012345678901234567890}}"#
            );
            let (deferred, diagnostic) = decode_peer_result(
                &source,
                ResultPeerEra::Modern,
                &DeferringResultDiscriminatorPolicy,
            )
            .expect("optional telemetry cannot change an extension's deferred disposition");
            assert_eq!(diagnostic, None);
            assert!(matches!(deferred, DecodedResult::Deferred(_)));
            assert_eq!(encode_result(&deferred), expected);

            let error = decode_peer_result(
                &source,
                ResultPeerEra::Modern,
                &CoreResultDiscriminatorPolicy,
            )
            .expect_err("the same unclaimed extension remains rejected by the core policy");
            assert_eq!(error.kind(), ResultDecodeErrorKind::RejectedExtension);
            assert_eq!(error.path(), "$.resultType");
            let envelope = error
                .raw_envelope()
                .expect("the inert envelope is retained");
            assert_eq!(envelope.discriminator(), "example/extension");
            assert_eq!(encode_exact_object(&envelope.members), expected);
            assert!(!format!("{error:?}").contains("private-invalid-parent"));
            assert!(!format!("{error:?}").contains("private-state"));
        }
    }

    #[test]
    fn legacy_results_reject_each_final_only_metadata_member_without_changing_valid_round_trip() {
        let accepted = r#"{"resultType":"complete","_meta":{"trace":"legacy"},"extension":true}"#;
        let (baseline, diagnostic) = decode_peer_result(
            accepted,
            ResultPeerEra::Legacy,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("baseline legacy result is admitted");
        assert_eq!(diagnostic, None);
        assert_eq!(encode_result(&baseline), accepted);

        for final_metadata_member in FINAL_ONLY_METADATA_MEMBER_NAMES {
            let mut planted: Value =
                serde_json::from_str(accepted).expect("baseline result is JSON");
            planted["_meta"][final_metadata_member] = Value::Bool(true);
            let planted = serde_json::to_string(&planted).expect("planted result encodes");

            let error = decode_peer_result(
                &planted,
                ResultPeerEra::Legacy,
                &CoreResultDiscriminatorPolicy,
            )
            .expect_err("adding one final-only metadata member rejects the legacy result");
            assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
            assert_eq!(error.path(), "$._meta");
        }

        let (reaccepted, _) = decode_peer_result(
            accepted,
            ResultPeerEra::Legacy,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("rejections leave the valid legacy result unchanged");
        assert_eq!(encode_result(&reaccepted), accepted);
    }

    #[test]
    fn locally_authored_final_server_info_encodes_only_in_metadata() {
        let server_info =
            Implementation::try_new("FastMCP", "0.1").expect("valid final implementation identity");
        let result = DecodedResult::Complete(CompleteResult::new(
            ExactJsonObject::default(),
            ResultMeta::server_generated(server_info),
        ));
        let encoded = encode_result(&result);
        assert_eq!(
            encoded,
            r#"{"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"FastMCP","version":"0.1"}}}"#
        );
        let wire: serde_json::Value =
            serde_json::from_str(&encoded).expect("final result encoding is JSON");
        assert!(wire.get("serverInfo").is_none());
    }

    #[test]
    fn final_input_required_uses_retry_members_not_legacy_input() {
        let accepted = r#"{"resultType":"input_required","inputRequests":{"consent":{"type":"form"}},"requestState":"retry-7"}"#;
        let (decoded, diagnostic) = decode_peer_result(
            accepted,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("final retry result is admitted");
        assert_eq!(diagnostic, None);
        let DecodedResult::InputRequired(input_required) = &decoded else {
            panic!("input-required result");
        };
        assert_eq!(input_required.request_state(), Some("retry-7"));
        assert!(matches!(
            input_required
                .input_requests()
                .and_then(|requests| requests.get("consent")),
            Some(ExactJsonValue::Object(_))
        ));
        assert_eq!(encode_result(&decoded), accepted);

        let missing = r#"{"resultType":"input_required"}"#;
        let error = decode_peer_result(
            missing,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("input-required needs a retry member");
        assert_eq!(error.kind(), ResultDecodeErrorKind::MissingInputRequest);
        assert_eq!(error.path(), "$");

        let wrong_type =
            r#"{"resultType":"input_required","inputRequests":[],"requestState":"retry-7"}"#;
        let error = decode_peer_result(
            wrong_type,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("inputRequests must be an object");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
        assert_eq!(error.path(), "$.inputRequests");

        let legacy_input =
            r#"{"resultType":"input_required","input":{"type":"form"},"requestState":"retry-7"}"#;
        let error = decode_peer_result(
            legacy_input,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("the obsolete input field is not admitted in final input-required results");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
        assert_eq!(error.path(), "$.input");
    }

    #[test]
    fn result_unit_a_rejects_null_discriminator() {
        let accepted = r#"{"resultType":"complete","extension":{"count":1.20e+4}}"#;
        let (baseline, _) = decode_peer_result(
            accepted,
            ResultPeerEra::Legacy,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("baseline");
        let planted = r#"{"resultType":null,"extension":{"count":1.20e+4}}"#;
        let error = decode_peer_result(
            planted,
            ResultPeerEra::Legacy,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("only the discriminator dimension changed");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidDiscriminator);
        assert_eq!(error.path(), "$.resultType");
        let (reaccepted, _) = decode_peer_result(
            accepted,
            ResultPeerEra::Legacy,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("pristine input is unchanged by the rejection");
        let (DecodedResult::Complete(before), DecodedResult::Complete(after)) =
            (baseline, reaccepted)
        else {
            panic!("complete baseline");
        };
        assert_eq!(before.extras, after.extras);
        assert_eq!(
            before.extras.members().first().map(|member| &member.value),
            Some(&ExactJsonValue::Object(ExactJsonObject {
                members: vec![ExactJsonMember {
                    name: "count".to_owned(),
                    value: ExactJsonValue::Number("1.20e+4".to_owned())
                }]
            }))
        );
        assert_eq!(encode_result(&DecodedResult::Complete(before)), accepted);
    }

    #[test]
    fn rejected_extension_retains_its_raw_envelope() {
        let source = r#"{"before":true,"resultType":"example/extension","after":1.20e+4}"#;
        let error = decode_peer_result(
            source,
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect_err("the default policy must not activate an unclaimed extension");
        assert_eq!(error.kind(), ResultDecodeErrorKind::RejectedExtension);
        assert_eq!(error.path(), "$.resultType");
        let envelope = error
            .raw_envelope()
            .expect("rejected envelope is diagnostic data");
        assert_eq!(envelope.discriminator(), "example/extension");
        assert_eq!(
            envelope
                .members()
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>(),
            ["before", "resultType", "after"]
        );
        assert_eq!(
            envelope.members()[2].value,
            ExactJsonValue::Number("1.20e+4".to_owned())
        );
    }

    #[test]
    fn locally_authored_extras_use_the_bounded_exact_value_boundary() {
        let valid = UnknownResultMembers::try_new(
            vec![ExactJsonMember {
                name: "extension".to_owned(),
                value: ExactJsonValue::Number("123456789012345678901234567890".to_owned()),
            }],
            &["resultType", "_meta", "serverInfo"],
        )
        .expect("a bounded exact numeric lexeme is retained");
        assert_eq!(
            valid.members()[0].value,
            ExactJsonValue::Number("123456789012345678901234567890".to_owned())
        );

        let invalid = UnknownResultMembers::try_new(
            vec![ExactJsonMember {
                name: "extension".to_owned(),
                value: ExactJsonValue::Number("1.".to_owned()),
            }],
            &["resultType", "_meta", "serverInfo"],
        )
        .expect_err("an invalid numeric lexeme never enters an open-member result");
        assert_eq!(invalid.kind(), ResultDecodeErrorKind::InvalidJson);

        let collision = UnknownResultMembers::try_new(
            vec![ExactJsonMember {
                name: "resultType".to_owned(),
                value: ExactJsonValue::String("complete".to_owned()),
            }],
            &[],
        )
        .expect_err("a common discriminator can never be locally authored as an extra");
        assert_eq!(
            collision.kind(),
            ResultDecodeErrorKind::KnownMemberCollision
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    struct LookupResult {
        status: String,
        record: ExactJsonObject,
    }

    impl CompleteResultPayload for LookupResult {
        const KNOWN_MEMBER_NAMES: &'static [&'static str] = &["status", "record"];

        fn decode_known_members(
            members: &mut TypedCompleteMembers<'_>,
        ) -> Result<Self, ResultDecodeError> {
            let Some(ExactJsonValue::String(status)) = members.take("status")? else {
                return Err(ResultDecodeError::invalid_known_member("$.status"));
            };
            let Some(ExactJsonValue::Object(record)) = members.take("record")? else {
                return Err(ResultDecodeError::invalid_known_member("$.record"));
            };
            Ok(Self { status, record })
        }
    }

    #[test]
    fn result_unit_b_typed_decode_preserves_open_members() {
        let source = r#"{"resultType":"complete","status":"ready","record":{"id":123456789012345678901234567890},"opaque":{"null":null,"bool":true,"decimal":1.20e+4,"array":["kept"]}}"#;
        let (decoded, diagnostic) =
            decode_typed_complete::<LookupResult>(source, ResultPeerEra::Modern)
                .expect("selected complete members decode through the public result codec");
        assert_eq!(diagnostic, None);
        assert_eq!(decoded.payload.status, "ready");
        assert_eq!(
            decoded.payload.record.get("id"),
            Some(&ExactJsonValue::Number(
                "123456789012345678901234567890".to_owned()
            ))
        );
        assert_eq!(
            decoded
                .extras
                .members()
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>(),
            ["opaque"]
        );
        assert_eq!(
            decoded.extras.members().first().map(|member| &member.value),
            Some(&ExactJsonValue::Object(ExactJsonObject {
                members: vec![
                    ExactJsonMember {
                        name: "null".to_owned(),
                        value: ExactJsonValue::Null
                    },
                    ExactJsonMember {
                        name: "bool".to_owned(),
                        value: ExactJsonValue::Bool(true)
                    },
                    ExactJsonMember {
                        name: "decimal".to_owned(),
                        value: ExactJsonValue::Number("1.20e+4".to_owned())
                    },
                    ExactJsonMember {
                        name: "array".to_owned(),
                        value: ExactJsonValue::Array(vec![ExactJsonValue::String(
                            "kept".to_owned()
                        )])
                    }
                ]
            }))
        );
    }

    #[test]
    fn result_unit_b_typed_decode_rejects_wrong_known_kind() {
        let accepted = r#"{"resultType":"complete","status":"ready","record":{"id":123456789012345678901234567890},"opaque":{"decimal":1.20e+4}}"#;
        let (baseline, _) = decode_typed_complete::<LookupResult>(accepted, ResultPeerEra::Modern)
            .expect("baseline selected complete result");
        let planted = r#"{"resultType":"complete","status":false,"record":{"id":123456789012345678901234567890},"opaque":{"decimal":1.20e+4}}"#;
        let error = decode_typed_complete::<LookupResult>(planted, ResultPeerEra::Modern)
            .expect_err("only the selected status kind changed");
        assert_eq!(error.kind(), ResultDecodeErrorKind::InvalidKnownMember);
        assert_eq!(error.path(), "$.status");
        let (reaccepted, _) =
            decode_typed_complete::<LookupResult>(accepted, ResultPeerEra::Modern)
                .expect("the rejected peer document cannot mutate future typed decodes");
        assert_eq!(reaccepted.payload, baseline.payload);
        assert_eq!(reaccepted.extras, baseline.extras);
        assert_eq!(
            reaccepted
                .extras
                .members()
                .first()
                .map(|member| &member.value),
            Some(&ExactJsonValue::Object(ExactJsonObject {
                members: vec![ExactJsonMember {
                    name: "decimal".to_owned(),
                    value: ExactJsonValue::Number("1.20e+4".to_owned())
                }]
            }))
        );
    }

    #[test]
    fn server_generated_with_metadata_preserves_server_info_and_open_entries() {
        let server_info = Implementation::try_new("preserved-server", "2.0.0").unwrap();
        let open = OpenMetadata::try_from_entries([(
            "example.test/source".to_owned(),
            serde_json::json!({"approved": true}),
        )])
        .unwrap();
        let meta = ResultMeta::server_generated(server_info.clone()).with_metadata(open);
        assert_eq!(meta.final_server_info().unwrap(), Some(server_info));
        assert!(meta.metadata().get("example.test/source").is_some());
        assert!(
            meta.metadata()
                .get("io.modelcontextprotocol/serverInfo")
                .is_some()
        );

        let override_info = Implementation::try_new("explicit-server", "3.0.0").unwrap();
        let explicit = OpenMetadata::try_from_entries([
            (
                "io.modelcontextprotocol/serverInfo".to_owned(),
                serde_json::to_value(&override_info).unwrap(),
            ),
            ("example.test/extra".to_owned(), serde_json::json!("kept")),
        ])
        .unwrap();
        let overridden = ResultMeta::server_generated(
            Implementation::try_new("ignored-server", "1.0.0").unwrap(),
        )
        .with_metadata(explicit);
        assert_eq!(overridden.final_server_info().unwrap(), Some(override_info));
        assert!(overridden.metadata().get("example.test/extra").is_some());
    }
}
