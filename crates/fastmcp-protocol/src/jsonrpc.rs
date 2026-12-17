//! JSON-RPC 2.0 message types.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{self, Write};

use serde::de::Error as _;
use serde::ser::{Error as _, SerializeMap};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::common_types::{JsonInteger, SERDE_JSON_NUMBER_TOKEN, SERDE_JSON_RAW_VALUE_TOKEN};

/// The JSON-RPC version string. Used as a static reference to avoid allocations.
pub const JSONRPC_VERSION: &str = "2.0";

/// Maximum encoded bytes in one JSON-RPC string ID, including quotes.
pub const MAX_JSONRPC_STRING_ID_ENCODED_BYTES: usize = 256;

/// Default maximum nesting depth for raw JSON admission.
pub const MAX_RAW_JSON_NESTING_DEPTH: usize = 64;
/// Default maximum aggregate object members and array elements for raw JSON admission.
pub const MAX_RAW_JSON_CONTAINER_ENTRIES: usize = 100_000;
/// Maximum encoded bytes in one JSON number token before typed decoding.
pub const MAX_RAW_JSON_NUMBER_BYTES: usize = 4 * 1024;
/// Maximum aggregate encoded number bytes in one admitted JSON document.
pub const MAX_RAW_JSON_AGGREGATE_NUMBER_BYTES: usize = 256 * 1024;
/// Maximum absolute decimal exponent accepted by raw JSON admission.
pub const MAX_RAW_JSON_EXPONENT: usize = 10_000;

/// A stable reason why raw JSON was rejected before typed decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawJsonAdmissionError {
    DocumentTooLarge,
    InvalidUtf8,
    ByteOrderMark,
    InvalidSyntax,
    TopLevelBatch,
    TopLevelNotObject,
    DuplicateObjectMember,
    ReservedObjectMember,
    NestingTooDeep,
    TooManyContainerEntries,
    NumberTooLong,
    TooManyNumberBytes,
    ExponentTooLarge,
    TooManyDecodedStringBytes,
}

impl RawJsonAdmissionError {
    const fn message(self) -> &'static str {
        match self {
            Self::DocumentTooLarge => "JSON document exceeds the configured byte limit",
            Self::InvalidUtf8 => "JSON document is not strict UTF-8",
            Self::ByteOrderMark => "JSON document contains a UTF-8 byte-order mark",
            Self::InvalidSyntax => "invalid JSON syntax during raw admission",
            Self::TopLevelBatch => "JSON-RPC batch arrays are not supported",
            Self::TopLevelNotObject => "JSON-RPC top-level value must be an object",
            Self::DuplicateObjectMember => "duplicate JSON object member",
            Self::ReservedObjectMember => "JSON object member is reserved by the value decoder",
            Self::NestingTooDeep => "JSON nesting limit exceeded",
            Self::TooManyContainerEntries => "JSON container-entry limit exceeded",
            Self::NumberTooLong => "JSON number-token limit exceeded",
            Self::TooManyNumberBytes => "aggregate JSON number-byte limit exceeded",
            Self::ExponentTooLarge => "JSON exponent limit exceeded",
            Self::TooManyDecodedStringBytes => "decoded JSON string-byte limit exceeded",
        }
    }
}

impl std::fmt::Display for RawJsonAdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for RawJsonAdmissionError {}

/// Maximum retained bytes in one redacted raw-admission path segment.
pub const MAX_RAW_JSON_PATH_SEGMENT_BYTES: usize = 64;
/// Maximum rendered segments in one redacted raw-admission path.
pub const MAX_RAW_JSON_PATH_SEGMENTS: usize = 16;

/// Structural policy for the single top-level value a raw document may carry.
///
/// The bounded scanning pass itself is role-neutral: duplicate members,
/// depth, container entries, number lexemes, decoded string bytes, strict
/// UTF-8, and byte-order marks are enforced identically for every consumer.
/// Only the admitted top-level shape differs, so a security document is never
/// classified with JSON-RPC batch vocabulary and a JSON-RPC frame still
/// refuses a batch by name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawJsonTopLevel {
    /// One top-level JSON object. A top-level array is reported as
    /// [`RawJsonAdmissionError::TopLevelBatch`] because JSON-RPC ingress
    /// refuses batches deliberately and by name.
    JsonRpcObject,
    /// One top-level JSON object for a security-bearing document such as
    /// OAuth/OIDC/PRM/CIMD/DCR metadata, a token response, a JWKS or JWK, or
    /// a decoded compact-JWS protected header or claims set. A top-level
    /// array is an ordinary shape violation here, not a JSON-RPC batch.
    SecurityDocumentObject,
    /// One top-level JSON value of any kind, still fully bounded.
    AnyValue,
}

/// One structural step in a redacted raw-admission path.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RawJsonPathSegment {
    Member(String),
    Index(usize),
}

/// A raw admission failure together with the redacted structural path at
/// which the bounded scanner detected it.
///
/// The path names only structure: object member names are reduced to
/// `[A-Za-z0-9_.-]` with every other byte replaced by `*` and the segment
/// truncated to [`MAX_RAW_JSON_PATH_SEGMENT_BYTES`], and array steps carry
/// only their index. No admitted value, string content, or number lexeme is
/// ever reproduced, so a rejection diagnostic cannot leak the document that
/// caused it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawJsonAdmissionFailure {
    error: RawJsonAdmissionError,
    path: String,
}

impl RawJsonAdmissionFailure {
    /// Returns the stable structural reason the document was refused.
    #[must_use]
    pub const fn error(&self) -> RawJsonAdmissionError {
        self.error
    }

    /// Returns the redacted JSON-Pointer-style path of the refusal.
    ///
    /// The whole-document boundary — byte limit, byte-order mark, strict
    /// UTF-8, and top-level shape — reports the empty root path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    const fn at_root(error: RawJsonAdmissionError) -> Self {
        Self {
            error,
            path: String::new(),
        }
    }
}

impl std::fmt::Display for RawJsonAdmissionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            self.error.fmt(formatter)
        } else {
            write!(formatter, "{} at {}", self.error, self.path)
        }
    }
}

impl std::error::Error for RawJsonAdmissionFailure {}

impl From<RawJsonAdmissionFailure> for RawJsonAdmissionError {
    fn from(failure: RawJsonAdmissionFailure) -> Self {
        failure.error
    }
}

/// Admission failure for a complete strict JSON-RPC document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonRpcAdmissionError {
    /// The raw JSON boundary rejected the document before typed decoding.
    Raw(RawJsonAdmissionError),
    /// The raw document was valid JSON but not a valid JSON-RPC envelope.
    InvalidEnvelope,
}

impl std::fmt::Display for JsonRpcAdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Raw(error) => error.fmt(formatter),
            Self::InvalidEnvelope => formatter.write_str("invalid JSON-RPC envelope"),
        }
    }
}

impl std::error::Error for JsonRpcAdmissionError {}

/// Serializes one bounded wire value and checks the bytes before conversion
/// to a map could erase duplicate member names. The application serializer
/// is called once, including for custom Serialize implementations.
pub(crate) fn encode_admitted_json<T: Serialize + ?Sized>(
    value: &T,
    max: usize,
) -> Result<Vec<u8>, RawJsonAdmissionError> {
    let bytes = encode_bounded_json(value, max)?;
    admit_raw_json_document(&bytes, max, RawJsonTopLevel::AnyValue)
        .map_err(RawJsonAdmissionError::from)?;
    Ok(bytes)
}

/// Check a typed value before embedding it in a larger document. Measure the
/// original serialization so flattened duplicates remain visible to the scanner.
pub(crate) fn measure_admitted_value<T: Serialize + ?Sized>(
    value: &T,
    max: usize,
    enclosing_containers: usize,
) -> Result<RawJsonUsage, RawJsonAdmissionError> {
    let bytes = encode_bounded_json(value, max)?;
    scan_raw_json_document(
        &bytes,
        max,
        RawJsonTopLevel::AnyValue,
        ScanMode::SerdeValue(enclosing_containers),
    )
    .map_err(RawJsonAdmissionError::from)
}

fn encode_bounded_json<T: Serialize + ?Sized>(
    value: &T,
    max: usize,
) -> Result<Vec<u8>, RawJsonAdmissionError> {
    struct Buffer {
        bytes: Vec<u8>,
        max: usize,
        exceeded: bool,
    }
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.max.saturating_sub(self.bytes.len()) {
                self.exceeded = true;
                return Err(io::Error::other(
                    "JSON encoding exceeds the configured byte limit",
                ));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer {
        bytes: Vec::new(),
        max,
        exceeded: false,
    };
    if serde_json::to_writer(&mut buffer, value).is_err() {
        return Err(if buffer.exceeded {
            RawJsonAdmissionError::DocumentTooLarge
        } else {
            RawJsonAdmissionError::InvalidSyntax
        });
    }
    Ok(buffer.bytes)
}

/// Admit one complete raw JSON-RPC document before any typed decoding.
///
/// The caller chooses the document/body byte bound. The fixed structural
/// limits prevent duplicate-member ambiguity and bound recursive parsing,
/// decoded string bytes, and numeric lexemes before `serde_json` receives the
/// document. Only one top-level object is admitted; JSON-RPC batch arrays are
/// rejected deliberately. Member names that would let the value decoder
/// reinterpret an object as a scalar are refused before materialization.
pub fn admit_raw_jsonrpc_document(
    bytes: &[u8],
    document_byte_limit: usize,
) -> Result<(), RawJsonAdmissionError> {
    admit_raw_json_for_value(bytes, document_byte_limit, RawJsonTopLevel::JsonRpcObject)
        .map_err(RawJsonAdmissionFailure::into)
}

/// One top-level member of an admitted JSON-RPC envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawJsonRpcEnvelopeMember {
    /// The member name after JSON string unescaping.
    pub name: String,
    /// The byte span of the member's value token in the admitted document,
    /// excluding the whitespace around it.
    pub value: std::ops::Range<usize>,
}

/// Admits a raw JSON-RPC document exactly as [`admit_raw_jsonrpc_document`]
/// does and returns its top-level members in document order.
///
/// Recording the envelope during the one authoritative pass lets a caller
/// classify the message without scanning the document a second time.
pub fn admit_raw_jsonrpc_envelope(
    bytes: &[u8],
    document_byte_limit: usize,
) -> Result<Vec<RawJsonRpcEnvelopeMember>, RawJsonAdmissionError> {
    let mut members = Vec::new();
    scan_raw_json_document(
        bytes,
        document_byte_limit,
        RawJsonTopLevel::JsonRpcObject,
        ScanMode::Envelope(&mut members),
    )?;
    Ok(members)
}

/// A complete frame and the root member spans checked against those exact bytes.
/// Keep the two together so a transport can classify the frame and decode
/// parameters and results without admitting their bytes a second time.
pub struct AdmittedJsonRpcEnvelope<'a> {
    bytes: &'a [u8],
    members: Vec<RawJsonRpcEnvelopeMember>,
}

impl<'a> AdmittedJsonRpcEnvelope<'a> {
    /// Admits a single JSON-RPC object. Its typed shape is checked at decode.
    ///
    /// # Errors
    ///
    /// Returns the same raw refusal as [`admit_raw_jsonrpc_envelope`].
    pub fn new(bytes: &'a [u8], limit: usize) -> Result<Self, RawJsonAdmissionError> {
        Ok(Self {
            bytes,
            members: admit_raw_jsonrpc_envelope(bytes, limit)?,
        })
    }

    /// Returns the unique, decoded root names and their original value spans.
    #[must_use]
    pub fn members(&self) -> &[RawJsonRpcEnvelopeMember] {
        &self.members
    }

    /// Decodes the request and borrows its exact parameter token, if present.
    /// The attachment rule of [`JsonRpcRequest::decode_strict_with_raw_params`]
    /// applies if the caller retains that source.
    ///
    /// # Errors
    ///
    /// Returns a typed decoding error for an invalid request.
    pub fn decode_request(&self) -> Result<(JsonRpcRequest, Option<&'a str>), serde_json::Error> {
        let wire: JsonRpcRequestRawWire<&RawValue> = serde_json::from_slice(self.bytes)?;
        let source = wire.params.map(RawValue::get);
        Ok((wire.into_request()?, source))
    }

    /// Decodes the response and borrows its exact success token, including null.
    ///
    /// # Errors
    ///
    /// Returns a typed decoding error for an invalid response.
    pub fn decode_response(&self) -> Result<(JsonRpcResponse, Option<&'a str>), serde_json::Error> {
        let wire: JsonRpcResponseWire<&RawValue> = serde_json::from_slice(self.bytes)?;
        let source = wire.result.map(RawValue::get);
        Ok((wire.into_response()?, source))
    }

    /// Owns the exact result token alongside the response for use after the
    /// original transport buffer is reused.
    ///
    /// # Errors
    ///
    /// Returns the same error as [`Self::decode_response`].
    pub fn decode_response_admission(&self) -> Result<JsonRpcResponseAdmission, serde_json::Error> {
        let (response, source) = self.decode_response()?;
        Ok(JsonRpcResponseAdmission {
            response,
            raw_result: source.map(str::to_owned),
        })
    }

    /// Decodes a request with its original parameters or a response with its
    /// original success result. Errors and missing parameters have no token.
    ///
    /// # Errors
    ///
    /// Returns a typed decoding error for an invalid envelope.
    pub fn decode_message(&self) -> Result<(JsonRpcMessage, Option<&'a str>), serde_json::Error> {
        if self.members.iter().any(|member| member.name == "method") {
            self.decode_request()
                .map(|(request, source)| (JsonRpcMessage::Request(request), source))
        } else {
            self.decode_response()
                .map(|(response, source)| (JsonRpcMessage::Response(response), source))
        }
    }
}

#[inline]
const fn swar_has_zero_byte(word: u64) -> bool {
    (word.wrapping_sub(0x0101_0101_0101_0101) & !word & 0x8080_8080_8080_8080) != 0
}

#[inline]
const fn swar_has_json_string_special(word: u64) -> bool {
    let has_control =
        (word.wrapping_sub(0x2020_2020_2020_2020) & !word & 0x8080_8080_8080_8080) != 0;
    let has_quote = swar_has_zero_byte(word ^ 0x2222_2222_2222_2222);
    let has_backslash = swar_has_zero_byte(word ^ 0x5c5c_5c5c_5c5c_5c5c);
    has_control || has_quote || has_backslash
}

fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    let splat = u64::from_ne_bytes([needle; 8]);
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        let word = u64::from_ne_bytes(*chunk);
        if swar_has_zero_byte(word ^ splat) {
            let base = chunk_index * 8;
            for (offset, &byte) in chunk.iter().enumerate() {
                if byte == needle {
                    return Some(base + offset);
                }
            }
        }
    }
    let base = chunks.len() * 8;
    for (offset, &byte) in remainder.iter().enumerate() {
        if byte == needle {
            return Some(base + offset);
        }
    }
    None
}

fn find_json_string_special(bytes: &[u8]) -> Option<usize> {
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        let word = u64::from_ne_bytes(*chunk);
        if swar_has_json_string_special(word) {
            let base = chunk_index * 8;
            for (offset, &byte) in chunk.iter().enumerate() {
                if byte < 0x20 || byte == b'"' || byte == b'\\' {
                    return Some(base + offset);
                }
            }
        }
    }
    let base = chunks.len() * 8;
    for (offset, &byte) in remainder.iter().enumerate() {
        if byte < 0x20 || byte == b'"' || byte == b'\\' {
            return Some(base + offset);
        }
    }
    None
}

/// Whether the UTF-8 byte-order mark occurs anywhere in `bytes`. This is the
/// predicate of comparing every three-byte window, found by seeking the mark's
/// lead byte; the windowed comparison cost more than the admission scan itself.
fn contains_byte_order_mark(bytes: &[u8]) -> bool {
    const BYTE_ORDER_MARK: [u8; 3] = [0xef, 0xbb, 0xbf];
    let mut rest = bytes;
    while let Some(lead) = find_byte(rest, BYTE_ORDER_MARK[0]) {
        if rest[lead..].starts_with(&BYTE_ORDER_MARK) {
            return true;
        }
        rest = &rest[lead + 1..];
    }
    false
}

/// Admit one complete raw JSON document for structural consumers.
///
/// For decoding through `serde_json::Value`, use [`admit_raw_json_for_value`]
/// so private decoder tokens cannot change the type of an object.
///
/// This is the single bounded streaming pass every FastMCP JSON consumer
/// shares. It is deliberately not a JSON-RPC-only serde hook: the caller
/// selects the document byte bound and the admitted top-level shape, and
/// every other rule — duplicate object members at every nesting level,
/// nesting depth, aggregate container entries, per-number and aggregate
/// numeric lexeme bytes, absolute exponent, decoded string bytes, strict
/// UTF-8, and byte-order-mark rejection — is identical for JSON-RPC
/// envelopes and for security-bearing documents such as OAuth/OIDC/PRM/CIMD/
/// DCR metadata, token responses, JWKS and JWK documents, and decoded
/// compact-JWS protected headers and claim sets.
///
/// Refusals carry a redacted structural path so two consumers of the same
/// document receive the same stable diagnostic without either of them
/// reproducing admitted content.
pub fn admit_raw_json_document(
    bytes: &[u8],
    document_byte_limit: usize,
    top_level: RawJsonTopLevel,
) -> Result<(), RawJsonAdmissionFailure> {
    scan_raw_json_document(bytes, document_byte_limit, top_level, ScanMode::Document).map(|_| ())
}

/// Apply raw admission before materializing a document through `serde_json::Value`.
/// With arbitrary precision and raw values enabled, the decoder can interpret
/// an object with a private member name as a number or another JSON value.
/// Reject these names in any position because rewriting may reorder members.
pub fn admit_raw_json_for_value(
    bytes: &[u8],
    document_byte_limit: usize,
    top_level: RawJsonTopLevel,
) -> Result<(), RawJsonAdmissionFailure> {
    scan_raw_json_document(
        bytes,
        document_byte_limit,
        top_level,
        ScanMode::SerdeValue(0),
    )
    .map(|_| ())
}

/// Additive costs of an admitted value, excluding its containing key or array slot.
#[derive(Clone, Copy)]
pub(crate) struct RawJsonUsage {
    pub(crate) bytes: usize,
    pub(crate) entries: usize,
    pub(crate) number_bytes: usize,
}

enum ScanMode<'a> {
    Document,
    Envelope(&'a mut Vec<RawJsonRpcEnvelopeMember>),
    // Number of enclosing containers outside this value's source.
    SerdeValue(usize),
}

fn scan_raw_json_document(
    bytes: &[u8],
    document_byte_limit: usize,
    top_level: RawJsonTopLevel,
    mode: ScanMode<'_>,
) -> Result<RawJsonUsage, RawJsonAdmissionFailure> {
    if bytes.len() > document_byte_limit {
        return Err(RawJsonAdmissionFailure::at_root(
            RawJsonAdmissionError::DocumentTooLarge,
        ));
    }
    if contains_byte_order_mark(bytes) {
        return Err(RawJsonAdmissionFailure::at_root(
            RawJsonAdmissionError::ByteOrderMark,
        ));
    }
    let Ok(input) = std::str::from_utf8(bytes) else {
        return Err(RawJsonAdmissionFailure::at_root(
            RawJsonAdmissionError::InvalidUtf8,
        ));
    };
    let mut scanner = RawJsonScanner::new(input, document_byte_limit, mode);
    scanner.skip_whitespace();
    let scanned = match (scanner.peek(), top_level) {
        // Standalone body tokens inherit the surrounding envelope depth
        // even when the token itself starts with an object.
        (Some(_), RawJsonTopLevel::AnyValue) => {
            let depth = match scanner.mode {
                ScanMode::SerdeValue(depth) => depth,
                _ => 0,
            };
            scanner.parse_value(depth)
        }
        (Some(b'{'), _) => scanner.parse_object(0),
        (Some(b'['), RawJsonTopLevel::JsonRpcObject) => {
            return Err(RawJsonAdmissionFailure::at_root(
                RawJsonAdmissionError::TopLevelBatch,
            ));
        }
        _ => {
            return Err(RawJsonAdmissionFailure::at_root(
                RawJsonAdmissionError::TopLevelNotObject,
            ));
        }
    };
    if let Err(error) = scanned {
        return Err(scanner.failure(error));
    }
    scanner.skip_whitespace();
    if scanner.position != scanner.bytes.len() {
        return Err(RawJsonAdmissionFailure::at_root(
            RawJsonAdmissionError::InvalidSyntax,
        ));
    }
    Ok(RawJsonUsage {
        bytes: bytes.len(),
        entries: scanner.container_entries,
        number_bytes: scanner.number_bytes,
    })
}

/// Decode a complete JSON-RPC message only after raw-document admission.
pub fn decode_strict_jsonrpc_message(
    bytes: &[u8],
    document_byte_limit: usize,
) -> Result<JsonRpcMessage, JsonRpcAdmissionError> {
    JsonRpcMessage::decode_strict_with_source(bytes, document_byte_limit)
        .map(|(message, _)| message)
}

impl JsonRpcRequest {
    /// Strictly decodes one request while retaining an exact parameter-source
    /// sidecar for method-specific ingress decoding.
    ///
    /// The returned `String`, when present, is the exact JSON source of the
    /// request's `params` member. Ingress keeps it separate from the mutable
    /// routing view. A consumer may only attach this source to the returned
    /// request after comparing its
    /// materialized `params` value; final core dispatch performs that equality
    /// check before it uses the raw source.
    ///
    /// This applies the same bounded raw-document admission as
    /// [`decode_strict_jsonrpc_message`], including duplicate-member
    /// rejection, before producing either the typed request or its sidecar.
    pub fn decode_strict_with_raw_params(
        bytes: &[u8],
        document_byte_limit: usize,
    ) -> Result<(Self, Option<String>), JsonRpcAdmissionError> {
        let frame = AdmittedJsonRpcEnvelope::new(bytes, document_byte_limit)
            .map_err(JsonRpcAdmissionError::Raw)?;
        frame
            .decode_request()
            .map(|(request, source)| (request, source.map(str::to_owned)))
            .map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)
    }

    /// Performs exactly this type's `Deserialize` decode of one document and
    /// also returns the exact JSON source of its `params` member from that
    /// same decode.
    ///
    /// It checks the parameter value before materializing it, but does not
    /// apply whole-document admission. For complete frames prefer
    /// [`AdmittedJsonRpcEnvelope::decode_request`]. The attachment rule of
    /// [`Self::decode_strict_with_raw_params`] applies to the returned source.
    ///
    /// # Errors
    ///
    /// Returns the error `serde_json::from_slice::<JsonRpcRequest>` returns
    /// for the same bytes.
    pub fn decode_retaining_raw_params(
        bytes: &[u8],
    ) -> Result<(Self, Option<String>), serde_json::Error> {
        let wire: JsonRpcRequestRawWire<&RawValue> = serde_json::from_slice(bytes)?;
        admit_body(wire.params).map_err(<serde_json::Error as serde::de::Error>::custom)?;
        let source = wire.params.map(RawValue::get);
        Ok((wire.into_request()?, source.map(str::to_owned)))
    }
}

/// One strictly admitted JSON-RPC response paired with the exact source JSON
/// of its result member.
///
/// `raw_result` is absent for an error response and present even when a success
/// result is the explicit JSON value `null`. It is retained only for local
/// method-specific result decoding; the public [`JsonRpcResponse`] remains
/// unchanged and existing typed transport APIs keep their established shape.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponseAdmission {
    response: JsonRpcResponse,
    raw_result: Option<String>,
}

impl JsonRpcResponseAdmission {
    /// Returns the ordinary typed response.
    #[must_use]
    pub const fn response(&self) -> &JsonRpcResponse {
        &self.response
    }

    /// Returns the exact result-member source JSON, including member order and
    /// number lexemes, when the response is successful.
    #[must_use]
    pub fn raw_result(&self) -> Option<&str> {
        self.raw_result.as_deref()
    }

    /// Splits this admission into its typed response and exact result source.
    #[must_use]
    pub fn into_parts(self) -> (JsonRpcResponse, Option<String>) {
        (self.response, self.raw_result)
    }
}

/// Strictly decodes one JSON-RPC response while retaining its exact result
/// member source for the final result algebra.
///
/// This applies the same bounded raw-document admission as
/// [`decode_strict_jsonrpc_message`]. Callers that already decoded a frame may
/// compare the returned typed response with that first decode before attaching
/// `raw_result` to its correlation owner.
pub fn decode_strict_jsonrpc_response(
    bytes: &[u8],
    document_byte_limit: usize,
) -> Result<JsonRpcResponseAdmission, JsonRpcAdmissionError> {
    let frame = AdmittedJsonRpcEnvelope::new(bytes, document_byte_limit)
        .map_err(JsonRpcAdmissionError::Raw)?;
    frame
        .decode_response_admission()
        .map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)
}

struct RawJsonScanner<'a, 'm> {
    input: &'a str,
    bytes: &'a [u8],
    position: usize,
    container_entries: usize,
    number_bytes: usize,
    decoded_string_bytes: usize,
    decoded_string_byte_limit: usize,
    path: Vec<RawJsonPathSegment>,
    mode: ScanMode<'m>,
}

impl<'a, 'm> RawJsonScanner<'a, 'm> {
    fn new(input: &'a str, decoded_string_byte_limit: usize, mode: ScanMode<'m>) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            position: 0,
            container_entries: 0,
            number_bytes: 0,
            decoded_string_bytes: 0,
            decoded_string_byte_limit,
            path: Vec::new(),
            mode,
        }
    }

    /// Renders the structural path held at the moment of refusal.
    ///
    /// The scanner unwinds by returning early, so the stack still describes
    /// the failing position when this runs.
    fn failure(&self, error: RawJsonAdmissionError) -> RawJsonAdmissionFailure {
        RawJsonAdmissionFailure {
            error,
            path: redact_raw_json_path(&self.path),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), RawJsonAdmissionError> {
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string(false).map(|_| ()),
            Some(b't') => self.parse_literal(b"true"),
            Some(b'f') => self.parse_literal(b"false"),
            Some(b'n') => self.parse_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(RawJsonAdmissionError::InvalidSyntax),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), RawJsonAdmissionError> {
        let nested_depth = self.enter_container(depth)?;
        self.position += 1;
        self.skip_whitespace();
        if self.consume(b'}') {
            return Ok(());
        }

        let mut names = BTreeSet::new();
        loop {
            self.charge_container_entry()?;
            let name = self
                .parse_string(true)?
                .ok_or(RawJsonAdmissionError::InvalidSyntax)?;
            // The member joins the path before the duplicate check so a
            // refusal names the member it refused, and stays on the path for
            // the whole member value so a nested refusal is located exactly.
            self.path.push(RawJsonPathSegment::Member(name.clone()));
            if matches!(self.mode, ScanMode::SerdeValue(_) | ScanMode::Envelope(_))
                && reserved_value_member(&name)
            {
                return Err(RawJsonAdmissionError::ReservedObjectMember);
            }
            if !names.insert(name) {
                return Err(RawJsonAdmissionError::DuplicateObjectMember);
            }
            self.skip_whitespace();
            if !self.consume(b':') {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            self.skip_whitespace();
            let value_start = self.position;
            self.parse_value(nested_depth)?;
            let member = self.path.pop();
            if depth == 0
                && let (ScanMode::Envelope(members), Some(RawJsonPathSegment::Member(name))) =
                    (&mut self.mode, member)
            {
                members.push(RawJsonRpcEnvelopeMember {
                    name,
                    value: value_start..self.position,
                });
            }
            self.skip_whitespace();
            if self.consume(b'}') {
                return Ok(());
            }
            if !self.consume(b',') {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            self.skip_whitespace();
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), RawJsonAdmissionError> {
        let nested_depth = self.enter_container(depth)?;
        self.position += 1;
        self.skip_whitespace();
        if self.consume(b']') {
            return Ok(());
        }
        let mut index = 0_usize;
        loop {
            self.charge_container_entry()?;
            self.path.push(RawJsonPathSegment::Index(index));
            self.parse_value(nested_depth)?;
            self.path.pop();
            index = index.saturating_add(1);
            self.skip_whitespace();
            if self.consume(b']') {
                return Ok(());
            }
            if !self.consume(b',') {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            self.skip_whitespace();
        }
    }

    fn enter_container(&self, depth: usize) -> Result<usize, RawJsonAdmissionError> {
        let nested_depth = depth
            .checked_add(1)
            .ok_or(RawJsonAdmissionError::NestingTooDeep)?;
        if nested_depth > MAX_RAW_JSON_NESTING_DEPTH {
            Err(RawJsonAdmissionError::NestingTooDeep)
        } else {
            Ok(nested_depth)
        }
    }

    fn charge_container_entry(&mut self) -> Result<(), RawJsonAdmissionError> {
        self.container_entries = self
            .container_entries
            .checked_add(1)
            .ok_or(RawJsonAdmissionError::TooManyContainerEntries)?;
        if self.container_entries > MAX_RAW_JSON_CONTAINER_ENTRIES {
            Err(RawJsonAdmissionError::TooManyContainerEntries)
        } else {
            Ok(())
        }
    }

    fn parse_string(&mut self, capture: bool) -> Result<Option<String>, RawJsonAdmissionError> {
        if !self.consume(b'"') {
            return Err(RawJsonAdmissionError::InvalidSyntax);
        }
        let mut decoded = capture.then(String::new);
        loop {
            let start = self.position;
            let rest = &self.bytes[start..];
            // Scan an entire unescaped, non-control run in bulk. `self.input`
            // is already valid UTF-8, and every JSON string delimiter/control
            // byte (`"`, `\`, 0x00..=0x1f) is a single-byte ASCII scalar, so
            // any matching run ends on a UTF-8 boundary with equal decoded length.
            let Some(run_len) = find_json_string_special(rest) else {
                // Preserve exact error precedence: an unterminated string whose
                // scanned prefix already exceeds the decoded string budget must
                // still report TooManyDecodedStringBytes rather than InvalidSyntax.
                self.charge_string_bytes(rest.len())?;
                return Err(RawJsonAdmissionError::InvalidSyntax);
            };
            if run_len > 0 {
                self.position = start + run_len;
                self.charge_string_bytes(run_len)?;
                if let Some(value) = decoded.as_mut() {
                    value.push_str(&self.input[start..self.position]);
                }
            }
            match self.bytes[self.position] {
                b'"' => {
                    self.position += 1;
                    return Ok(decoded);
                }
                b'\\' => {
                    self.position += 1;
                    let character = self.parse_escape()?;
                    self.charge_string_bytes(character.len_utf8())?;
                    if let Some(value) = decoded.as_mut() {
                        value.push(character);
                    }
                }
                _ => return Err(RawJsonAdmissionError::InvalidSyntax),
            }
        }
    }

    fn parse_escape(&mut self) -> Result<char, RawJsonAdmissionError> {
        let escape = self.peek().ok_or(RawJsonAdmissionError::InvalidSyntax)?;
        self.position += 1;
        match escape {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.parse_unicode_escape(),
            _ => Err(RawJsonAdmissionError::InvalidSyntax),
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, RawJsonAdmissionError> {
        let first = self.parse_hex_quad()?;
        let scalar = if (0xd800..=0xdbff).contains(&first) {
            if !self.consume(b'\\') || !self.consume(b'u') {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            let second = self.parse_hex_quad()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            0x1_0000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second) - 0xdc00
        } else if (0xdc00..=0xdfff).contains(&first) {
            return Err(RawJsonAdmissionError::InvalidSyntax);
        } else {
            u32::from(first)
        };
        char::from_u32(scalar).ok_or(RawJsonAdmissionError::InvalidSyntax)
    }

    fn parse_hex_quad(&mut self) -> Result<u16, RawJsonAdmissionError> {
        let end = self
            .position
            .checked_add(4)
            .ok_or(RawJsonAdmissionError::InvalidSyntax)?;
        let digits = self
            .bytes
            .get(self.position..end)
            .ok_or(RawJsonAdmissionError::InvalidSyntax)?;
        let mut value = 0_u16;
        for digit in digits {
            let nibble = match digit {
                b'0'..=b'9' => u16::from(*digit - b'0'),
                b'a'..=b'f' => u16::from(*digit - b'a' + 10),
                b'A'..=b'F' => u16::from(*digit - b'A' + 10),
                _ => return Err(RawJsonAdmissionError::InvalidSyntax),
            };
            value = (value << 4) | nibble;
        }
        self.position = end;
        Ok(value)
    }

    fn parse_literal(&mut self, literal: &[u8]) -> Result<(), RawJsonAdmissionError> {
        let end = self
            .position
            .checked_add(literal.len())
            .ok_or(RawJsonAdmissionError::InvalidSyntax)?;
        if self.bytes.get(self.position..end) == Some(literal) {
            self.position = end;
            Ok(())
        } else {
            Err(RawJsonAdmissionError::InvalidSyntax)
        }
    }

    fn parse_number(&mut self) -> Result<(), RawJsonAdmissionError> {
        let start = self.position;
        self.consume(b'-');
        match self.peek() {
            Some(b'0') => {
                self.position += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(RawJsonAdmissionError::InvalidSyntax);
                }
            }
            Some(b'1'..=b'9') => {
                self.position += 1;
                self.consume_digits();
            }
            _ => return Err(RawJsonAdmissionError::InvalidSyntax),
        }
        if self.consume(b'.') {
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            self.consume_digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            let exponent_start = self.position;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(RawJsonAdmissionError::InvalidSyntax);
            }
            self.consume_digits();
            if exponent_exceeds_raw_limit(&self.bytes[exponent_start..self.position]) {
                return Err(RawJsonAdmissionError::ExponentTooLarge);
            }
        }
        let length = self.position - start;
        if length > MAX_RAW_JSON_NUMBER_BYTES {
            return Err(RawJsonAdmissionError::NumberTooLong);
        }
        self.number_bytes = self
            .number_bytes
            .checked_add(length)
            .ok_or(RawJsonAdmissionError::TooManyNumberBytes)?;
        if self.number_bytes > MAX_RAW_JSON_AGGREGATE_NUMBER_BYTES {
            Err(RawJsonAdmissionError::TooManyNumberBytes)
        } else {
            Ok(())
        }
    }

    fn consume_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
    }
    fn charge_string_bytes(&mut self, bytes: usize) -> Result<(), RawJsonAdmissionError> {
        self.decoded_string_bytes = self
            .decoded_string_bytes
            .checked_add(bytes)
            .ok_or(RawJsonAdmissionError::TooManyDecodedStringBytes)?;
        if self.decoded_string_bytes > self.decoded_string_byte_limit {
            Err(RawJsonAdmissionError::TooManyDecodedStringBytes)
        } else {
            Ok(())
        }
    }
    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.position += 1;
        }
    }
    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }
}

/// Renders a scanner path as a redacted JSON-Pointer-style string.
///
/// Only structure survives. An object member keeps `[A-Za-z0-9_.-]` and every
/// other byte becomes `*`, so an attacker-chosen member name can neither
/// smuggle content into a log line nor change the shape of the diagnostic.
/// Segment and path lengths are bounded, and array steps carry only indices.
fn redact_raw_json_path(path: &[RawJsonPathSegment]) -> String {
    let mut rendered = String::new();
    for segment in path.iter().take(MAX_RAW_JSON_PATH_SEGMENTS) {
        rendered.push('/');
        match segment {
            RawJsonPathSegment::Member(name) => {
                // `retained` counts CHARACTERS and is compared against a BYTE
                // budget. That is correct here only because every branch below
                // pushes exactly one ASCII byte: the first is guarded to ASCII
                // alphanumerics plus `_ . -`, and the second is a literal '*'.
                // So character count and byte count are equal for this loop.
                //
                // The equivalence is invisible from the constant's name and
                // depends on the sanitiser immediately below. If either branch
                // ever pushes a multi-byte character -- a Unicode replacement
                // or an ellipsis, say -- this stops bounding bytes and the
                // truncation boundary moves silently. Count bytes explicitly if
                // that happens; do not widen the budget.
                for (retained, character) in name.chars().enumerate() {
                    if retained >= MAX_RAW_JSON_PATH_SEGMENT_BYTES {
                        rendered.push('~');
                        break;
                    }
                    if character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-') {
                        rendered.push(character);
                    } else {
                        rendered.push('*');
                    }
                }
            }
            RawJsonPathSegment::Index(index) => {
                rendered.push_str(&index.to_string());
            }
        }
    }
    if path.len() > MAX_RAW_JSON_PATH_SEGMENTS {
        rendered.push_str("/~");
    }
    rendered
}

fn exponent_exceeds_raw_limit(digits: &[u8]) -> bool {
    let first_significant = digits
        .iter()
        .position(|digit| *digit != b'0')
        .unwrap_or(digits.len());
    let significant = &digits[first_significant..];
    significant.len() > 5
        || significant.iter().fold(0_usize, |value, digit| {
            value * 10 + usize::from(*digit - b'0')
        }) > MAX_RAW_JSON_EXPONENT
}

/// Serializes the jsonrpc version field.
fn serialize_jsonrpc_version<S>(value: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if value == JSONRPC_VERSION {
        serializer.serialize_str(JSONRPC_VERSION)
    } else {
        Err(S::Error::custom("jsonrpc must be exactly \"2.0\""))
    }
}

/// Deserializes the required JSON-RPC version, rejecting every value but
/// exactly `"2.0"`.
fn deserialize_jsonrpc_version<'de, D>(deserializer: D) -> Result<Cow<'static, str>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Cow<'de, str> = Cow::deserialize(deserializer)?;
    if s == JSONRPC_VERSION {
        Ok(Cow::Borrowed(JSONRPC_VERSION))
    } else {
        Err(D::Error::custom("jsonrpc must be exactly \"2.0\""))
    }
}

/// JSON-RPC request ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequestId {
    /// Integer ID.
    Number(i64),
    /// An arbitrary-precision mathematical-integer ID preserving its admitted
    /// JSON number lexeme for an exact response echo.
    Integer(String),
    /// String ID.
    String(String),
}

/// Canonical map/registry key for a JSON-RPC request ID.
///
/// Numeric spellings are normalized by exact mathematical value; string IDs
/// remain byte-for-byte distinct from numeric IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CorrelationKey {
    /// A string request ID, retained byte-for-byte.
    String(String),
    /// A canonical decimal mathematical-integer value.
    Integer(String),
}

impl RequestId {
    /// Verifies that this ID can be represented within the JSON-RPC wire
    /// limits enforced by this crate.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid integer lexeme or a string ID whose
    /// canonical JSON encoding exceeds
    /// [`MAX_JSONRPC_STRING_ID_ENCODED_BYTES`]. Raw decoders must additionally
    /// enforce the byte length of the received token before escape decoding.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::String(value)
                if encoded_json_string_len(value) > MAX_JSONRPC_STRING_ID_ENCODED_BYTES =>
            {
                return Err("JSON-RPC string id exceeds byte limit");
            }
            Self::Integer(lexeme) if !is_mathematical_integer(lexeme) => {
                return Err("JSON-RPC numeric id must be a mathematical integer");
            }
            _ => {}
        }
        Ok(())
    }

    /// Produces the canonical key used by request registries and correlation.
    pub fn correlation_key(&self) -> Result<CorrelationKey, &'static str> {
        self.validate()?;
        match self {
            Self::Number(value) => Ok(CorrelationKey::Integer(value.to_string())),
            Self::Integer(lexeme) => Ok(CorrelationKey::Integer(canonical_integer_lexeme(lexeme))),
            Self::String(value) => Ok(CorrelationKey::String(value.clone())),
        }
    }

    /// Returns whether two wire IDs identify the same JSON-RPC request.
    ///
    /// Numeric spellings compare by exact mathematical-integer value, while a
    /// string remains distinct from every numeric ID.
    #[must_use]
    pub fn correlates_with(&self, other: &Self) -> bool {
        matches!(
            (self.correlation_key(), other.correlation_key()),
            (Ok(left), Ok(right)) if left == right
        )
    }
}

impl Serialize for RequestId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate().map_err(S::Error::custom)?;
        match self {
            Self::Number(number) => serializer.serialize_i64(*number),
            // Going through Number would rewrite e.g. 1E0 as 1e+0.
            Self::Integer(lexeme) => serde_json::from_str::<&RawValue>(lexeme)
                .map_err(S::Error::custom)?
                .serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
        }
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Inspect the original token before the arbitrary-precision Value
        // decoder can interpret an object as a number. The wire limit also
        // applies before a long escape sequence becomes a short string.
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        let token = raw.get();
        match token.as_bytes().first().copied() {
            Some(b'-' | b'0'..=b'9') => {
                if token != "-0"
                    && let Ok(value) = token.parse::<i64>()
                {
                    Ok(Self::Number(value))
                } else if is_mathematical_integer(token) {
                    Ok(Self::Integer(token.to_owned()))
                } else {
                    Err(D::Error::custom(
                        "JSON-RPC numeric id must be a mathematical integer",
                    ))
                }
            }
            Some(b'"') => {
                if token.len() > MAX_JSONRPC_STRING_ID_ENCODED_BYTES {
                    return Err(D::Error::custom(
                        "JSON-RPC string id exceeds raw encoded byte limit",
                    ));
                }
                let value = serde_json::from_str(token).map_err(D::Error::custom)?;
                let id = Self::String(value);
                id.validate().map_err(D::Error::custom)?;
                Ok(id)
            }
            _ => Err(D::Error::custom(
                "JSON-RPC id must be a string or mathematical integer",
            )),
        }
    }
}

fn is_mathematical_integer(lexeme: &str) -> bool {
    if lexeme.len() > MAX_RAW_JSON_NUMBER_BYTES {
        return false;
    }
    let bytes = lexeme.as_bytes();
    let mut index = usize::from(matches!(bytes.first(), Some(b'-')));
    if index == bytes.len() {
        return false;
    }
    let integer_start = index;
    if bytes.get(index) == Some(&b'0') {
        index += 1;
        if matches!(bytes.get(index), Some(b'0'..=b'9')) {
            return false;
        }
    } else if matches!(bytes.get(index), Some(b'1'..=b'9')) {
        index += 1;
        while matches!(bytes.get(index), Some(b'0'..=b'9')) {
            index += 1;
        }
    } else {
        return false;
    }
    let mut fraction_digits = 0_usize;
    let mut trailing_zeroes = 0_usize;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while matches!(bytes.get(index), Some(b'0'..=b'9')) {
            index += 1;
        }
        fraction_digits = index - fraction_start;
        if fraction_digits == 0 {
            return false;
        }
    }
    let coefficient_end = index;
    let coefficient = &bytes[integer_start..coefficient_end];
    for digit in coefficient.iter().rev() {
        if *digit == b'0' {
            trailing_zeroes += 1;
        } else if *digit != b'.' {
            break;
        }
    }
    let exponent = if matches!(bytes.get(index), Some(b'e' | b'E')) {
        index += 1;
        let negative = if bytes.get(index) == Some(&b'-') {
            index += 1;
            true
        } else {
            if bytes.get(index) == Some(&b'+') {
                index += 1;
            }
            false
        };
        let exponent_start = index;
        while matches!(bytes.get(index), Some(b'0'..=b'9')) {
            index += 1;
        }
        if index == exponent_start || index != bytes.len() {
            return false;
        }
        let magnitude = std::str::from_utf8(&bytes[exponent_start..index])
            .ok()
            .and_then(|value| value.parse::<i64>().ok());
        match magnitude {
            Some(value) if value <= MAX_RAW_JSON_EXPONENT as i64 && negative => -value,
            Some(value) if value <= MAX_RAW_JSON_EXPONENT as i64 => value,
            _ => return false,
        }
    } else {
        if index != bytes.len() {
            return false;
        }
        0
    };
    let scale = i64::try_from(fraction_digits).unwrap_or(i64::MAX) - exponent;
    coefficient.iter().all(|digit| matches!(digit, b'0' | b'.'))
        || scale <= 0
        || usize::try_from(scale).is_ok_and(|required_zeroes| trailing_zeroes >= required_zeroes)
}

fn canonical_integer_lexeme(lexeme: &str) -> String {
    debug_assert!(is_mathematical_integer(lexeme));
    let bytes = lexeme.as_bytes();
    let negative = bytes.first() == Some(&b'-');
    let unsigned = if negative { &lexeme[1..] } else { lexeme };
    let (coefficient, exponent) = match unsigned.find(['e', 'E']) {
        Some(index) => (
            &unsigned[..index],
            unsigned[index + 1..].parse::<i64>().unwrap_or(0),
        ),
        None => (unsigned, 0),
    };
    let (whole, fraction) = coefficient.split_once('.').unwrap_or((coefficient, ""));
    let mut digits = format!("{whole}{fraction}");
    let leading = digits.bytes().take_while(|digit| *digit == b'0').count();
    digits.drain(..leading);
    if digits.is_empty() {
        return "0".to_owned();
    }
    let scale = i64::try_from(fraction.len()).unwrap_or(i64::MAX) - exponent;
    if scale > 0 {
        let removable = usize::try_from(scale).unwrap_or(usize::MAX);
        let retained = digits.len().saturating_sub(removable);
        digits.truncate(retained);
    } else {
        let zeroes = usize::try_from(scale.unsigned_abs()).unwrap_or(usize::MAX);
        digits.extend(std::iter::repeat_n('0', zeroes));
    }
    if negative {
        format!("-{digits}")
    } else {
        digits
    }
}

fn encoded_json_string_len(value: &str) -> usize {
    value.chars().fold(2_usize, |length, character| {
        let encoded = match character {
            '"' | '\\' | '\u{0008}' | '\u{000c}' | '\n' | '\r' | '\t' => 2,
            '\u{0000}'..='\u{001f}' => 6,
            _ => character.len_utf8(),
        };
        length.saturating_add(encoded)
    })
}

// Only a missing member defaults to None. The member type decides whether
// an explicit null is a valid value (params and result) or an error (id and error).
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl From<i64> for RequestId {
    fn from(id: i64) -> Self {
        RequestId::Number(id)
    }
}

impl From<String> for RequestId {
    fn from(id: String) -> Self {
        RequestId::String(id)
    }
}

impl From<&str> for RequestId {
    fn from(id: &str) -> Self {
        RequestId::String(id.to_owned())
    }
}

impl std::fmt::Display for RequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestId::Number(n) => write!(f, "{n}"),
            RequestId::Integer(lexeme) => f.write_str(lexeme),
            RequestId::String(s) => write!(f, "{s}"),
        }
    }
}

fn reserved_value_member(name: &str) -> bool {
    matches!(name, SERDE_JSON_NUMBER_TOKEN | SERDE_JSON_RAW_VALUE_TOKEN)
}

// Direct serde callers can bypass whole-frame admission. Check the original
// token before decoding a Value, when its object keys are still observable.
fn admit_rpc_value(source: &str, limit: usize, depth: usize) -> Result<(), RawJsonAdmissionError> {
    scan_raw_json_document(
        source.as_bytes(),
        limit,
        RawJsonTopLevel::AnyValue,
        ScanMode::SerdeValue(depth),
    )
    .map(|_| ())
    .map_err(RawJsonAdmissionFailure::into)
}

// A constructed or edited Value has no source token to check. Bound recursion
// by the wire depth, counting the envelope and (for data) its error object.
fn validate_rpc_value(value: &Value, depth: usize) -> Result<(), &'static str> {
    match value {
        Value::Array(_) | Value::Object(_) if depth >= MAX_RAW_JSON_NESTING_DEPTH => {
            return Err(RawJsonAdmissionError::NestingTooDeep.message());
        }
        Value::Array(items) => {
            for item in items {
                validate_rpc_value(item, depth + 1)?;
            }
        }
        Value::Object(fields) => {
            for (name, item) in fields {
                if reserved_value_member(name) {
                    return Err(RawJsonAdmissionError::ReservedObjectMember.message());
                }
                validate_rpc_value(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// JSON-RPC 2.0 request.
#[derive(Debug, Clone)]
pub struct JsonRpcRequest {
    /// Protocol version (always "2.0").
    pub jsonrpc: Cow<'static, str>,
    /// Method name.
    pub method: String,
    /// Request parameters. An omitted member is `None`, while an explicit
    /// null is `Some(Value::Null)` for method-specific validation.
    pub params: Option<Value>,
    /// Request ID (absent for notifications).
    ///
    /// An explicit JSON `null` is rejected instead of being conflated with an
    /// absent member. Notifications omit `id` entirely.
    pub id: Option<RequestId>,
    // Explicitly source-preserving construction binds both views to the same
    // admitted document. Ordinary typed construction and ingress retain none.
    retained_params: Option<std::sync::Arc<RetainedRequestParams>>,
}

struct RetainedRequestParams {
    source: Box<RawValue>,
    value: Value,
}

impl std::fmt::Debug for RetainedRequestParams {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Public params may since have been redacted. Never expose their old
        // contents through the private serialization snapshot.
        formatter
            .debug_struct("RetainedRequestParams")
            .finish_non_exhaustive()
    }
}

impl Serialize for JsonRpcRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate().map_err(S::Error::custom)?;
        let mut members = serializer.serialize_map(Some(
            2 + usize::from(self.params.is_some()) + usize::from(self.id.is_some()),
        ))?;
        members.serialize_entry("jsonrpc", &self.jsonrpc)?;
        members.serialize_entry("method", &self.method)?;
        if let Some(params) = &self.params {
            if let Some(retained) = &self.retained_params
                && params == &retained.value
            {
                members.serialize_entry("params", &retained.source)?;
            } else {
                members.serialize_entry("params", params)?;
            }
        }
        if let Some(id) = &self.id {
            members.serialize_entry("id", id)?;
        }
        members.end()
    }
}

// Standalone serde entry points have no proof of complete-frame admission.
fn admit_body(body: Option<&RawValue>) -> Result<(), RawJsonAdmissionError> {
    if let Some(raw) = body {
        let source = raw.get();
        admit_rpc_value(source, source.len(), 1)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct JsonRpcRequestRawWire<T> {
    #[serde(deserialize_with = "deserialize_jsonrpc_version")]
    jsonrpc: Cow<'static, str>,
    method: String,
    #[serde(default, deserialize_with = "deserialize_present")]
    params: Option<T>,
    #[serde(default, deserialize_with = "deserialize_present")]
    id: Option<RequestId>,
}

impl<'de> Deserialize<'de> for JsonRpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = JsonRpcRequestRawWire::<Box<RawValue>>::deserialize(deserializer)?;
        admit_body(wire.params.as_deref()).map_err(D::Error::custom)?;
        wire.into_request().map_err(D::Error::custom)
    }
}

impl<T: std::ops::Deref<Target = RawValue>> JsonRpcRequestRawWire<T> {
    // The caller has admitted either the full frame or the body token.
    fn into_request(self) -> Result<JsonRpcRequest, serde_json::Error> {
        let params = self
            .params
            .as_deref()
            .map(RawValue::get)
            .map(|source| {
                crate::messages::validate_raw_final_completion_params(&self.method, source)
                    .map_err(<serde_json::Error as serde::de::Error>::custom)?;
                serde_json::from_str(source)
            })
            .transpose()?;
        Ok(JsonRpcRequest {
            jsonrpc: self.jsonrpc,
            method: self.method,
            params,
            id: self.id,
            retained_params: None,
        })
    }
}

impl JsonRpcRequest {
    /// Creates a new request with the given method and parameters.
    #[must_use]
    pub fn new(method: impl Into<String>, params: Option<Value>, id: impl Into<RequestId>) -> Self {
        Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            method: method.into(),
            params,
            id: Some(id.into()),
            retained_params: None,
        }
    }

    /// Creates a notification (request without ID).
    #[must_use]
    pub fn notification(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            method: method.into(),
            params,
            id: None,
            retained_params: None,
        }
    }

    /// Creates a notification retaining the exact admitted parameter value.
    ///
    /// Direct JSON serialization preserves member order, escapes and numeric
    /// lexemes while the public `params` value remains unchanged. Mutating it
    /// causes serialization to use the current value instead; envelope fields
    /// always use their current values. Conversion through `serde_json::Value`
    /// does not preserve source representation.
    ///
    /// `document_byte_limit` bounds the parameter document before decoding.
    /// Transports must still enforce their complete encoded-message limits.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, duplicate-bearing or over-limit JSON,
    /// or parameters that violate method-specific raw admission.
    pub fn notification_with_raw_params(
        method: impl Into<String>,
        params: String,
        document_byte_limit: usize,
    ) -> Result<Self, JsonRpcAdmissionError> {
        admit_rpc_value(&params, document_byte_limit, 1).map_err(JsonRpcAdmissionError::Raw)?;
        let method = method.into();
        crate::messages::validate_raw_final_completion_params(&method, &params)
            .map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        let value: Value =
            serde_json::from_str(&params).map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        let source =
            RawValue::from_string(params).map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        Ok(Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            method,
            params: Some(value.clone()),
            id: None,
            retained_params: Some(std::sync::Arc::new(RetainedRequestParams { source, value })),
        })
    }

    /// Creates the MCP lifecycle `notifications/initialized` notification.
    ///
    /// Uses the spec-correct method name (`notifications/initialized`), avoiding
    /// the bare `initialized` spelling that compliant servers do not route as the
    /// lifecycle ack.
    #[must_use]
    pub fn initialized_notification() -> Self {
        Self::notification(crate::methods::NOTIFICATIONS_INITIALIZED, None)
    }

    /// Returns true if this is a notification (no ID).
    #[must_use]
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    /// Verifies invariants that can otherwise be bypassed by constructing or
    /// mutating this public protocol type directly.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-standard protocol version, invalid ID,
    /// excessive nesting, or ambiguous parameter member names.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err("jsonrpc must be exactly \"2.0\"");
        }
        if let Some(id) = &self.id {
            id.validate()?;
        }
        if let Some(params) = &self.params {
            validate_rpc_value(params, 1)?;
        }
        Ok(())
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Error code retained without an implementation-width bound.
    pub code: JsonInteger,
    /// Error message.
    pub message: String,
    /// Additional error data.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_error_data"
    )]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Recognizes the reserved MCP 2026-07-28 protocol error codes.
    ///
    /// Recognition uses the mathematical integer value, including decimal and
    /// exponent aliases, without changing the retained wire spelling. Callers
    /// must separately admit and correlate the response before applying their
    /// immutable, transport-specific negotiation policy.
    #[must_use]
    pub fn is_recognized_modern_protocol_error(&self) -> bool {
        matches!(self.code.as_i32(), Some(-32_022..=-32_020))
    }
}

fn deserialize_error_data<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(raw) = Option::<Box<RawValue>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let source = raw.get();
    admit_rpc_value(source, source.len(), 2).map_err(D::Error::custom)?;
    let mut data = serde_json::from_str(source).map_err(D::Error::custom)?;
    crate::common_types::recover_payload_trace_context(&mut data);
    Ok(Some(data))
}

/// Immutable local endpoint role for raw JSON-RPC ingress disposition.
///
/// The role is chosen by local transport construction. It is deliberately a
/// closed value rather than a peer-provided header/body setting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonRpcEndpointRole {
    /// This endpoint receives client-to-server JSON-RPC traffic.
    ServerIngress,
    /// This endpoint receives server-to-client JSON-RPC traffic.
    ClientIngress,
}

/// The direction attached by the local transport to a decoded message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonRpcMessageDirection {
    /// Client-to-server traffic.
    ClientToServer,
    /// Server-to-client traffic.
    ServerToClient,
}

/// Transport ownership for a client-ingress raw protocol failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientIngressFailureScope {
    /// The malformed body belongs to one request/response exchange.
    OwningExchange,
    /// The malformed body arrived on a multiplexed/shared channel.
    SharedChannel,
}

/// An error response that is deliberately uncorrelated and omits `id`.
///
/// It is distinct from [`JsonRpcResponse`], so safe code cannot accidentally
/// use an absent ID as an ordinary response correlation key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UncorrelatedJsonRpcErrorResponse {
    #[serde(
        serialize_with = "serialize_jsonrpc_version",
        deserialize_with = "deserialize_jsonrpc_version"
    )]
    jsonrpc: Cow<'static, str>,
    error: JsonRpcError,
}

impl UncorrelatedJsonRpcErrorResponse {
    fn parse_or_invalid_request(message: impl Into<String>, code: i32) -> Self {
        Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            error: JsonRpcError {
                code: code.into(),
                message: message.into(),
                data: None,
            },
        }
    }

    /// Returns the error payload without exposing an ID-bearing response.
    #[must_use]
    pub fn error(&self) -> &JsonRpcError {
        &self.error
    }
}

/// Role-aware disposition of a raw malformed JSON-RPC document.
#[derive(Debug, Clone, PartialEq)]
pub enum RawJsonRpcDisposition {
    /// Server ingress can emit an error correlated to the one readable ID.
    CorrelatedError(JsonRpcResponse),
    /// Server ingress can emit an explicitly uncorrelated parse/invalid error.
    UncorrelatedError(UncorrelatedJsonRpcErrorResponse),
    /// Client ingress emits no JSON-RPC response and fails only its owning exchange.
    ClientOwningFailure,
    /// Client ingress emits no JSON-RPC response and reports a shared-channel failure.
    ClientSharedChannelFailure,
    /// The direction is not an ingress path for this endpoint and emits nothing.
    NoAction,
}

/// Convert a raw admission failure into an endpoint-safe disposition.
///
/// A valid request ID is echoed only at server ingress for client-to-server
/// traffic. Client ingress never obtains a response-emitting branch.
#[must_use]
pub fn dispose_raw_jsonrpc_failure(
    role: JsonRpcEndpointRole,
    direction: JsonRpcMessageDirection,
    readable_id: Option<RequestId>,
    failure_scope: ClientIngressFailureScope,
) -> RawJsonRpcDisposition {
    match (role, direction) {
        (JsonRpcEndpointRole::ServerIngress, JsonRpcMessageDirection::ClientToServer) => {
            if let Some(id) = readable_id {
                RawJsonRpcDisposition::CorrelatedError(JsonRpcResponse::error(
                    Some(id),
                    JsonRpcError {
                        code: (-32600).into(),
                        message: "Invalid Request".to_owned(),
                        data: None,
                    },
                ))
            } else {
                RawJsonRpcDisposition::UncorrelatedError(
                    UncorrelatedJsonRpcErrorResponse::parse_or_invalid_request(
                        "Parse error",
                        -32700,
                    ),
                )
            }
        }
        (JsonRpcEndpointRole::ClientIngress, JsonRpcMessageDirection::ServerToClient) => {
            match failure_scope {
                ClientIngressFailureScope::OwningExchange => {
                    RawJsonRpcDisposition::ClientOwningFailure
                }
                ClientIngressFailureScope::SharedChannel => {
                    RawJsonRpcDisposition::ClientSharedChannelFailure
                }
            }
        }
        _ => RawJsonRpcDisposition::NoAction,
    }
}

impl From<fastmcp_core::McpError> for JsonRpcError {
    fn from(err: fastmcp_core::McpError) -> Self {
        Self {
            code: err.code.into(),
            message: err.message,
            data: err.data,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct JsonRpcResponseWire<T> {
    #[serde(deserialize_with = "deserialize_jsonrpc_version")]
    jsonrpc: Cow<'static, str>,
    #[serde(default, deserialize_with = "deserialize_present")]
    result: Option<T>,
    #[serde(default, deserialize_with = "deserialize_present")]
    error: Option<JsonRpcError>,
    #[serde(default, deserialize_with = "deserialize_present")]
    id: Option<RequestId>,
}

impl<T: std::ops::Deref<Target = RawValue>> JsonRpcResponseWire<T> {
    // Result admission is complete. Error data is checked by JsonRpcError.
    fn into_response(self) -> Result<JsonRpcResponse, serde_json::Error> {
        let response = JsonRpcResponse {
            jsonrpc: self.jsonrpc,
            result: self
                .result
                .as_deref()
                .map(|raw| serde_json::from_str(raw.get()))
                .transpose()?,
            error: self.error,
            id: self.id,
            retained_result: None,
        };
        response
            .validate_envelope()
            .map_err(<serde_json::Error as serde::de::Error>::custom)?;
        Ok(response)
    }
}

/// JSON-RPC 2.0 response.
#[derive(Debug, Clone)]
pub struct JsonRpcResponse {
    /// Protocol version (always "2.0").
    pub jsonrpc: Cow<'static, str>,
    /// Result (present on success, including an explicit JSON `null`).
    pub result: Option<Value>,
    /// Error (present on failure).
    pub error: Option<JsonRpcError>,
    /// Request ID this is responding to.
    pub id: Option<RequestId>,
    // Explicitly source-preserving construction binds both views to the same
    // admitted document. Ordinary typed construction and ingress retain none.
    retained_result: Option<std::sync::Arc<RetainedResponseResult>>,
}

struct RetainedResponseResult {
    source: Box<RawValue>,
    value: Value,
}

impl std::fmt::Debug for RetainedResponseResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Middleware may have redacted the public result since construction.
        // Never expose its former contents through this private snapshot.
        formatter
            .debug_struct("RetainedResponseResult")
            .finish_non_exhaustive()
    }
}

impl PartialEq for JsonRpcResponse {
    fn eq(&self, other: &Self) -> bool {
        self.jsonrpc == other.jsonrpc
            && self.result == other.result
            && self.error == other.error
            && self.id == other.id
    }
}

impl Serialize for JsonRpcResponse {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate().map_err(S::Error::custom)?;

        let mut members = serializer.serialize_map(Some(2 + usize::from(self.id.is_some())))?;
        members.serialize_entry("jsonrpc", &self.jsonrpc)?;
        if let Some(result) = &self.result {
            if let Some(retained) = &self.retained_result
                && result == &retained.value
            {
                members.serialize_entry("result", &retained.source)?;
            } else {
                members.serialize_entry("result", result)?;
            }
        }
        if let Some(error) = &self.error {
            members.serialize_entry("error", error)?;
        }
        if let Some(id) = &self.id {
            members.serialize_entry("id", id)?;
        }
        members.end()
    }
}

impl<'de> Deserialize<'de> for JsonRpcResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = JsonRpcResponseWire::<Box<RawValue>>::deserialize(deserializer)?;
        admit_body(wire.result.as_deref()).map_err(D::Error::custom)?;
        wire.into_response().map_err(D::Error::custom)
    }
}

impl JsonRpcResponse {
    /// Creates a success response.
    #[must_use]
    pub fn success(id: RequestId, result: Value) -> Self {
        Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: Some(result),
            error: None,
            id: Some(id),
            retained_result: None,
        }
    }

    /// Creates a success response retaining the exact admitted result value.
    ///
    /// Direct JSON serialization preserves member order, escapes and numeric
    /// lexemes while the public `result` value remains unchanged. Mutating it
    /// causes serialization to use the current value instead; envelope fields
    /// always use their current values. Conversion through `serde_json::Value`
    /// does not preserve source representation.
    ///
    /// `document_byte_limit` bounds the result document before decoding.
    /// Transports must still enforce their complete encoded-message limits.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, duplicate-bearing or over-limit JSON,
    /// or an invalid request ID.
    pub fn success_with_raw_result(
        id: RequestId,
        result: String,
        document_byte_limit: usize,
    ) -> Result<Self, JsonRpcAdmissionError> {
        admit_rpc_value(&result, document_byte_limit, 1).map_err(JsonRpcAdmissionError::Raw)?;
        id.validate()
            .map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        let value: Value =
            serde_json::from_str(&result).map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        let source =
            RawValue::from_string(result).map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)?;
        Ok(Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: Some(value.clone()),
            error: None,
            id: Some(id),
            retained_result: Some(std::sync::Arc::new(RetainedResponseResult {
                source,
                value,
            })),
        })
    }

    /// Borrows the exact admitted result while its public value is unchanged.
    ///
    /// Result validators can inspect the same representation the serializer
    /// will emit without normalizing numeric lexemes or allocating another
    /// response. A changed or removed result never exposes stale source.
    #[must_use]
    pub fn retained_result_source(&self) -> Option<&str> {
        self.retained_result
            .as_ref()
            .filter(|retained| self.result.as_ref() == Some(&retained.value))
            .map(|retained| retained.source.get())
    }

    /// Creates an error response.
    #[must_use]
    pub fn error(id: Option<RequestId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: None,
            error: Some(error),
            id,
            retained_result: None,
        }
    }

    /// Returns true if this is an error response.
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.error.is_some()
    }

    /// Verifies invariants that can otherwise be bypassed by constructing or
    /// mutating this public protocol type directly.
    ///
    /// # Errors
    ///
    /// Returns an error unless the protocol version is exact, exactly one
    /// outcome member is present, every ID is valid, and success is correlated
    /// to a request ID. Results and error data must also respect the nesting
    /// limit and contain no ambiguous member names.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_envelope()?;
        if let Some(result) = &self.result {
            validate_rpc_value(result, 1)?;
        }
        if let Some(data) = self.error.as_ref().and_then(|error| error.data.as_ref()) {
            validate_rpc_value(data, 2)?;
        }
        Ok(())
    }

    fn validate_envelope(&self) -> Result<(), &'static str> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err("jsonrpc must be exactly \"2.0\"");
        }
        if self.result.is_some() == self.error.is_some() {
            return Err("JSON-RPC response must contain exactly one of result or error");
        }
        if self.result.is_some() && self.id.is_none() {
            return Err("JSON-RPC success response must contain an id");
        }
        if let Some(id) = &self.id {
            id.validate()?;
        }
        Ok(())
    }
}

/// A JSON-RPC message (request, response, or notification).
///
/// Decoding requires a `serde_json` deserializer: the input is captured as
/// raw JSON and re-parsed by the selected variant's own decoder.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum JsonRpcMessage {
    /// A request or notification.
    Request(JsonRpcRequest),
    /// A response.
    Response(JsonRpcResponse),
}

impl From<JsonRpcRequest> for JsonRpcMessage {
    fn from(request: JsonRpcRequest) -> Self {
        Self::Request(request)
    }
}

// A derived untagged Deserialize buffers its input in serde's private
// `Content`, and a `RawValue` cannot be read back from that buffer. Since
// `JsonRpcRequest` keeps its params as their exact source (`RawValue`), every
// request or notification carrying params failed to decode through this
// type. Capture the whole input as raw JSON instead, choose the variant by
// whether a `method` member is present, and re-parse the same text through
// that variant's strict decoder so params keep their source bytes.
impl<'de> Deserialize<'de> for JsonRpcMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        let bytes = raw.get().as_bytes();
        AdmittedJsonRpcEnvelope::new(bytes, bytes.len())
            .map_err(D::Error::custom)?
            .decode_message()
            .map(|(message, _)| message)
            .map_err(D::Error::custom)
    }
}

impl JsonRpcMessage {
    /// Admits one complete frame and returns the exact `params` token for
    /// requests or the exact `result` token for responses. Explicit nulls
    /// retain their spelling. Missing parameters and errors have no token.
    /// The source describes the original message, before any caller edits.
    ///
    /// # Errors
    ///
    /// Returns the same admission errors as [`decode_strict_jsonrpc_message`].
    pub fn decode_strict_with_source(
        bytes: &[u8],
        document_byte_limit: usize,
    ) -> Result<(Self, Option<&str>), JsonRpcAdmissionError> {
        AdmittedJsonRpcEnvelope::new(bytes, document_byte_limit)
            .map_err(JsonRpcAdmissionError::Raw)?
            .decode_message()
            .map_err(|_| JsonRpcAdmissionError::InvalidEnvelope)
    }

    /// Verifies the contained request or response invariants.
    ///
    /// Typed transports that do not serialize through [`serde_json`] should
    /// call this before accepting a message.
    ///
    /// # Errors
    ///
    /// Returns the first violated request or response invariant.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Request(request) => request.validate(),
            Self::Response(response) => response.validate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct AdmittedFrames {
        bytes: Vec<Vec<u8>>,
    }

    fn admit_frame(
        state: &mut AdmittedFrames,
        frame: &[u8],
    ) -> Result<JsonRpcMessage, JsonRpcAdmissionError> {
        let message = decode_strict_jsonrpc_message(frame, 4 * 1024)?;
        state.bytes.push(frame.to_vec());
        Ok(message)
    }

    #[test]
    fn request_and_response_envelopes_decode() {
        let request = br#"{"jsonrpc":"2.0","method":"tools/list","id":42}"#;
        let notification = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let success = br#"{"jsonrpc":"2.0","result":null,"id":"request-42"}"#;
        let error = br#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"missing"},"id":42}"#;

        assert!(matches!(
            decode_strict_jsonrpc_message(request, 4 * 1024),
            Ok(JsonRpcMessage::Request(JsonRpcRequest {
                id: Some(RequestId::Number(42)),
                ..
            }))
        ));
        assert!(matches!(
            decode_strict_jsonrpc_message(notification, 4 * 1024),
            Ok(JsonRpcMessage::Request(JsonRpcRequest { id: None, .. }))
        ));
        assert!(matches!(
            decode_strict_jsonrpc_message(success, 4 * 1024),
            Ok(JsonRpcMessage::Response(JsonRpcResponse {
                result: Some(Value::Null),
                error: None,
                ..
            }))
        ));
        assert!(matches!(
            decode_strict_jsonrpc_message(error, 4 * 1024),
            Ok(JsonRpcMessage::Response(JsonRpcResponse {
                result: None,
                error: Some(_),
                ..
            }))
        ));

        assert!(matches!(
            dispose_raw_jsonrpc_failure(
                JsonRpcEndpointRole::ServerIngress,
                JsonRpcMessageDirection::ClientToServer,
                Some(RequestId::String("known".to_owned())),
                ClientIngressFailureScope::OwningExchange,
            ),
            RawJsonRpcDisposition::CorrelatedError(JsonRpcResponse {
                id: Some(RequestId::String(_)),
                ..
            })
        ));
        assert!(matches!(
            dispose_raw_jsonrpc_failure(
                JsonRpcEndpointRole::ClientIngress,
                JsonRpcMessageDirection::ServerToClient,
                None,
                ClientIngressFailureScope::SharedChannel,
            ),
            RawJsonRpcDisposition::ClientSharedChannelFailure
        ));
    }

    #[test]
    fn strict_response_admission_retains_exact_result_source() {
        let frame = br#"{"jsonrpc":"2.0","result":{"zeta":1.20e+4,"alpha":{"second":2,"first":1},"middle":null},"id":73}"#;
        let admission = decode_strict_jsonrpc_response(frame, 4 * 1024)
            .expect("strict response admission accepts the bounded frame");
        assert_eq!(admission.response().id, Some(RequestId::Number(73)));
        assert_eq!(
            admission.raw_result(),
            Some(r#"{"zeta":1.20e+4,"alpha":{"second":2,"first":1},"middle":null}"#),
            "the exact result substring retains top-level and nested member order plus number lexemes"
        );

        let explicit_null =
            decode_strict_jsonrpc_response(br#"{"jsonrpc":"2.0","result":null,"id":74}"#, 4 * 1024)
                .expect("an explicit null success remains present");
        assert_eq!(explicit_null.raw_result(), Some("null"));

        let error = decode_strict_jsonrpc_response(
            br#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"missing"},"id":75}"#,
            4 * 1024,
        )
        .expect("an error response has no result source");
        assert!(error.raw_result().is_none());
    }

    #[test]
    fn raw_admission_accepts_public_request_surface() {
        let frame = br#"{"jsonrpc":"2.0","method":"tools/list","id":"public-request"}"#;
        let mut state = AdmittedFrames::default();
        let admitted = admit_frame(&mut state, frame)
            .expect("the protocol-owned raw gate admits a strict public request envelope");
        assert!(matches!(admitted, JsonRpcMessage::Request(_)));
        assert_eq!(state.bytes, vec![frame.to_vec()]);
        assert!(matches!(
            dispose_raw_jsonrpc_failure(
                JsonRpcEndpointRole::ClientIngress,
                JsonRpcMessageDirection::ServerToClient,
                None,
                ClientIngressFailureScope::OwningExchange,
            ),
            RawJsonRpcDisposition::ClientOwningFailure
        ));
    }

    #[test]
    fn value_admission_distinguishes_reserved_keys_from_strings() {
        let valid = br#"{"items":[{"label":"$serde_json::private::Number","value":1.2e+3}]}"#;
        admit_raw_json_for_value(valid, valid.len(), RawJsonTopLevel::JsonRpcObject).unwrap();
        admit_raw_json_for_value(b"[]", 2, RawJsonTopLevel::AnyValue).unwrap();
        assert_eq!(
            admit_raw_json_for_value(b"[]", 2, RawJsonTopLevel::JsonRpcObject)
                .unwrap_err()
                .error(),
            RawJsonAdmissionError::TopLevelBatch
        );
        for input in [
            br#"{"items":[{"$serde_json::private::Number":"32"}]}"#.as_slice(),
            br#"{"items":[{"\u0024serde_json::private::RawValue":"32"}]}"#,
            br#"{"items":[{"label":"ok","$serde_json::private::Number":"32"}]}"#,
        ] {
            admit_raw_json_document(input, input.len(), RawJsonTopLevel::AnyValue).unwrap();
            assert_eq!(
                admit_raw_json_for_value(input, input.len(), RawJsonTopLevel::AnyValue)
                    .unwrap_err()
                    .error(),
                RawJsonAdmissionError::ReservedObjectMember
            );
        }
    }

    #[test]
    fn strict_rpc_rejects_value_markers_before_materialization() {
        let mut frames = AdmittedFrames::default();
        let good = br#"{"jsonrpc":"2.0","method":"m","params":{"a":["$serde_json::private::Number",1.2300]},"id":1}"#;
        admit_frame(&mut frames, good).unwrap();
        let before = frames.clone();
        let reserved = RawJsonAdmissionError::ReservedObjectMember;
        let request = br#"{"jsonrpc":"2.0","method":"m","params":{"a":[{"\u0024serde_json::private::Number":"123"},1.2300]},"id":1}"#;
        let result = br#"{"jsonrpc":"2.0","result":{"reading":{"$serde_json::private::Number":"123"}},"id":1}"#;
        let error = br#"{"jsonrpc":"2.0","error":{"code":-1,"message":"m","data":{"a":1,"$serde_json::private::Raw\u0056alue":"123"}},"id":1}"#;
        for frame in [request.as_slice(), result, error] {
            assert_eq!(
                admit_raw_jsonrpc_document(frame, frame.len()),
                Err(reserved)
            );
            assert_eq!(
                admit_raw_jsonrpc_envelope(frame, frame.len()),
                Err(reserved)
            );
            assert_eq!(
                admit_frame(&mut frames, frame).unwrap_err(),
                JsonRpcAdmissionError::Raw(reserved)
            );
            assert_eq!(frames, before);
        }
        assert_eq!(
            JsonRpcRequest::decode_strict_with_raw_params(request, request.len()).unwrap_err(),
            JsonRpcAdmissionError::Raw(reserved)
        );
        for frame in [result.as_slice(), error] {
            assert_eq!(
                decode_strict_jsonrpc_response(frame, frame.len()).unwrap_err(),
                JsonRpcAdmissionError::Raw(reserved)
            );
        }
        let (_, source) = JsonRpcRequest::decode_strict_with_raw_params(good, good.len()).unwrap();
        assert_eq!(
            source.as_deref(),
            Some(r#"{"a":["$serde_json::private::Number",1.2300]}"#)
        );
    }

    #[test]
    fn direct_rpc_decoding_refuses_value_markers() {
        let valid = r#"{"jsonrpc":"2.0","method":"m","params":[{"label":"$serde_json::private::Number"}],"id":7}"#;
        let request = serde_json::from_str::<JsonRpcRequest>(valid).unwrap();
        assert_eq!(request.params.unwrap()[0]["label"], SERDE_JSON_NUMBER_TOKEN);
        let result = r#"{"jsonrpc":"2.0","result":null,"id":7}"#;
        let response = serde_json::from_str::<JsonRpcResponse>(result).unwrap();
        assert_eq!(response.result, Some(Value::Null));
        assert_eq!(
            serde_json::from_str::<RequestId>("7").unwrap(),
            RequestId::Number(7)
        );
        for raw in [
            r#"{"$serde_json::private::Number":"7"}"#,
            r#"{"\u0024serde_json::private::RawValue":"7"}"#,
        ] {
            assert!(serde_json::from_str::<RequestId>(raw).is_err());
        }

        for frame in [
            r#"{"jsonrpc":"2.0","method":"m","params":[{"\u0024serde_json::private::Number":"7"}],"id":7}"#,
            r#"{"jsonrpc":"2.0","method":"m","id":{"$serde_json::private::Number":"7"}}"#,
        ] {
            assert!(serde_json::from_str::<JsonRpcRequest>(frame).is_err());
            assert!(JsonRpcRequest::decode_retaining_raw_params(frame.as_bytes()).is_err());
            assert!(serde_json::from_str::<JsonRpcMessage>(frame).is_err());
        }
        for frame in [
            r#"{"jsonrpc":"2.0","result":[{"$serde_json::private::Number":"7"}],"id":7}"#,
            r#"{"jsonrpc":"2.0","error":{"code":-1,"message":"m","data":{"a":1,"\u0024serde_json::private::RawValue":"7"}},"id":7}"#,
            r#"{"jsonrpc":"2.0","result":null,"id":{"$serde_json::private::Number":"7"}}"#,
        ] {
            assert!(serde_json::from_str::<JsonRpcResponse>(frame).is_err());
            assert!(serde_json::from_str::<JsonRpcMessage>(frame).is_err());
        }
        for count in [42, 43] {
            let escaped = r"\u0061".repeat(count);
            let frame = format!(r#"{{"jsonrpc":"2.0","result":null,"id":"{escaped}"}}"#);
            assert_eq!(
                serde_json::from_str::<JsonRpcResponse>(&frame).is_ok(),
                count == 42
            );
        }
    }

    fn error_with_data(data: Value) -> JsonRpcResponse {
        JsonRpcResponse::error(
            Some(RequestId::Number(7)),
            JsonRpcError {
                code: (-1).into(),
                message: "error".to_owned(),
                data: Some(data),
            },
        )
    }

    #[test]
    fn typed_rpc_validation_checks_current_payloads() {
        let source = r#"[{"label":"$serde_json::private::Number","amount":1.2300}]"#;
        let request =
            JsonRpcRequest::notification_with_raw_params("m", source.into(), source.len()).unwrap();
        let response = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(7),
            source.into(),
            source.len(),
        )
        .unwrap();
        for name in [SERDE_JSON_NUMBER_TOKEN, SERDE_JSON_RAW_VALUE_TOKEN] {
            let mut payload = request.params.clone().unwrap();
            payload[0][name] = json!("7");
            let mut edited_request = request.clone();
            edited_request.params = Some(payload.clone());
            let mut edited_response = response.clone();
            edited_response.result = Some(payload.clone());
            assert!(edited_response.retained_result_source().is_none());
            for message in [
                JsonRpcMessage::Request(edited_request),
                JsonRpcMessage::Response(edited_response),
                JsonRpcMessage::Response(error_with_data(payload)),
            ] {
                assert_eq!(
                    message.validate(),
                    Err(RawJsonAdmissionError::ReservedObjectMember.message())
                );
                let mut bytes = Vec::new();
                assert!(serde_json::to_writer(&mut bytes, &message).is_err());
                assert!(bytes.is_empty());
            }
            assert!(serde_json::to_string(&request).unwrap().contains(source));
            assert!(serde_json::to_string(&response).unwrap().contains(source));
            assert_eq!(response.retained_result_source(), Some(source));
        }
    }

    #[test]
    fn typed_rpc_depth_includes_envelope() {
        for depth in (MAX_RAW_JSON_NESTING_DEPTH - 2)..=MAX_RAW_JSON_NESTING_DEPTH {
            for (open, close) in [("[", "]"), (r#"{"v":"#, "}")] {
                let source = format!("{}0{}", open.repeat(depth), close.repeat(depth));
                let value: Value = serde_json::from_str(&source).unwrap();
                let request = JsonRpcRequest::new("m", Some(value.clone()), 7_i64);
                let response = JsonRpcResponse::success(RequestId::Number(7), value.clone());
                let error = error_with_data(value);
                let fits = depth < MAX_RAW_JSON_NESTING_DEPTH;
                let fits_error = depth + 2 <= MAX_RAW_JSON_NESTING_DEPTH;
                assert_eq!(serde_json::to_vec(&request).is_ok(), fits);
                assert_eq!(serde_json::to_vec(&response).is_ok(), fits);
                assert_eq!(serde_json::to_vec(&error).is_ok(), fits_error);
                assert_eq!(
                    JsonRpcRequest::notification_with_raw_params("m", source.clone(), source.len())
                        .is_ok(),
                    fits
                );
                assert_eq!(
                    JsonRpcResponse::success_with_raw_result(
                        RequestId::Number(7),
                        source.clone(),
                        source.len(),
                    )
                    .is_ok(),
                    fits
                );
                let request = format!(r#"{{"jsonrpc":"2.0","method":"m","params":{source}}}"#);
                let result = format!(r#"{{"jsonrpc":"2.0","result":{source},"id":7}}"#);
                let error = format!(
                    r#"{{"jsonrpc":"2.0","error":{{"code":-1,"message":"m","data":{source}}},"id":7}}"#
                );
                assert_eq!(
                    serde_json::from_str::<JsonRpcRequest>(&request).is_ok(),
                    fits
                );
                assert_eq!(
                    serde_json::from_str::<JsonRpcResponse>(&result).is_ok(),
                    fits
                );
                assert_eq!(
                    serde_json::from_str::<JsonRpcResponse>(&error).is_ok(),
                    fits_error
                );
                for (wire, expected) in [(request, fits), (result, fits), (error, fits_error)] {
                    let bytes = wire.as_bytes();
                    assert_eq!(
                        admit_raw_jsonrpc_document(bytes, bytes.len()).is_ok(),
                        expected
                    );
                    assert_eq!(
                        decode_strict_jsonrpc_message(bytes, bytes.len()).is_ok(),
                        expected
                    );
                    assert_eq!(
                        serde_json::from_slice::<JsonRpcMessage>(bytes).is_ok(),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn raw_rpc_constructors_reject_value_markers() {
        let valid = r#"{"reading":{"label":"$serde_json::private::RawValue","value":1.2300}}"#;
        let request =
            JsonRpcRequest::notification_with_raw_params("m", valid.into(), valid.len()).unwrap();
        assert!(serde_json::to_string(&request).unwrap().contains(valid));
        let response = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(1),
            valid.into(),
            valid.len(),
        )
        .unwrap();
        assert_eq!(response.retained_result_source(), Some(valid));
        for source in [
            r#"{"reading":{"$serde_json::private::Number":"123"}}"#,
            r#"{"reading":{"\u0024serde_json::private::RawValue":"123"}}"#,
        ] {
            let expected = JsonRpcAdmissionError::Raw(RawJsonAdmissionError::ReservedObjectMember);
            assert_eq!(
                JsonRpcRequest::notification_with_raw_params("m", source.into(), source.len())
                    .unwrap_err(),
                expected
            );
            assert_eq!(
                JsonRpcResponse::success_with_raw_result(
                    RequestId::Number(1),
                    source.into(),
                    source.len(),
                )
                .unwrap_err(),
                expected
            );
        }
    }

    #[test]
    fn duplicate_envelope_member_is_rejected_without_state_change() {
        let baseline = br#"{"jsonrpc":"2.0","method":"tools/list","id":42}"#;
        let planted = br#"{"jsonrpc":"2.0","method":"tools/list","id":42,"id":42}"#;
        let mut state = AdmittedFrames::default();
        admit_frame(&mut state, baseline).expect("the unmodified envelope is admitted");
        let state_before = state.clone();

        assert!(
            matches!(
                admit_frame(&mut state, planted),
                Err(JsonRpcAdmissionError::Raw(
                    RawJsonAdmissionError::DuplicateObjectMember
                ))
            ),
            "changing only the second id member must reach production raw admission"
        );
        assert_eq!(
            state, state_before,
            "rejected raw JSON cannot mutate admitted state"
        );
    }

    #[test]
    fn bom_is_rejected_without_state_change() {
        let baseline = br#"{"jsonrpc":"2.0","method":"tools/list","id":"public-request"}"#;
        let mut planted = baseline.to_vec();
        planted.splice(0..0, [0xef, 0xbb, 0xbf]);
        let mut state = AdmittedFrames::default();
        admit_frame(&mut state, baseline).expect("the baseline is admitted");
        let state_before = state.clone();

        assert!(
            matches!(
                admit_frame(&mut state, &planted),
                Err(JsonRpcAdmissionError::Raw(
                    RawJsonAdmissionError::ByteOrderMark
                ))
            ),
            "inserting only a UTF-8 BOM must reach the typed raw-admission refusal"
        );
        assert_eq!(
            state, state_before,
            "rejected raw bytes leave admitted state unchanged"
        );
    }

    #[test]
    fn bom_after_a_lead_byte_near_miss_is_rejected_inside_a_string() {
        // U+FEFB encodes as EF BB BB, sharing the mark's first two bytes, so
        // the seek must continue past it to the U+FEFF (EF BB BF) behind it.
        let planted =
            "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":\"a\u{fefb}\u{feff}\"}";
        let near_miss =
            "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":\"a\u{fefb}\u{fefb}\"}";
        let mut state = AdmittedFrames::default();

        assert!(
            matches!(
                admit_frame(&mut state, planted.as_bytes()),
                Err(JsonRpcAdmissionError::Raw(
                    RawJsonAdmissionError::ByteOrderMark
                ))
            ),
            "a mark inside a string value is refused like a leading one"
        );
        admit_frame(&mut state, near_miss.as_bytes())
            .expect("changing only the mark's last byte leaves an admissible code point");
    }

    #[test]
    fn envelope_admission_records_only_the_root_members_with_exact_value_spans() {
        // The second member's name is `id` and its value `ab`, both spelled
        // with a unicode escape.
        let document =
            b" { \"jsonrpc\" : \"2.0\" , \"\\u0069d\" : \"a\\u0062\" , \"params\" : {\"id\":[1,{\"method\":2}]} } ";
        let span_of = |token: &str| {
            let start = document
                .windows(token.len())
                .position(|window| window == token.as_bytes())
                .expect("token is present");
            start..start + token.len()
        };

        let members = admit_raw_jsonrpc_envelope(document, 1024).expect("document is admissible");

        assert_eq!(
            members,
            [
                RawJsonRpcEnvelopeMember {
                    name: "jsonrpc".to_owned(),
                    value: span_of(r#""2.0""#),
                },
                RawJsonRpcEnvelopeMember {
                    name: "id".to_owned(),
                    value: span_of("\"a\\u0062\""),
                },
                RawJsonRpcEnvelopeMember {
                    name: "params".to_owned(),
                    value: span_of(r#"{"id":[1,{"method":2}]}"#),
                },
            ],
            "names are unescaped, spans exclude whitespace, and nested members are not recorded"
        );
        assert_eq!(admit_raw_jsonrpc_document(document, 1024), Ok(()));

        // The same document with the escaped `id` spelled as a second `params`
        // is refused exactly as the unrecorded admission refuses it.
        let duplicate =
            b" { \"jsonrpc\" : \"2.0\" , \"p\\u0061rams\" : \"a\\u0062\" , \"params\" : {\"id\":[1,{\"method\":2}]} } ";
        assert_eq!(
            admit_raw_jsonrpc_envelope(duplicate, 1024),
            Err(RawJsonAdmissionError::DuplicateObjectMember)
        );
        assert_eq!(
            admit_raw_jsonrpc_document(duplicate, 1024),
            Err(RawJsonAdmissionError::DuplicateObjectMember)
        );
    }

    #[test]
    fn rpc_id_preserves_numeric_spelling_on_echo() {
        for (lexeme, expected) in [
            ("1E0", 1_i64),
            ("1e0", 1),
            ("0.10E+01", 1),
            ("-0", 0),
            ("-20E-1", -2),
            ("9007199254740993.00E0", 9_007_199_254_740_993),
        ] {
            let wire = format!(r#"{{"jsonrpc":"2.0","method":"m","id":{lexeme}}}"#);
            let (request, _) =
                JsonRpcRequest::decode_strict_with_raw_params(wire.as_bytes(), wire.len()).unwrap();
            assert_eq!(serde_json::to_string(&request).unwrap(), wire);
            let id = request.id.unwrap();
            assert_eq!(id, RequestId::Integer(lexeme.to_owned()));
            assert!(id.correlates_with(&RequestId::Number(expected)));
            assert!(!id.correlates_with(&RequestId::String(expected.to_string())));
            let response = JsonRpcResponse::success(id, Value::Null);
            let echo = serde_json::to_string(&response).unwrap();
            assert_eq!(
                echo,
                format!(r#"{{"jsonrpc":"2.0","result":null,"id":{lexeme}}}"#)
            );
            assert_eq!(
                serde_json::from_str::<JsonRpcResponse>(&echo).unwrap(),
                response
            );
        }
        for fractional in ["1E-1", "0.10E0", "-21E-1", "9007199254740993.01E0"] {
            assert!(serde_json::from_str::<RequestId>(fractional).is_err());
            assert!(serde_json::to_vec(&RequestId::Integer(fractional.to_owned())).is_err());
        }
    }

    #[test]
    fn request_id_correlation_key_normalizes_numeric_aliases() {
        let numeric = RequestId::Number(1);
        let string = RequestId::String("1".to_owned());
        assert_ne!(
            numeric, string,
            "string and numeric request IDs are disjoint"
        );
        assert_eq!(
            numeric.correlation_key().expect("valid numeric ID"),
            RequestId::Integer("1.0".to_owned())
                .correlation_key()
                .expect("valid mathematical integer ID"),
            "numeric aliases share one exact mathematical correlation key"
        );
        assert_eq!(
            numeric.correlation_key().expect("valid numeric ID"),
            RequestId::Integer("1e0".to_owned())
                .correlation_key()
                .expect("valid mathematical integer ID"),
            "exponent-form integer aliases share one exact mathematical correlation key"
        );
        assert_ne!(
            numeric.correlation_key().expect("valid numeric ID"),
            string.correlation_key().expect("valid string ID"),
            "a string ID never aliases its numeric spelling"
        );
        assert!(numeric.correlates_with(&RequestId::Integer("1.0".to_owned())));
        assert!(numeric.correlates_with(&RequestId::Integer("1e0".to_owned())));
        assert!(!numeric.correlates_with(&string));
        assert_eq!(
            JsonRpcResponse::success(numeric.clone(), Value::Null).id,
            Some(numeric),
            "a correlated success preserves its accepted request ID"
        );
        let large = "922337203685477580812345678901234567890";
        let raw = format!(r#"{{"jsonrpc":"2.0","method":"tools/list","id":{large}}}"#);
        let decoded = decode_strict_jsonrpc_message(raw.as_bytes(), 4 * 1024)
            .expect("an arbitrary-precision mathematical integer is admitted");
        let JsonRpcMessage::Request(request) = decoded else {
            panic!("the admitted envelope remains a request");
        };
        assert_eq!(request.id, Some(RequestId::Integer(large.to_owned())));
        let echoed = JsonRpcResponse::success(
            request
                .id
                .expect("admitted request keeps its original ID lexeme"),
            Value::Null,
        );
        assert!(
            serde_json::to_string(&echoed)
                .expect("the exact admitted ID can be echoed")
                .contains(large),
            "response serialization preserves the accepted arbitrary-precision ID lexeme"
        );
        assert!(matches!(
            dispose_raw_jsonrpc_failure(
                JsonRpcEndpointRole::ServerIngress,
                JsonRpcMessageDirection::ClientToServer,
                Some(RequestId::Number(9)),
                ClientIngressFailureScope::OwningExchange,
            ),
            RawJsonRpcDisposition::CorrelatedError(JsonRpcResponse {
                id: Some(RequestId::Number(9)),
                ..
            })
        ));
    }

    #[test]
    fn request_id_correlation_key_accepts_zero_at_negative_exponent_bound() {
        let zero = RequestId::Number(0);
        for lexeme in ["0e-9999", "-0.00e-10000", "0.0e-4"] {
            let alias = RequestId::Integer(lexeme.to_owned());
            assert!(
                zero.correlates_with(&alias),
                "{lexeme} remains mathematical zero"
            );
            assert_eq!(
                alias.correlation_key().unwrap(),
                CorrelationKey::Integer("0".to_owned())
            );
            let wire = serde_json::to_string(&alias).expect("zero alias is a valid request ID");
            assert_eq!(
                wire, lexeme,
                "canonical correlation does not change exact echo"
            );
            let fractional = RequestId::Integer(lexeme.replacen('0', "1", 1));
            assert!(
                fractional.correlation_key().is_err(),
                "a nonzero fractional sibling is rejected"
            );
            assert_eq!(
                alias.correlation_key().unwrap(),
                zero.correlation_key().unwrap()
            );
        }
        assert!(
            RequestId::Integer("0e-10001".to_owned())
                .correlation_key()
                .is_err()
        );
    }

    #[test]
    fn request_id_fractional_lexeme_is_rejected_before_correlation() {
        let baseline = br#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#;
        let planted = br#"{"jsonrpc":"2.0","method":"tools/list","id":1.5}"#;
        let mut state = AdmittedFrames::default();
        admit_frame(&mut state, baseline).expect("integer request ID is admitted");
        let state_before = state.clone();

        assert!(
            matches!(
                admit_frame(&mut state, planted),
                Err(JsonRpcAdmissionError::InvalidEnvelope)
            ),
            "changing only the ID to a fractional number must be rejected"
        );
        assert_eq!(
            state, state_before,
            "a rejected fractional ID cannot claim a correlation slot"
        );
    }

    #[test]
    fn duplicate_nested_member_is_rejected_without_state_change() {
        let baseline = br#"{"jsonrpc":"2.0","method":"tools/list","params":{"cursor":"a"}}"#;
        let planted =
            br#"{"jsonrpc":"2.0","method":"tools/list","params":{"cursor":"a","cursor":"b"}}"#;
        let mut state = AdmittedFrames::default();
        admit_frame(&mut state, baseline).expect("baseline nested object is admitted");
        let state_before = state.clone();

        assert!(
            matches!(
                admit_frame(&mut state, planted),
                Err(JsonRpcAdmissionError::Raw(
                    RawJsonAdmissionError::DuplicateObjectMember
                ))
            ),
            "a one-member duplicate must fail before typed params decoding"
        );
        assert_eq!(
            state, state_before,
            "duplicate raw members cannot mutate admitted state"
        );
    }

    #[test]
    fn top_level_batches_are_rejected_without_state_change() {
        let baseline = br#"{"jsonrpc":"2.0","method":"tools/list"}"#;
        let array_of_one = br#"[{"jsonrpc":"2.0","method":"tools/list"}]"#;
        let mixed_array = br#"[{"jsonrpc":"2.0","method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#;
        let mut state = AdmittedFrames::default();
        admit_frame(&mut state, baseline).expect("one top-level request object is admitted");
        let state_before = state.clone();

        for planted in [array_of_one.as_slice(), mixed_array.as_slice()] {
            assert!(
                matches!(
                    admit_frame(&mut state, planted),
                    Err(JsonRpcAdmissionError::Raw(
                        RawJsonAdmissionError::TopLevelBatch
                    ))
                ),
                "a top-level batch fails before envelope construction"
            );
            assert_eq!(
                state, state_before,
                "rejected batch traffic has no admitted state effect"
            );
        }
    }

    // ========================================================================
    // RequestId Tests
    // ========================================================================

    #[test]
    fn request_id_number_serialization() {
        let id = RequestId::Number(42);
        let value = serde_json::to_value(&id).expect("serialize");
        assert_eq!(value, 42);
    }

    #[test]
    fn request_id_string_serialization() {
        let id = RequestId::String("req-1".to_string());
        let value = serde_json::to_value(&id).expect("serialize");
        assert_eq!(value, "req-1");
    }

    #[test]
    fn request_id_number_deserialization() {
        let id: RequestId = serde_json::from_value(json!(99)).expect("deserialize");
        assert_eq!(id, RequestId::Number(99));
    }

    #[test]
    fn request_id_string_deserialization() {
        let id: RequestId = serde_json::from_value(json!("abc")).expect("deserialize");
        assert_eq!(id, RequestId::String("abc".to_string()));
    }

    #[test]
    fn request_id_string_enforces_encoded_byte_limit() {
        let exact = "a".repeat(MAX_JSONRPC_STRING_ID_ENCODED_BYTES - 2);
        let too_long = "a".repeat(MAX_JSONRPC_STRING_ID_ENCODED_BYTES - 1);
        let exact_json = format!("\"{exact}\"");
        let too_long_json = format!("\"{too_long}\"");

        assert!(serde_json::from_str::<RequestId>(&exact_json).is_ok());
        assert!(serde_json::from_str::<RequestId>(&too_long_json).is_err());
        assert!(serde_json::to_string(&RequestId::String(exact)).is_ok());
        assert!(serde_json::to_string(&RequestId::String(too_long)).is_err());

        let escaped_exact = format!("\"{}\"", "\\u0001".repeat(42));
        let escaped_too_long = format!("\"{}\"", "\\u0001".repeat(43));
        assert_eq!(escaped_exact.len(), 254);
        assert!(serde_json::from_str::<RequestId>(&escaped_exact).is_ok());
        assert!(serde_json::from_str::<RequestId>(&escaped_too_long).is_err());
    }

    #[test]
    fn request_id_validation_catches_direct_construction_bypass() {
        let too_long = RequestId::String("a".repeat(MAX_JSONRPC_STRING_ID_ENCODED_BYTES));

        assert_eq!(
            too_long.validate(),
            Err("JSON-RPC string id exceeds byte limit")
        );
    }

    #[test]
    fn request_rejects_explicit_null_id_but_accepts_absent_id() {
        let error = serde_json::from_str::<JsonRpcRequest>(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","id":null}"#,
        )
        .expect_err("an explicit null id must not become a notification");
        assert!(
            error
                .to_string()
                .contains("JSON-RPC id must be a string or mathematical integer")
        );

        let notification = serde_json::from_str::<JsonRpcRequest>(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .expect("an absent id denotes a notification");
        assert!(notification.is_notification());
    }

    #[test]
    fn request_id_from_i64() {
        let id: RequestId = 7i64.into();
        assert_eq!(id, RequestId::Number(7));
    }

    #[test]
    fn request_id_from_string() {
        let id: RequestId = "test-id".to_string().into();
        assert_eq!(id, RequestId::String("test-id".to_string()));
    }

    #[test]
    fn request_id_from_str() {
        let id: RequestId = "test-id".into();
        assert_eq!(id, RequestId::String("test-id".to_string()));
    }

    #[test]
    fn request_id_display() {
        assert_eq!(format!("{}", RequestId::Number(42)), "42");
        assert_eq!(
            format!("{}", RequestId::String("req-1".to_string())),
            "req-1"
        );
    }

    #[test]
    fn request_id_equality() {
        assert_eq!(RequestId::Number(1), RequestId::Number(1));
        assert_ne!(RequestId::Number(1), RequestId::Number(2));
        assert_eq!(
            RequestId::String("a".to_string()),
            RequestId::String("a".to_string())
        );
        assert_ne!(RequestId::Number(1), RequestId::String("1".to_string()));
    }

    // ========================================================================
    // JsonRpcRequest Tests
    // ========================================================================

    #[test]
    fn jsonrpc_version_deserialize_borrows_static_for_request() {
        let req: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#)
                .expect("deserialize");
        assert!(matches!(req.jsonrpc, Cow::Borrowed(JSONRPC_VERSION)));
    }

    #[test]
    fn request_rejects_nonstandard_missing_and_non_string_jsonrpc_versions() {
        for input in [
            r#"{"jsonrpc":"2.1","method":"tools/list","id":1}"#,
            r#"{"jsonrpc":"1.0","method":"tools/list","id":1}"#,
            r#"{"jsonrpc":null,"method":"tools/list","id":1}"#,
            r#"{"method":"tools/list","id":1}"#,
        ] {
            let error = serde_json::from_str::<JsonRpcRequest>(input).unwrap_err();
            assert!(error.is_data(), "unexpected error for {input}: {error}");
        }
    }

    #[test]
    fn request_serialization() {
        let req = JsonRpcRequest::new("tools/list", None, 1i64);
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"jsonrpc\":\"2.0\""));
        assert!(json.contains("\"method\":\"tools/list\""));
        assert!(json.contains("\"id\":1"));
    }

    #[test]
    fn request_with_params() {
        let params = json!({"name": "greet", "arguments": {"name": "World"}});
        let req = JsonRpcRequest::new("tools/call", Some(params.clone()), 2i64);
        let value = serde_json::to_value(&req).expect("serialize");
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["method"], "tools/call");
        assert_eq!(value["params"]["name"], "greet");
        assert_eq!(value["id"], 2);
    }

    #[test]
    fn request_raw_params_preserve_source_and_current_envelope() {
        const SOURCE: &str = r#"{"z":1.20e+4,"result":{"escaped\/key":"quoted \u0022 value","negativeZero":-0,"integer":123456789012345678901234567890},"a":null}"#;
        let original = JsonRpcRequest::notification_with_raw_params(
            "notifications/source",
            SOURCE.to_owned(),
            SOURCE.len(),
        )
        .expect("bounded raw params are admitted");
        let mut changed = original.clone();
        changed.method = "notifications/changed".to_owned();
        changed.id = Some(RequestId::String("current-owner".to_owned()));

        for request in [&original, &original.clone(), &changed, &changed.clone()] {
            let encoded = serde_json::to_string(request).unwrap();
            let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&encoded).unwrap();
            assert_eq!(raw["params"].get(), SOURCE);
            let envelope: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(envelope["jsonrpc"], JSONRPC_VERSION);
            assert_eq!(envelope["method"], request.method);
            assert_eq!(
                envelope.get("id"),
                request
                    .id
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()
                    .unwrap()
                    .as_ref()
            );
            assert_eq!(envelope.get("params"), request.params.as_ref());
        }
        assert_eq!(original.method, "notifications/source");
        assert!(original.id.is_none());
        changed.jsonrpc = Cow::Borrowed("1.0");
        assert!(serde_json::to_string(&changed).is_err());
        assert!(serde_json::to_string(&original).is_ok());
    }

    #[test]
    fn request_raw_params_mutations_never_emit_stale_source() {
        const SENTINEL: &str = "retained-private-source-sentinel";
        const SOURCE: &str = r#"{"z":1.20e+4,"nested":{"token":"retained-private-source-sentinel","items":[1,2]},"scalar":"original","_meta":{"owner":"original"}}"#;
        let original = JsonRpcRequest::notification_with_raw_params(
            "notifications/source",
            SOURCE.to_owned(),
            SOURCE.len(),
        )
        .unwrap();
        let mut nested = original.params.clone().unwrap();
        nested["nested"]["items"][0] = json!(99);
        let mut scalar = original.params.clone().unwrap();
        scalar["scalar"] = json!("changed");
        let mut metadata = original.params.clone().unwrap();
        metadata["_meta"]["owner"] = json!("current-owner");
        for (name, params) in [
            ("nested", Some(nested)),
            ("scalar", Some(scalar)),
            ("metadata", Some(metadata)),
            ("replacement", Some(json!(73))),
            ("removed", None),
        ] {
            let mut changed = original.clone();
            changed.params = params.clone();
            for request in [&changed, &changed.clone()] {
                let encoded = serde_json::to_string(request).unwrap();
                let envelope: Value = serde_json::from_str(&encoded).unwrap();
                assert_eq!(envelope.get("params"), params.as_ref(), "{name}");
                let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                    serde_json::from_str(&encoded).unwrap();
                if let Some(current) = &params {
                    assert_eq!(
                        raw["params"].get(),
                        serde_json::to_string(current).unwrap(),
                        "{name} must serialize current params"
                    );
                    assert_ne!(raw["params"].get(), SOURCE, "{name}");
                } else {
                    assert!(!raw.contains_key("params"));
                }
            }
            let original_wire = serde_json::to_string(&original).unwrap();
            let original_raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&original_wire).unwrap();
            assert_eq!(original_raw["params"].get(), SOURCE);
        }

        for params in [Some(json!({"redacted": true})), None] {
            let mut redacted = original.clone();
            redacted.params = params;
            for request in [&redacted, &redacted.clone()] {
                assert!(!format!("{request:?}").contains(SENTINEL));
                assert!(!serde_json::to_string(request).unwrap().contains(SENTINEL));
            }
        }
        assert!(format!("{original:?}").contains(SENTINEL));
    }

    #[test]
    fn request_raw_params_reject_invalid_duplicate_and_oversized_source() {
        const VALID: &str = r#"{"payload":{"value":1}}"#;
        const MALFORMED: &str = r#"{"payload":{"value":1,}}"#;
        const DUPLICATE: &str = r#"{"payload":{"value":1,"\u0076alue":2}}"#;
        let original = JsonRpcRequest::notification_with_raw_params(
            "notifications/source",
            VALID.to_owned(),
            VALID.len(),
        )
        .unwrap();
        let original_wire = serde_json::to_string(&original).unwrap();
        for (source, limit, expected) in [
            (
                MALFORMED,
                MALFORMED.len(),
                RawJsonAdmissionError::InvalidSyntax,
            ),
            (
                DUPLICATE,
                DUPLICATE.len(),
                RawJsonAdmissionError::DuplicateObjectMember,
            ),
            (
                VALID,
                VALID.len() - 1,
                RawJsonAdmissionError::DocumentTooLarge,
            ),
        ] {
            assert!(matches!(
                JsonRpcRequest::notification_with_raw_params(
                    "notifications/source",
                    source.to_owned(),
                    limit,
                ),
                Err(JsonRpcAdmissionError::Raw(error)) if error == expected
            ));
            assert_eq!(serde_json::to_string(&original).unwrap(), original_wire);
            let sibling = JsonRpcRequest::notification_with_raw_params(
                "notifications/source",
                VALID.to_owned(),
                VALID.len(),
            )
            .expect("valid sibling remains admissible at its exact byte bound");
            assert_eq!(serde_json::to_string(&sibling).unwrap(), original_wire);
            let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&serde_json::to_string(&sibling).unwrap()).unwrap();
            assert_eq!(raw["params"].get(), VALID);
        }
    }

    #[test]
    fn strict_request_raw_params_sidecar_preserves_exact_source_and_rejects_duplicates() {
        let raw_params = r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"weather","inputResponses":{"second":{"roots":[]},"first":{"roots":[]}},"requestState":"retry-1"}"#;
        let frame =
            format!(r#"{{"jsonrpc":"2.0","method":"tools/call","params":{raw_params},"id":7}}"#);
        let (request, sidecar) =
            JsonRpcRequest::decode_strict_with_raw_params(frame.as_bytes(), frame.len())
                .expect("strict request admission retains the exact parameter source");
        assert_eq!(sidecar.as_deref(), Some(raw_params));
        assert_eq!(
            request.params,
            Some(serde_json::from_str(raw_params).expect("raw params materialize")),
            "the sidecar belongs to the same admitted typed request"
        );

        let duplicate = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"inputResponses":{"roots":{"roots":[]},"roots":{"roots":[]}}},"id":7}"#;
        assert!(matches!(
            JsonRpcRequest::decode_strict_with_raw_params(duplicate.as_bytes(), duplicate.len()),
            Err(JsonRpcAdmissionError::Raw(
                RawJsonAdmissionError::DuplicateObjectMember
            ))
        ));
    }

    #[test]
    fn strict_message_source_follows_direction() {
        let token = r#"{ "z":1E0, "a":"\u0061" }"#;
        for (fields, is_request, expected) in [
            (
                format!(r#""method":"m","p\u0061rams": {token}"#),
                true,
                Some(token),
            ),
            (format!(r#""r\u0065sult": {token}"#), false, Some(token)),
            (r#""method":"m""#.into(), true, None),
            (r#""method":"m","params":null"#.into(), true, Some("null")),
            (r#""result":null"#.into(), false, Some("null")),
            (r#""error":{"code":-1,"message":"m"}"#.into(), false, None),
        ] {
            let text = format!(r#"{{"jsonrpc":"2.0","id":1,{fields} }}"#);
            let (message, source) =
                JsonRpcMessage::decode_strict_with_source(text.as_bytes(), text.len()).unwrap();
            assert_eq!(matches!(message, JsonRpcMessage::Request(_)), is_request);
            assert_eq!(source, expected);
            assert!(
                JsonRpcMessage::decode_strict_with_source(text.as_bytes(), text.len() - 1).is_err()
            );
            let mixed = format!(r#"{{"jsonrpc":"2.0","id":1,{fields},"result":null}}"#);
            assert!(
                JsonRpcMessage::decode_strict_with_source(mixed.as_bytes(), mixed.len()).is_err()
            );
        }
    }

    #[test]
    fn request_params_null_is_present_on_every_decode_path() {
        for (members, source) in [("", None), (r#","params": null"#, Some("null"))] {
            let frame = format!(r#"{{"jsonrpc":"2.0","method":"probe"{members},"id":7}}"#);
            let bytes = frame.as_bytes();
            let expected = source.map(|_| Value::Null);
            let direct: JsonRpcRequest = serde_json::from_slice(bytes).unwrap();
            let JsonRpcMessage::Request(serde_message) = serde_json::from_slice(bytes).unwrap()
            else {
                panic!("expected request")
            };
            let JsonRpcMessage::Request(strict) =
                decode_strict_jsonrpc_message(bytes, bytes.len()).unwrap()
            else {
                panic!("expected request")
            };
            let (retained, raw) = JsonRpcRequest::decode_retaining_raw_params(bytes).unwrap();
            let (checked, sidecar) =
                JsonRpcRequest::decode_strict_with_raw_params(bytes, bytes.len()).unwrap();
            assert_eq!(raw.as_deref(), source);
            assert_eq!(sidecar.as_deref(), source);
            for request in [direct, serde_message, strict, retained, checked] {
                assert_eq!(request.params, expected);
                let encoded = serde_json::to_value(&request).unwrap();
                assert_eq!(encoded.get("params"), expected.as_ref());
            }
        }
        let duplicate = br#"{"jsonrpc":"2.0","method":"probe","params":null,"params":{}}"#;
        assert!(serde_json::from_slice::<JsonRpcRequest>(duplicate).is_err());
        assert!(JsonRpcRequest::decode_retaining_raw_params(duplicate).is_err());
    }

    #[test]
    fn admitted_envelope_borrows_only_checked_body_tokens() {
        let token = r#"{ "z":1E0, "a":"\u0061" }"#;
        for (prefix, field) in [(r#""method":"probe","#, "params"), ("", "result")] {
            let text = format!(r#"{{"jsonrpc":"2.0",{prefix}"{field}": {token} ,"id":7}}"#);
            let frame = AdmittedJsonRpcEnvelope::new(text.as_bytes(), text.len()).unwrap();
            let member = frame.members().iter().find(|m| m.name == field).unwrap();
            let (value, source) = if field == "params" {
                assert!(frame.decode_response().is_err());
                let (request, source) = frame.decode_request().unwrap();
                (request.params, source)
            } else {
                assert!(frame.decode_request().is_err());
                let (response, source) = frame.decode_response().unwrap();
                (response.result, source)
            };
            assert_eq!(value.unwrap()["a"], "a");
            let source = source.unwrap();
            assert_eq!(source, token);
            assert!(std::ptr::eq(source, &raw const text[member.value.clone()]));
            assert!(AdmittedJsonRpcEnvelope::new(text.as_bytes(), text.len() - 1).is_err());
            let duplicate = text.replace(r#""a":"#, r#""\u007a":"#);
            assert!(matches!(
                AdmittedJsonRpcEnvelope::new(duplicate.as_bytes(), duplicate.len()),
                Err(RawJsonAdmissionError::DuplicateObjectMember)
            ));
            let reserved = text.replace(r#""a":"#, r#""$serde_json::private::Number":"#);
            assert!(matches!(
                AdmittedJsonRpcEnvelope::new(reserved.as_bytes(), reserved.len()),
                Err(RawJsonAdmissionError::ReservedObjectMember)
            ));
        }
    }

    #[test]
    fn request_without_params_omits_field() {
        let req = JsonRpcRequest::new("tools/list", None, 1i64);
        let value = serde_json::to_value(&req).expect("serialize");
        assert!(value.get("params").is_none());
    }

    #[test]
    fn notification_has_no_id() {
        let notif = JsonRpcRequest::notification("notifications/progress", None);
        assert!(notif.is_notification());
        assert!(notif.id.is_none());
        let value = serde_json::to_value(&notif).expect("serialize");
        assert!(value.get("id").is_none());
    }

    #[test]
    fn notification_with_params() {
        let params = json!({"uri": "file://changed.txt"});
        let notif = JsonRpcRequest::notification("notifications/resources/updated", Some(params));
        assert!(notif.is_notification());
        let value = serde_json::to_value(&notif).expect("serialize");
        assert_eq!(value["params"]["uri"], "file://changed.txt");
    }

    #[test]
    fn request_is_not_notification() {
        let req = JsonRpcRequest::new("tools/list", None, 1i64);
        assert!(!req.is_notification());
    }

    #[test]
    fn request_with_string_id() {
        let req = JsonRpcRequest::new("tools/list", None, "req-abc");
        let value = serde_json::to_value(&req).expect("serialize");
        assert_eq!(value["id"], "req-abc");
    }

    #[test]
    fn request_round_trip() {
        let original = JsonRpcRequest::new(
            "tools/call",
            Some(json!({"name": "add", "arguments": {"a": 1, "b": 2}})),
            42i64,
        );
        let json_str = serde_json::to_string(&original).expect("serialize");
        let deserialized: JsonRpcRequest = serde_json::from_str(&json_str).expect("deserialize");
        assert_eq!(deserialized.method, "tools/call");
        assert_eq!(deserialized.id, Some(RequestId::Number(42)));
        assert!(deserialized.params.is_some());
    }

    #[test]
    fn request_rejects_unknown_top_level_envelope_members() {
        let error = serde_json::from_str::<JsonRpcRequest>(
            r#"{"jsonrpc":"2.0","method":"tools/list","id":1,"extension":true}"#,
        )
        .expect_err("request envelopes are closed");

        assert!(error.to_string().contains("unknown field"));
    }

    // ========================================================================
    // JsonRpcError Tests
    // ========================================================================

    #[test]
    fn jsonrpc_error_recognizes_modern_protocol_errors_numerically() {
        for (code, modern) in [
            ("-32020", true),
            ("-32021", true),
            ("-32022", true),
            ("-32020.0", true),
            ("-3.2021e4", true),
            ("-320220e-1", true),
            ("-32601", false),
            ("-32602", false),
            ("-32019", false),
            ("-32023", false),
            ("1", false),
            ("2147483648", false),
            ("-9223372036854775809", false),
        ] {
            let error = JsonRpcError {
                code: code.parse().expect("the fixture is a JSON integer"),
                message: "discovery refusal".to_owned(),
                data: None,
            };
            assert_eq!(
                error.is_recognized_modern_protocol_error(),
                modern,
                "{code}"
            );
            assert_eq!(error.code.as_str(), code, "classification preserves source");
        }
    }

    #[test]
    fn jsonrpc_error_from_mcp_error_preserves_code_message_and_data() {
        let err = fastmcp_core::McpError::with_data(
            fastmcp_core::McpErrorCode::InvalidParams,
            "bad params",
            json!({"field":"name"}),
        );
        let rpc_err: JsonRpcError = err.into();
        assert_eq!(rpc_err.code.as_i32(), Some(-32602));
        assert_eq!(rpc_err.message, "bad params");
        assert_eq!(rpc_err.data, Some(json!({"field":"name"})));
    }

    #[test]
    fn jsonrpc_error_serialization() {
        let error = JsonRpcError {
            code: (-32600).into(),
            message: "Invalid Request".to_string(),
            data: None,
        };
        let value = serde_json::to_value(&error).expect("serialize");
        assert_eq!(value["code"], -32600);
        assert_eq!(value["message"], "Invalid Request");
        assert!(value.get("data").is_none());
    }

    #[test]
    fn jsonrpc_error_with_data() {
        let error = JsonRpcError {
            code: (-32602).into(),
            message: "Invalid params".to_string(),
            data: Some(json!({"field": "name", "reason": "required"})),
        };
        let value = serde_json::to_value(&error).expect("serialize");
        assert_eq!(value["code"], -32602);
        assert_eq!(value["data"]["field"], "name");
    }

    #[test]
    fn jsonrpc_error_preserves_arbitrary_width_integer_code() {
        let source = r#"{"code":-340282366920938463463374607431768211457,"message":"unbounded"}"#;
        let error: JsonRpcError = serde_json::from_str(source).expect("decode arbitrary code");

        assert_eq!(
            error.code.as_str(),
            "-340282366920938463463374607431768211457"
        );
        assert_eq!(
            serde_json::to_string(&error).expect("re-encode arbitrary code"),
            source
        );
    }

    #[test]
    fn jsonrpc_error_rejects_nearby_fractional_code() {
        let source =
            r#"{"code":-340282366920938463463374607431768211457.5,"message":"not integer"}"#;

        assert!(serde_json::from_str::<JsonRpcError>(source).is_err());
    }

    #[test]
    fn jsonrpc_error_standard_codes() {
        // Parse error
        let err = JsonRpcError {
            code: (-32700).into(),
            message: "Parse error".to_string(),
            data: None,
        };
        assert_eq!(serde_json::to_value(&err).unwrap()["code"], -32700);

        // Method not found
        let err = JsonRpcError {
            code: (-32601).into(),
            message: "Method not found".to_string(),
            data: None,
        };
        assert_eq!(serde_json::to_value(&err).unwrap()["code"], -32601);

        // Internal error
        let err = JsonRpcError {
            code: (-32603).into(),
            message: "Internal error".to_string(),
            data: None,
        };
        assert_eq!(serde_json::to_value(&err).unwrap()["code"], -32603);
    }

    // ========================================================================
    // JsonRpcResponse Tests
    // ========================================================================

    #[test]
    fn jsonrpc_version_deserialize_borrows_static_for_response() {
        let resp: JsonRpcResponse =
            serde_json::from_str(r#"{"jsonrpc":"2.0","result":{"tools":[]},"id":1}"#)
                .expect("deserialize");
        assert!(matches!(resp.jsonrpc, Cow::Borrowed(JSONRPC_VERSION)));
    }

    #[test]
    fn response_rejects_nonstandard_missing_and_non_string_jsonrpc_versions() {
        for input in [
            r#"{"jsonrpc":"2.1","result":{"tools":[]},"id":1}"#,
            r#"{"jsonrpc":"1.0","result":{"tools":[]},"id":1}"#,
            r#"{"jsonrpc":null,"result":{"tools":[]},"id":1}"#,
            r#"{"result":{"tools":[]},"id":1}"#,
        ] {
            let error = serde_json::from_str::<JsonRpcResponse>(input).unwrap_err();
            assert!(error.is_data(), "unexpected error for {input}: {error}");
        }
    }

    #[test]
    fn serialization_rejects_mutated_nonstandard_jsonrpc_version() {
        let mut request = JsonRpcRequest::new("tools/list", None, 1_i64);
        request.jsonrpc = Cow::Borrowed("2.1");
        assert!(serde_json::to_string(&request).is_err());

        let mut response = JsonRpcResponse::success(RequestId::Number(1), Value::Null);
        response.jsonrpc = Cow::Borrowed("1.0");
        assert!(serde_json::to_string(&response).is_err());
    }

    #[test]
    fn response_success() {
        let resp = JsonRpcResponse::success(RequestId::Number(1), json!({"result": "ok"}));
        let value = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["result"]["result"], "ok");
        assert_eq!(value["id"], 1);
        assert!(value.get("error").is_none());
        assert!(!resp.is_error());
    }

    #[test]
    fn response_error() {
        let error = JsonRpcError {
            code: (-32601).into(),
            message: "Method not found".to_string(),
            data: None,
        };
        let resp = JsonRpcResponse::error(Some(RequestId::Number(1)), error);
        let value = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(value["jsonrpc"], "2.0");
        assert!(value.get("result").is_none());
        assert_eq!(value["error"]["code"], -32601);
        assert_eq!(value["error"]["message"], "Method not found");
        assert_eq!(value["id"], 1);
        assert!(resp.is_error());
    }

    #[test]
    fn uncorrelated_response_error_omits_id() {
        let error = JsonRpcError {
            code: (-32700).into(),
            message: "Parse error".to_string(),
            data: None,
        };
        let resp = JsonRpcResponse::error(None, error);
        let value = serde_json::to_value(&resp).expect("serialize");
        assert!(value.get("id").is_none());
    }

    #[test]
    fn response_rejects_explicit_null_id_but_accepts_absent_id() {
        let explicit_null = serde_json::from_str::<JsonRpcResponse>(
            r#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}"#,
        );
        assert!(explicit_null.is_err());

        let absent = serde_json::from_str::<JsonRpcResponse>(
            r#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"}}"#,
        )
        .expect("an uncorrelated MCP error omits id");
        assert!(absent.id.is_none());
    }

    #[test]
    fn response_round_trip() {
        let original =
            JsonRpcResponse::success(RequestId::String("abc".to_string()), json!({"tools": []}));
        let json_str = serde_json::to_string(&original).expect("serialize");
        let deserialized: JsonRpcResponse = serde_json::from_str(&json_str).expect("deserialize");
        assert!(!deserialized.is_error());
        assert!(deserialized.result.is_some());
        assert_eq!(deserialized.id, Some(RequestId::String("abc".to_string())));
    }

    #[test]
    fn response_null_result_round_trip_preserves_member_presence() {
        let raw = r#"{"jsonrpc":"2.0","result":null,"id":1}"#;
        let response: JsonRpcResponse = serde_json::from_str(raw).expect("deserialize response");

        assert_eq!(response.result, Some(Value::Null));
        assert!(response.error.is_none());

        let encoded = serde_json::to_value(response).expect("serialize response");
        assert_eq!(encoded.get("result"), Some(&Value::Null));
        assert!(encoded.get("error").is_none());
    }

    #[test]
    fn response_raw_result_preserves_source_and_current_envelope() {
        const SOURCE: &str = r#"{"z":1.20e+4,"nested":{"escaped\/key":"quoted \u0022 value","negativeZero":-0,"integer":123456789012345678901234567890},"a":null}"#;
        let original = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(1),
            SOURCE.to_owned(),
            SOURCE.len(),
        )
        .expect("bounded raw result is admitted");
        let typed =
            JsonRpcResponse::success(RequestId::Number(1), serde_json::from_str(SOURCE).unwrap());
        assert_eq!(original, typed, "source retention does not change equality");
        assert_eq!(original, original.clone());

        let mut changed = original.clone();
        changed.id = Some(RequestId::String("current-owner".to_owned()));
        for response in [&original, &original.clone(), &changed, &changed.clone()] {
            assert_eq!(response.retained_result_source(), Some(SOURCE));
            let encoded = serde_json::to_string(response).unwrap();
            let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&encoded).unwrap();
            assert_eq!(raw["result"].get(), SOURCE);
            let envelope: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(envelope["jsonrpc"], JSONRPC_VERSION);
            assert_eq!(envelope["id"], serde_json::to_value(&response.id).unwrap());
            assert_eq!(envelope.get("result"), response.result.as_ref());
            assert!(!envelope.as_object().unwrap().contains_key("error"));
        }
        assert_eq!(original.id, Some(RequestId::Number(1)));
        changed.jsonrpc = Cow::Borrowed("1.0");
        assert!(serde_json::to_string(&changed).is_err());
        assert!(serde_json::to_string(&original).is_ok());
    }

    #[test]
    fn response_raw_result_accepts_null_and_other_json_values() {
        for source in ["null", "true", "-0", r#""\u0061\/b""#, "[1.20e+4, null]"] {
            let response = JsonRpcResponse::success_with_raw_result(
                RequestId::Number(1),
                source.to_owned(),
                source.len(),
            )
            .expect("a success result may be any JSON value");
            assert_eq!(response.result, Some(serde_json::from_str(source).unwrap()));
            assert!(response.error.is_none());
            let encoded = serde_json::to_string(&response).unwrap();
            let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&encoded).unwrap();
            assert_eq!(raw["result"].get(), source);
            assert_eq!(
                serde_json::from_str::<JsonRpcResponse>(&encoded).unwrap(),
                response
            );
        }
    }

    #[test]
    fn response_raw_result_mutations_never_emit_stale_source() {
        const SENTINEL: &str = "retained-private-result-sentinel";
        const SOURCE: &str = r#"{"z":1.20e+4,"nested":{"token":"retained-private-result-sentinel","items":[1,2]},"scalar":"original","_meta":{"owner":"original"}}"#;
        let original = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(1),
            SOURCE.to_owned(),
            SOURCE.len(),
        )
        .unwrap();
        let mut nested = original.result.clone().unwrap();
        nested["nested"]["items"][0] = json!(99);
        let mut scalar = original.result.clone().unwrap();
        scalar["scalar"] = json!("changed");
        let mut metadata = original.result.clone().unwrap();
        metadata["_meta"]["owner"] = json!("current-owner");
        for (name, result) in [
            ("nested", nested),
            ("scalar", scalar),
            ("metadata", metadata),
            ("replacement", json!({"redacted": true})),
            ("null", Value::Null),
        ] {
            let mut changed = original.clone();
            changed.result = Some(result.clone());
            for response in [&changed, &changed.clone()] {
                assert!(response.retained_result_source().is_none(), "{name}");
                let encoded = serde_json::to_string(response).unwrap();
                let envelope: Value = serde_json::from_str(&encoded).unwrap();
                assert_eq!(envelope.get("result"), Some(&result), "{name}");
                let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                    serde_json::from_str(&encoded).unwrap();
                assert_eq!(
                    raw["result"].get(),
                    serde_json::to_string(&result).unwrap(),
                    "{name}"
                );
                assert_ne!(raw["result"].get(), SOURCE);
                if !result.to_string().contains(SENTINEL) {
                    assert!(!format!("{response:?}").contains(SENTINEL));
                    assert!(!encoded.contains(SENTINEL));
                }
            }
        }

        let mut failure = original.clone();
        failure.result = None;
        failure.error = Some(JsonRpcError {
            code: (-32_603).into(),
            message: "redacted failure".to_owned(),
            data: None,
        });
        failure.id = None;
        for response in [&failure, &failure.clone()] {
            assert!(response.retained_result_source().is_none());
            let encoded = serde_json::to_string(response).unwrap();
            let envelope: Value = serde_json::from_str(&encoded).unwrap();
            assert!(envelope.get("result").is_none());
            assert!(envelope.get("error").is_some());
            assert!(envelope.get("id").is_none());
            assert!(!format!("{response:?}").contains(SENTINEL));
            assert!(!encoded.contains(SENTINEL));
        }
        let mut invalid = original.clone();
        invalid.result = None;
        assert!(serde_json::to_string(&invalid).is_err());
        invalid = original.clone();
        invalid.error = failure.error;
        assert!(serde_json::to_string(&invalid).is_err());
        let raw: std::collections::BTreeMap<String, Box<RawValue>> =
            serde_json::from_str(&serde_json::to_string(&original).unwrap()).unwrap();
        assert_eq!(raw["result"].get(), SOURCE);
    }

    #[test]
    fn response_raw_result_rejects_invalid_duplicate_and_oversized_source() {
        const VALID: &str = r#"{"payload":{"value":1}}"#;
        const MALFORMED: &str = r#"{"payload":{"value":1,}}"#;
        const DUPLICATE: &str = r#"{"payload":{"value":1,"\u0076alue":2}}"#;
        let original = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(1),
            VALID.to_owned(),
            VALID.len(),
        )
        .unwrap();
        let original_wire = serde_json::to_string(&original).unwrap();
        for (source, limit, expected) in [
            (
                MALFORMED,
                MALFORMED.len(),
                RawJsonAdmissionError::InvalidSyntax,
            ),
            (
                DUPLICATE,
                DUPLICATE.len(),
                RawJsonAdmissionError::DuplicateObjectMember,
            ),
            (
                VALID,
                VALID.len() - 1,
                RawJsonAdmissionError::DocumentTooLarge,
            ),
        ] {
            assert!(matches!(
                JsonRpcResponse::success_with_raw_result(
                    RequestId::Number(1), source.to_owned(), limit,
                ),
                Err(JsonRpcAdmissionError::Raw(error)) if error == expected
            ));
            assert_eq!(serde_json::to_string(&original).unwrap(), original_wire);
            let sibling = JsonRpcResponse::success_with_raw_result(
                RequestId::Number(1),
                VALID.to_owned(),
                VALID.len(),
            )
            .expect("valid sibling remains admissible at its exact byte bound");
            assert_eq!(serde_json::to_string(&sibling).unwrap(), original_wire);
        }
        for id in [
            RequestId::Integer("1.5".to_owned()),
            RequestId::String("x".repeat(256)),
        ] {
            assert!(matches!(
                JsonRpcResponse::success_with_raw_result(id, VALID.to_owned(), VALID.len()),
                Err(JsonRpcAdmissionError::InvalidEnvelope)
            ));
        }
    }

    #[test]
    fn response_ingress_keeps_raw_result_in_explicit_admission_sidecar() {
        let source = r#"{"z":1.20e+4,"a":"\u0061"}"#;
        let encoded = format!(r#"{{"jsonrpc":"2.0","result":{source},"id":1}}"#);
        let typed: JsonRpcResponse = serde_json::from_str(&encoded).unwrap();
        assert!(typed.retained_result.is_none());
        let admission = decode_strict_jsonrpc_response(encoded.as_bytes(), encoded.len()).unwrap();
        assert_eq!(admission.raw_result(), Some(source));
        assert!(admission.response().retained_result.is_none());
        assert_eq!(admission.response(), &typed);
    }

    #[test]
    fn obs_01_response_source_recovery_preserves_unrelated_exact_numbers() {
        use crate::result::{
            CoreResultDiscriminatorPolicy, ResultPeerEra, decode_peer_result, encode_result,
        };

        let source = r#"{"resultType":"complete","_meta":{"traceparent":1e10000,"tracestate":"vendor=private-state","baggage":"user=opaque","com.example/decimal":1.20e+4},"extension":{"second":-7.30E-12,"first":123456789012345678901234567890}}"#;
        let expected = r#"{"resultType":"complete","_meta":{"baggage":"user=opaque","com.example/decimal":1.20e+4},"extension":{"second":-7.30E-12,"first":123456789012345678901234567890}}"#;
        let frame = format!(r#"{{"jsonrpc":"2.0","result":{source},"id":7}}"#);
        let admission = decode_strict_jsonrpc_response(frame.as_bytes(), frame.len())
            .expect("the admitted huge exponent remains syntactically valid JSON");
        let (decoded, _) = decode_peer_result(
            admission
                .raw_result()
                .expect("success retains its exact result source"),
            ResultPeerEra::Modern,
            &CoreResultDiscriminatorPolicy,
        )
        .expect("invalid optional telemetry cannot fail the application result");
        let recovered_source = encode_result(&decoded);
        assert_eq!(recovered_source, expected);

        let forwarded = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(7),
            recovered_source,
            expected.len(),
        )
        .expect("the recovered exact result remains admissible for re-encoding");
        assert_eq!(forwarded.retained_result_source(), Some(expected));
        for response in [&forwarded, &forwarded.clone()] {
            let encoded = serde_json::to_string(response).unwrap();
            let raw: std::collections::BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(&encoded).unwrap();
            assert_eq!(raw["result"].get(), expected);
            assert!(!encoded.contains("private-state"));
        }
    }

    #[test]
    fn obs_01_trace_recovery_invalidates_stale_request_and_response_sources() {
        let source = r#"{"z":1.20e+4,"_meta":{"traceparent":"private-invalid-parent","tracestate":"vendor=private-state","baggage":"user=opaque","com.example/number":123456789012345678901234567890},"a":{"_meta":{"traceparent":"application data"}}}"#;
        let mut notification = JsonRpcRequest::notification_with_raw_params(
            "notifications/source",
            source.to_owned(),
            source.len(),
        )
        .unwrap();
        let mut response = JsonRpcResponse::success_with_raw_result(
            RequestId::Number(7),
            source.to_owned(),
            source.len(),
        )
        .unwrap();
        assert_eq!(response.retained_result_source(), Some(source));
        for payload in [
            notification.params.as_mut().unwrap(),
            response.result.as_mut().unwrap(),
        ] {
            let (trace, report) = crate::common_types::recover_payload_trace_context(payload);
            assert_eq!(report.rejected_count(), 2);
            assert_eq!(trace.traceparent(), None);
            assert_eq!(trace.tracestate(), None);
            assert_eq!(trace.baggage(), Some("user=opaque"));
            assert_eq!(payload["a"]["_meta"]["traceparent"], "application data");
        }
        assert!(response.retained_result_source().is_none());
        for request in [&notification, &notification.clone()] {
            let encoded = serde_json::to_string(request).unwrap();
            let wire: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(wire.get("params"), request.params.as_ref());
            assert!(!encoded.contains("private-invalid-parent"));
            assert!(!encoded.contains("private-state"));
            assert_eq!(wire["params"]["_meta"]["baggage"], "user=opaque");
        }
        for response in [&response, &response.clone()] {
            assert!(response.retained_result_source().is_none());
            let encoded = serde_json::to_string(response).unwrap();
            let wire: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(wire.get("result"), response.result.as_ref());
            assert!(!encoded.contains("private-invalid-parent"));
            assert!(!encoded.contains("private-state"));
            assert_eq!(wire["result"]["_meta"]["baggage"], "user=opaque");
        }
    }

    #[test]
    fn obs_01_error_data_recovers_trace_without_changing_application_error() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        for (trace_fields, retained) in [
            (
                r#""traceparent":1e10000,"tracestate":"vendor=private-state","baggage":"user=opaque""#.to_owned(),
                r#""baggage":"user=opaque""#.to_owned(),
            ),
            (
                format!(r#""traceparent":"{parent}","tracestate":1e10000,"baggage":"user=opaque""#),
                format!(r#""traceparent":"{parent}","baggage":"user=opaque""#),
            ),
            (
                format!(r#""traceparent":"{parent}","tracestate":"vendor=value","baggage":{{"nested":1e10000}}"#),
                format!(r#""traceparent":"{parent}","tracestate":"vendor=value""#),
            ),
        ] {
            let source = format!(
                r#"{{"jsonrpc":"2.0","error":{{"code":-32602,"message":"application failure","data":{{"_meta":{{{trace_fields},"com.example/number":1.20e+4}},"detail":{{"_meta":{{"traceparent":"application data"}}}}}}}},"id":7}}"#
            );
            let expected: Value = serde_json::from_str(&format!(
                r#"{{"_meta":{{{retained},"com.example/number":1.20e+4}},"detail":{{"_meta":{{"traceparent":"application data"}}}}}}"#
            ))
            .unwrap();
            let admission = decode_strict_jsonrpc_response(source.as_bytes(), source.len())
                .expect("malformed optional trace cannot replace the peer's application error");
            let response = admission.response();
            assert_eq!(response.id, Some(RequestId::Number(7)));
            assert!(admission.raw_result().is_none());
            let error = response.error.as_ref().expect("the error outcome remains an error");
            assert_eq!(serde_json::to_value(&error.code).unwrap(), json!(-32602));
            assert_eq!(error.message, "application failure");
            assert_eq!(error.data.as_ref(), Some(&expected));
            let direct: JsonRpcResponse = serde_json::from_str(&source).unwrap();
            assert_eq!(&direct, response);
            assert_eq!(
                serde_json::from_str::<Value>(&serde_json::to_string(response).unwrap()).unwrap()
                    ["error"]["data"],
                expected,
                "serialized error data must already be recovered before any typed re-decode"
            );
            let round_trip: JsonRpcResponse =
                serde_json::from_str(&serde_json::to_string(response).unwrap()).unwrap();
            assert_eq!(round_trip.error.as_ref().unwrap().data.as_ref(), Some(&expected));
            assert!(!format!("{response:?}").contains("private-state"));
        }
    }

    #[test]
    fn response_rejects_both_or_neither_outcome_members() {
        for raw in [
            r#"{"jsonrpc":"2.0","result":null,"error":{"code":-32603,"message":"failure"},"id":1}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
        ] {
            let error = serde_json::from_str::<JsonRpcResponse>(raw)
                .expect_err("invalid response envelope must be rejected");
            assert!(error.to_string().contains("exactly one"));
        }

        let both = JsonRpcResponse {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: Some(Value::Null),
            error: Some(JsonRpcError {
                code: (-32_603).into(),
                message: "failure".to_string(),
                data: None,
            }),
            id: Some(RequestId::Number(1)),
            retained_result: None,
        };
        assert!(serde_json::to_value(both).is_err());

        let neither = JsonRpcResponse {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: None,
            error: None,
            id: Some(RequestId::Number(1)),
            retained_result: None,
        };
        assert!(serde_json::to_value(neither).is_err());
    }

    #[test]
    fn response_rejects_unknown_top_level_envelope_members() {
        let error = serde_json::from_str::<JsonRpcResponse>(
            r#"{"jsonrpc":"2.0","result":null,"id":1,"extension":true}"#,
        )
        .expect_err("response envelopes are closed");

        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn response_validation_rejects_uncorrelated_success() {
        let response = JsonRpcResponse {
            jsonrpc: Cow::Borrowed(JSONRPC_VERSION),
            result: Some(Value::Null),
            error: None,
            id: None,
            retained_result: None,
        };

        assert_eq!(
            response.validate(),
            Err("JSON-RPC success response must contain an id")
        );
        assert!(serde_json::to_value(response).is_err());
        assert!(
            serde_json::from_str::<JsonRpcResponse>(r#"{"jsonrpc":"2.0","result":null}"#).is_err()
        );
    }

    // ========================================================================
    // JsonRpcMessage Tests
    // ========================================================================

    #[test]
    fn message_request_variant() {
        let req = JsonRpcRequest::new("tools/list", None, 1i64);
        let msg = JsonRpcMessage::Request(req);
        let value = serde_json::to_value(&msg).expect("serialize");
        assert_eq!(value["method"], "tools/list");
    }

    #[test]
    fn message_response_variant() {
        let resp = JsonRpcResponse::success(RequestId::Number(1), json!("ok"));
        let msg = JsonRpcMessage::Response(resp);
        let value = serde_json::to_value(&msg).expect("serialize");
        assert_eq!(value["result"], "ok");
    }

    #[test]
    fn message_deserialize_as_request() {
        let json_str = r#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#;
        let msg: JsonRpcMessage = serde_json::from_str(json_str).expect("deserialize");
        let (method, id) = match msg {
            JsonRpcMessage::Request(req) => (req.method, req.id),
            JsonRpcMessage::Response(_) => (String::new(), None),
        };
        assert_eq!(method, "tools/list");
        assert_eq!(id, Some(RequestId::Number(1)));
    }

    #[test]
    fn message_deserialize_as_response() {
        let json_str = r#"{"jsonrpc":"2.0","result":{"tools":[]},"id":1}"#;
        let msg: JsonRpcMessage = serde_json::from_str(json_str).expect("deserialize");
        let (is_error, id) = match msg {
            JsonRpcMessage::Response(resp) => (resp.is_error(), resp.id),
            JsonRpcMessage::Request(_) => (true, None),
        };
        assert!(!is_error);
        assert_eq!(id, Some(RequestId::Number(1)));
    }

    fn final_completion_request(context: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","method":"completion/complete","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"{}","io.modelcontextprotocol/clientCapabilities":{{}}}},"ref":{{"type":"ref/prompt","name":"deploy"}},"argument":{{"name":"environment","value":"pro"}},{context}}},"id":1}}"#,
            crate::FINAL_PROTOCOL_VERSION
        )
    }

    /// Requests and notifications with params decode through the public
    /// message type to exactly what the request type decodes from the same
    /// text. The completion case goes through the request's raw-source params
    /// validation, which only sees the exact source bytes.
    #[test]
    fn message_serde_decodes_requests_and_notifications_with_params() {
        let completion = final_completion_request(r#""context":{"arguments":{"key":"one"}}"#);
        for text in [
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"probe","arguments":{}},"id":1}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"probe","progress":1}}"#,
            completion.as_str(),
        ] {
            let direct = serde_json::from_str::<JsonRpcRequest>(text)
                .unwrap_or_else(|error| panic!("the request type decodes {text}: {error}"));
            let decoded = match serde_json::from_str::<JsonRpcMessage>(text) {
                Ok(JsonRpcMessage::Request(request)) => request,
                other => panic!("{text} must decode as a request, got {other:?}"),
            };
            assert!(decoded.params.is_some(), "{text}");
            assert_eq!(decoded.jsonrpc, direct.jsonrpc);
            assert_eq!(decoded.method, direct.method);
            assert_eq!(decoded.params, direct.params);
            assert_eq!(decoded.id, direct.id);
        }

        for text in [
            r#"{"jsonrpc":"2.0","result":{"tools":[]},"id":1}"#,
            r#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"missing"},"id":1}"#,
        ] {
            assert!(
                matches!(
                    serde_json::from_str::<JsonRpcMessage>(text),
                    Ok(JsonRpcMessage::Response(_))
                ),
                "{text} must still decode as a response"
            );
        }
    }

    /// The same texts differing in one member the request type refuses are
    /// refused through the public message type too. The duplicate `context`
    /// is caught only by the raw params validation, so this also fails if the
    /// message decoder stops handing the request its exact source bytes.
    #[test]
    fn message_serde_refuses_what_the_request_type_refuses() {
        let duplicate_context = final_completion_request(
            r#""context":{"arguments":{"key":"one"}},"context":{"arguments":{"key":"two"}}"#,
        );
        for text in [
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"probe","arguments":{}},"id":null}"#,
            duplicate_context.as_str(),
        ] {
            assert!(
                serde_json::from_str::<JsonRpcRequest>(text).is_err(),
                "the request type refuses {text}"
            );
            assert!(
                serde_json::from_str::<JsonRpcMessage>(text).is_err(),
                "the message type must refuse {text}"
            );
        }
    }

    #[test]
    fn message_rejects_mixed_request_and_response_envelopes() {
        for raw in [
            r#"{"jsonrpc":"2.0","method":"tools/list","result":null,"id":1}"#,
            r#"{"jsonrpc":"2.0","params":{},"error":{"code":-32603,"message":"failure"},"id":1}"#,
        ] {
            assert!(
                serde_json::from_str::<JsonRpcMessage>(raw).is_err(),
                "mixed envelope was accepted: {raw}"
            );
        }
    }

    #[test]
    fn message_validation_catches_public_field_mutation() {
        let mut request = JsonRpcRequest::new("tools/list", None, 1_i64);
        request.jsonrpc = Cow::Borrowed("2.1");
        let message = JsonRpcMessage::Request(request);

        assert_eq!(message.validate(), Err("jsonrpc must be exactly \"2.0\""));
    }

    // ========================================================================
    // JSONRPC_VERSION constant test
    // ========================================================================

    #[test]
    fn jsonrpc_version_constant() {
        assert_eq!(JSONRPC_VERSION, "2.0");
    }

    #[test]
    fn swar_json_string_and_bom_scanners_match_bytewise_for_all_lanes_and_bytes() {
        for pos in 0..16_usize {
            for byte in 0_u8..=u8::MAX {
                let mut buf = [b'a'; 16];
                buf[pos] = byte;
                let expected_special = buf
                    .iter()
                    .position(|&b| b < 0x20 || b == b'"' || b == b'\\');
                assert_eq!(
                    find_json_string_special(&buf),
                    expected_special,
                    "find_json_string_special mismatch at pos={pos}, byte=0x{byte:02x}"
                );
                let expected_bom_lead = buf.iter().position(|&b| b == 0xef);
                assert_eq!(
                    find_byte(&buf, 0xef),
                    expected_bom_lead,
                    "find_byte mismatch at pos={pos}, byte=0x{byte:02x}"
                );
            }
        }

        // Preserve error precedence for an unterminated string that crosses the
        // decoded string byte limit before EOF.
        let mut unterminated = String::from(r#"{"jsonrpc":"2.0","method":""#);
        unterminated.push_str(&"a".repeat(32));
        let err = scan_raw_json_document(
            unterminated.as_bytes(),
            16,
            RawJsonTopLevel::JsonRpcObject,
            ScanMode::Document,
        )
        .err()
        .expect("over-limit unterminated document must fail");
        assert_eq!(err.error, RawJsonAdmissionError::DocumentTooLarge);

        let mut scanner = RawJsonScanner::new(&unterminated, 16, ScanMode::Document);
        scanner.position = r#"{"jsonrpc":"2.0","method":"#.len();
        assert_eq!(
            scanner.parse_string(false),
            Err(RawJsonAdmissionError::TooManyDecodedStringBytes)
        );
    }
}
