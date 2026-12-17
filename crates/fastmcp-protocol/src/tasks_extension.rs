//! Exact wire types for the `io.modelcontextprotocol/tasks` extension.
//!
//! These types deliberately model the final Tasks vocabulary independently of
//! the legacy task runtime. They admit only decoded task identifiers within
//! the protocol's 1 KiB limit; enforcement of the larger pre-unescape raw
//! JSON-token limit remains at the raw-ingress security boundary.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::de::Error as _;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use crate::common_types::{JsonInteger, OpenMetadata, SERDE_JSON_RAW_VALUE_TOKEN};
use crate::jsonrpc::{JSONRPC_VERSION, RequestId};
use crate::messages::{
    FinalCallToolResult, FinalEmbeddedInputRequest, FinalEmbeddedInputResponse, FinalInputContract,
    FinalInputResponseCorrelationError, SubscriptionFilter,
};
use crate::protocol_version::FINAL_PROTOCOL_VERSION;

struct WireValue(String);

impl WireValue {
    fn into_json(self) -> String {
        self.0
    }
}

impl<'de> Deserialize<'de> for WireValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct WireValueVisitor;

        impl<'de> serde::de::Visitor<'de> for WireValueVisitor {
            type Value = WireValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let Some(key) = map.next_key::<std::borrow::Cow<'_, str>>()? else {
                    return Err(A::Error::custom("raw JSON value is missing its source"));
                };
                if key != SERDE_JSON_RAW_VALUE_TOKEN {
                    return Err(A::Error::custom("invalid raw JSON value source"));
                }
                let source = map.next_value::<std::borrow::Cow<'_, str>>()?;
                Ok(WireValue(source.into_owned()))
            }

            fn visit_newtype_struct<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                let value = Value::deserialize(deserializer)?;
                serde_json::to_string(&value)
                    .map(WireValue)
                    .map_err(D2::Error::custom)
            }
        }

        let wire = deserializer
            .deserialize_newtype_struct(SERDE_JSON_RAW_VALUE_TOKEN, WireValueVisitor)?;
        // Standalone Task decoders have no enclosing JSON-RPC admission.
        // Check once, before any map can collapse names or a completed
        // result can retain ambiguous source for exact replay.
        crate::jsonrpc::admit_raw_jsonrpc_document(
            wire.0.as_bytes(),
            fastmcp_core::limits::HARD_JSON_RPC_MAX_BODY_BYTES,
        )
        .map_err(D::Error::custom)?;
        Ok(wire)
    }
}

/// The negotiated Tasks extension identifier.
pub const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";
/// Exact task-get method name.
pub const TASK_GET: &str = "tasks/get";
/// Exact task-update method name.
pub const TASK_UPDATE: &str = "tasks/update";
/// Exact task-cancel method name.
pub const TASK_CANCEL: &str = "tasks/cancel";
/// Exact task-status notification method name.
pub const TASK_STATUS_NOTIFICATION: &str = "notifications/tasks";
/// Legacy task-link metadata is forbidden inside a Task's inlined result.
pub const RELATED_TASK_META_KEY: &str = "io.modelcontextprotocol/related-task";
/// Maximum decoded UTF-8 bytes in a task ID.
pub const MAX_TASK_ID_BYTES: usize = 1024;
/// Maximum entries retained in either task input map.
pub const MAX_TASK_INPUT_MAP_ENTRIES: usize = 128;
/// Maximum task identifiers retained in one subscription filter fragment.
pub const MAX_TASK_SUBSCRIPTION_IDS: usize = 128;
/// Tasks-owned key composed into a final core subscription filter.
pub const TASK_SUBSCRIPTION_IDS_KEY: &str = "taskIds";

/// Composes the Tasks `taskIds` fragment into a final core subscription filter.
///
/// The core filter remains schema-open and extension-neutral. This function is
/// the sole typed attachment point that assigns Tasks semantics to its
/// `taskIds` member. Request order and duplicates are retained exactly; stream
/// matching applies exact decoded-ID set semantics later.
pub fn set_task_subscription_ids(
    filter: &mut SubscriptionFilter,
    task_ids: Vec<TaskId>,
) -> Result<(), TaskWireError> {
    validate_task_subscription_id_count(task_ids.len())?;
    if filter.additional.contains_key(TASK_SUBSCRIPTION_IDS_KEY) {
        return Err(TaskWireError::Invalid("taskIds"));
    }
    let encoded = serde_json::to_value(task_ids).map_err(|_| TaskWireError::Invalid("taskIds"))?;
    filter
        .additional
        .insert(TASK_SUBSCRIPTION_IDS_KEY.to_owned(), encoded);
    Ok(())
}

/// Decodes the Tasks fragment from a final core subscription filter.
///
/// Absence means that the subscription requests no Task events. An empty array
/// is retained as a present, empty selection and likewise matches no events.
pub fn task_subscription_ids(
    filter: &SubscriptionFilter,
) -> Result<Option<Vec<TaskId>>, TaskWireError> {
    let Some(value) = filter.additional.get(TASK_SUBSCRIPTION_IDS_KEY) else {
        return Ok(None);
    };
    let task_ids: Vec<TaskId> =
        serde_json::from_value(value.clone()).map_err(|_| TaskWireError::Invalid("taskIds"))?;
    validate_task_subscription_id_count(task_ids.len())?;
    Ok(Some(task_ids))
}

fn validate_task_subscription_id_count(count: usize) -> Result<(), TaskWireError> {
    if count > MAX_TASK_SUBSCRIPTION_IDS {
        return Err(TaskWireError::Invalid("taskIds"));
    }
    Ok(())
}

/// A decoded opaque task identifier.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct TaskId(String);

impl TaskId {
    /// Validates and retains an opaque task identifier byte-for-byte.
    pub fn parse(value: impl Into<String>) -> Result<Self, TaskWireError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_TASK_ID_BYTES {
            return Err(TaskWireError::Invalid("taskId"));
        }
        if value.chars().any(char::is_control) {
            return Err(TaskWireError::Invalid("taskId"));
        }
        Ok(Self(value))
    }

    /// Returns the exact decoded identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for TaskId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)
            .and_then(|value| Self::parse(value).map_err(serde::de::Error::custom))
    }
}

/// One exact reason a Tasks wire value was rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TaskWireError {
    /// A field was absent, malformed, out of range, or inconsistent.
    Invalid(&'static str),
    /// An embedded input response did not match its request descriptor.
    InputResponseKind,
}

impl fmt::Display for TaskWireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(field) => write!(formatter, "invalid {field}"),
            Self::InputResponseKind => {
                formatter.write_str("task input response kind does not match request")
            }
        }
    }
}

impl std::error::Error for TaskWireError {}

/// A canonical positive integer millisecond duration.
///
/// The composed Tasks profile accepts only positive mathematical JSON
/// integers that fit the local `u64` millisecond domain. Equivalent integral
/// input spellings are emitted as canonical integer text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskDuration(String);

/// Failure while converting a final task duration for a bounded local runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskDurationConversionError {
    /// The wire value cannot be represented as a positive `u64` millisecond
    /// duration.
    RuntimeOutOfRange,
}

impl fmt::Display for TaskDurationConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .write_str("task duration cannot be represented as a positive u64 millisecond duration")
    }
}

impl std::error::Error for TaskDurationConversionError {}

impl TaskDuration {
    /// Admits and canonicalizes a positive JSON mathematical integer.
    pub fn from_json_integer(value: JsonInteger) -> Result<Self, TaskWireError> {
        let millis = task_duration_runtime_millis(value.as_str())
            .map_err(|_| TaskWireError::Invalid("duration"))?;
        if millis == 0 {
            return Err(TaskWireError::Invalid("duration"));
        }
        Ok(Self(millis.to_string()))
    }

    /// Returns the canonical positive-integer wire spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Converts this wire value into the bounded local millisecond domain.
    ///
    /// This is intentionally checked: the final Tasks schema has no maximum,
    /// while local duration APIs accept at most `u64` milliseconds.
    pub fn try_as_millis(&self) -> Result<u64, TaskDurationConversionError> {
        self.0
            .parse()
            .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)
    }
}

impl Serialize for TaskDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let millis = self.try_as_millis().map_err(serde::ser::Error::custom)?;
        serializer.serialize_u64(millis)
    }
}

impl<'de> Deserialize<'de> for TaskDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        JsonInteger::deserialize(deserializer)
            .and_then(|value| Self::from_json_integer(value).map_err(serde::de::Error::custom))
    }
}

fn task_duration_runtime_millis(lexeme: &str) -> Result<u64, TaskDurationConversionError> {
    if lexeme.starts_with('-') {
        return Err(TaskDurationConversionError::RuntimeOutOfRange);
    }
    let (mantissa, exponent) = match lexeme.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent),
        None => (lexeme, "0"),
    };
    let exponent = exponent
        .parse::<i128>()
        .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let fraction_len = i128::try_from(fraction.len())
        .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)?;
    let decimal_shift = exponent
        .checked_sub(fraction_len)
        .ok_or(TaskDurationConversionError::RuntimeOutOfRange)?;
    let integer_digits = if decimal_shift >= 0 {
        let zeroes = usize::try_from(decimal_shift)
            .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)?;
        let length = digits
            .len()
            .checked_add(zeroes)
            .ok_or(TaskDurationConversionError::RuntimeOutOfRange)?;
        if length > 20 {
            return Err(TaskDurationConversionError::RuntimeOutOfRange);
        }
        format!("{digits}{}", "0".repeat(zeroes))
    } else {
        let trimmed = usize::try_from(decimal_shift.unsigned_abs())
            .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)?;
        let Some(length) = digits.len().checked_sub(trimmed) else {
            return Err(TaskDurationConversionError::RuntimeOutOfRange);
        };
        if !digits[length..].bytes().all(|byte| byte == b'0') {
            return Err(TaskDurationConversionError::RuntimeOutOfRange);
        }
        digits[..length].to_owned()
    };
    let normalized = integer_digits.trim_start_matches('0');
    if normalized.is_empty() {
        return Ok(0);
    }
    if normalized.len() > 20 {
        return Err(TaskDurationConversionError::RuntimeOutOfRange);
    }
    normalized
        .parse()
        .map_err(|_| TaskDurationConversionError::RuntimeOutOfRange)
}

/// A strict final task timestamp retained in canonical final spelling.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct TaskTimestamp(String);

impl TaskTimestamp {
    /// Parses an exact final timestamp, preserving only its canonical UTC form.
    pub fn parse(value: impl Into<String>) -> Result<Self, TaskWireError> {
        let value = value.into();
        if value.len() > 64
            || !value.is_ascii()
            || value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        {
            return Err(TaskWireError::Invalid("timestamp"));
        }
        let bytes = value.as_bytes();
        if bytes.len() < 20
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return Err(TaskWireError::Invalid("timestamp"));
        }
        let year = decimal(&bytes[0..4])?;
        let month = decimal(&bytes[5..7])?;
        let day = decimal(&bytes[8..10])?;
        let hour = decimal(&bytes[11..13])?;
        let minute = decimal(&bytes[14..16])?;
        let second = decimal(&bytes[17..19])?;
        if year == 0
            || month == 0
            || month > 12
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(TaskWireError::Invalid("timestamp"));
        }
        let zone_index = if bytes.get(19) == Some(&b'.') {
            let mut index = 20;
            while bytes.get(index).is_some_and(u8::is_ascii_digit) {
                index += 1;
            }
            if index == 20 || index - 20 > 9 {
                return Err(TaskWireError::Invalid("timestamp"));
            }
            index
        } else {
            19
        };
        if bytes.get(zone_index) == Some(&b'Z') && bytes.len() == zone_index + 1 {
            Ok(Self(value))
        } else if matches!(bytes.get(zone_index), Some(b'+' | b'-'))
            && bytes.len() == zone_index + 6
            && bytes[zone_index + 3] == b':'
        {
            let offset_hour = decimal(&bytes[zone_index + 1..zone_index + 3])?;
            let offset_minute = decimal(&bytes[zone_index + 4..zone_index + 6])?;
            if offset_hour > 23
                || offset_minute > 59
                || (bytes[zone_index] == b'-' && offset_hour == 0 && offset_minute == 0)
            {
                return Err(TaskWireError::Invalid("timestamp"));
            }
            Ok(Self(value))
        } else {
            Err(TaskWireError::Invalid("timestamp"))
        }
    }

    /// Returns the exact admitted timestamp spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for TaskTimestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)
            .and_then(|value| Self::parse(value).map_err(serde::de::Error::custom))
    }
}

fn decimal(bytes: &[u8]) -> Result<u32, TaskWireError> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(TaskWireError::Invalid("timestamp"));
    }
    bytes
        .iter()
        .try_fold(0_u32, |number, byte| {
            number
                .checked_mul(10)
                .and_then(|number| number.checked_add(u32::from(*byte - b'0')))
        })
        .ok_or(TaskWireError::Invalid("timestamp"))
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

/// Exact task lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

/// Typed descriptor map carried by an input-required task.
pub type TaskInputRequests = BTreeMap<String, FinalEmbeddedInputRequest>;
/// Typed result map carried by a task update.
pub type TaskInputResponses = BTreeMap<String, FinalEmbeddedInputResponse>;

/// Correlates input responses with the exact embedded descriptors that requested them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskInputLedger(BTreeMap<String, FinalInputContract>);

impl TaskInputLedger {
    /// Checks the typed request map without copying schemas into a ledger.
    pub fn validate_requests(requests: &TaskInputRequests) -> Result<(), TaskWireError> {
        Self::check_count(requests)?;
        for request in requests.values() {
            request
                .validate_for_input_requests()
                .map_err(|_| TaskWireError::Invalid("inputRequests"))?;
        }
        Ok(())
    }

    fn check_count(requests: &TaskInputRequests) -> Result<(), TaskWireError> {
        if requests.len() > MAX_TASK_INPUT_MAP_ENTRIES {
            return Err(TaskWireError::Invalid("inputRequests"));
        }
        Ok(())
    }

    /// Records the expected response kind and any form or sampling input validators.
    pub fn from_requests(requests: &TaskInputRequests) -> Result<Self, TaskWireError> {
        Self::check_count(requests)?;
        let mut contracts = BTreeMap::new();
        for (key, request) in requests {
            let contract = request
                .response_contract()
                .map_err(|_| TaskWireError::Invalid("inputRequests"))?;
            contracts.insert(key.clone(), contract);
        }
        Ok(Self(contracts))
    }

    /// Check the size of the supplied update before ignoring stale or
    /// unknown keys. This bound is independent of the current Task state.
    pub fn validate_response_count(responses: &TaskInputResponses) -> Result<(), TaskWireError> {
        if responses.len() > MAX_TASK_INPUT_MAP_ENTRIES {
            return Err(TaskWireError::Invalid("inputResponses"));
        }
        Ok(())
    }

    /// Requires each supplied response for an outstanding key to match its
    /// request descriptor.
    ///
    /// Task updates may acknowledge a strict subset of outstanding requests;
    /// the task remains `input_required` until all required input arrives.
    /// Unknown or already-satisfied keys are intentionally ignored by this
    /// check. The state machine filters them before mutating its ledger.
    pub fn validate_responses(&self, responses: &TaskInputResponses) -> Result<(), TaskWireError> {
        Self::validate_response_count(responses)?;
        for (key, response) in responses {
            let Some(contract) = self.0.get(key) else {
                continue;
            };
            contract.validate(response).map_err(|error| match error {
                FinalInputResponseCorrelationError::InvalidFormContent => {
                    TaskWireError::Invalid("form response content")
                }
                FinalInputResponseCorrelationError::InvalidSamplingContent => {
                    TaskWireError::Invalid("sampling response content")
                }
                _ => TaskWireError::InputResponseKind,
            })?;
        }
        Ok(())
    }
}

/// Open-preserving final inner error used only by failed Tasks.
#[derive(Clone, Debug, PartialEq)]
pub struct FinalTaskError {
    pub code: JsonInteger,
    pub message: String,
    pub data: Option<Value>,
    pub additional: BTreeMap<String, Value>,
}

impl Serialize for FinalTaskError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = Map::new();
        members.insert(
            "code".to_owned(),
            serde_json::to_value(&self.code).map_err(serde::ser::Error::custom)?,
        );
        members.insert("message".to_owned(), Value::String(self.message.clone()));
        if let Some(data) = &self.data {
            members.insert("data".to_owned(), data.clone());
        }
        for (key, value) in &self.additional {
            if matches!(key.as_str(), "code" | "message" | "data") {
                return Err(serde::ser::Error::custom(
                    "task error additional member collides",
                ));
            }
            members.insert(key.clone(), value.clone());
        }
        Value::Object(members).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FinalTaskError {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        let value = serde_json::from_str(&wire).map_err(D::Error::custom)?;
        Self::from_admitted_value(value).map_err(D::Error::custom)
    }
}

impl FinalTaskError {
    fn from_admitted_value(value: Value) -> serde_json::Result<Self> {
        let Value::Object(mut members) = value else {
            return Err(serde_json::Error::custom("task error must be an object"));
        };
        let code = serde_json::from_value(
            members
                .remove("code")
                .ok_or_else(|| serde_json::Error::custom("task error requires code"))?,
        )?;
        let message = serde_json::from_value(
            members
                .remove("message")
                .ok_or_else(|| serde_json::Error::custom("task error requires message"))?,
        )?;
        Ok(Self {
            code,
            message,
            data: members.remove("data"),
            additional: members.into_iter().collect(),
        })
    }
}

#[derive(Debug)]
struct ExactTaskCallToolResultWire {
    /// Already-validated nested `tools/call` result JSON captured at decode.
    raw: Box<RawValue>,
    /// Typed baseline captured alongside `raw` so serialization detects any
    /// public-field mutation in memory without reparsing `raw`.
    baseline_result: FinalCallToolResult,
    baseline_meta: Option<OpenMetadata>,
    baseline_additional: BTreeMap<String, Value>,
}

/// The final nested `tools/call` result required by a completed Task.
#[derive(Clone, Debug)]
pub struct FinalTaskCallToolResult {
    pub result: FinalCallToolResult,
    pub meta: Option<OpenMetadata>,
    pub additional: BTreeMap<String, Value>,
    /// Exact nested result object retained after peer admission. This is
    /// intentionally private: any public-field mutation falls back to the
    /// canonical local form instead of replaying stale peer state.
    exact_wire: Option<Arc<ExactTaskCallToolResultWire>>,
}

impl FinalTaskCallToolResult {
    fn decode_exact_wire(wire: &str) -> Result<Self, TaskWireError> {
        let raw =
            RawValue::from_string(wire.to_owned()).map_err(|_| TaskWireError::Invalid("result"))?;
        let value =
            serde_json::from_str(raw.get()).map_err(|_| TaskWireError::Invalid("result"))?;
        Self::decode_exact_wire_with_value(raw, value)
    }

    fn decode_exact_wire_with_value(
        raw: Box<RawValue>,
        value: Value,
    ) -> Result<Self, TaskWireError> {
        let Value::Object(mut members) = value else {
            return Err(TaskWireError::Invalid("result"));
        };
        if members.contains_key("resultType") {
            return Err(TaskWireError::Invalid("result"));
        }
        let meta: Option<OpenMetadata> = match members.remove("_meta") {
            None => None,
            Some(Value::Object(entries)) => Some(
                OpenMetadata::try_from_entries(entries)
                    .map_err(|_| TaskWireError::Invalid("result"))?,
            ),
            Some(_) => return Err(TaskWireError::Invalid("result")),
        };
        if meta
            .as_ref()
            .is_some_and(|meta| meta.entries().contains_key(RELATED_TASK_META_KEY))
        {
            return Err(TaskWireError::Invalid("result"));
        }
        let structured_content = members.remove("structuredContent");
        let mut result_members = Map::new();
        for key in ["content", "isError"] {
            if let Some(value) = members.remove(key) {
                result_members.insert(key.to_owned(), value);
            }
        }
        let mut result: FinalCallToolResult = serde_json::from_value(Value::Object(result_members))
            .map_err(|_| TaskWireError::Invalid("result"))?;
        result.structured_content = structured_content;
        let additional: BTreeMap<String, Value> = members.into_iter().collect();
        // A local compatibility diagnostic is never part of emitted protocol
        // wire bytes, so do not retain exact peer source when it is present.
        let exact_wire =
            (!additional.contains_key(TASK_MISSING_RESULT_TYPE_DIAGNOSTIC)).then(|| {
                Arc::new(ExactTaskCallToolResultWire {
                    raw,
                    baseline_result: result.clone(),
                    baseline_meta: meta.clone(),
                    baseline_additional: additional.clone(),
                })
            });
        Ok(Self {
            result,
            meta,
            additional,
            exact_wire,
        })
    }

    fn validate_members(&self) -> Result<(), TaskWireError> {
        if let Some(meta) = &self.meta {
            meta.validate_as_ordinary()
                .map_err(|_| TaskWireError::Invalid("result"))?;
            if meta.entries().contains_key(RELATED_TASK_META_KEY) {
                return Err(TaskWireError::Invalid("result"));
            }
        }
        for key in self.additional.keys() {
            if key == TASK_MISSING_RESULT_TYPE_DIAGNOSTIC {
                continue;
            }
            // Omitted defaults and optional fields still belong to the typed
            // payload. An additional member must not override that state or
            // introduce an enclosing result discriminator into this object.
            if [
                "content",
                "isError",
                "structuredContent",
                "_meta",
                "resultType",
            ]
            .contains(&key.as_str())
            {
                return Err(TaskWireError::Invalid("result"));
            }
        }
        Ok(())
    }

    fn matches_baseline(&self, exact: &ExactTaskCallToolResultWire) -> bool {
        self.result.is_error == exact.baseline_result.is_error
            && self.result.content == exact.baseline_result.content
            && option_json_values_equal(
                self.result.structured_content.as_ref(),
                exact.baseline_result.structured_content.as_ref(),
            )
            && option_open_metadata_equal(self.meta.as_ref(), exact.baseline_meta.as_ref())
            && additional_maps_equal(&self.additional, &exact.baseline_additional)
    }

    /// Compares two completed-task results by their serialized JSON value
    /// semantics without reparsing unchanged exact wire buffers when both sides
    /// retain identical validated source bytes.
    pub fn wire_values_equal(&self, other: &Self) -> Result<bool, TaskWireError> {
        self.validate_members()?;
        other.validate_members()?;
        if let (Some(left), Some(right)) = (&self.exact_wire, &other.exact_wire)
            && self.matches_baseline(left)
            && other.matches_baseline(right)
            && (Arc::ptr_eq(left, right) || left.raw.get() == right.raw.get())
        {
            return Ok(true);
        }
        let left = serde_json::to_value(self).map_err(|_| TaskWireError::Invalid("result"))?;
        let right = serde_json::to_value(other).map_err(|_| TaskWireError::Invalid("result"))?;
        Ok(left == right)
    }

    fn canonical_value(&self) -> Result<Value, TaskWireError> {
        self.validate_members()?;
        let Value::Object(mut members) =
            serde_json::to_value(&self.result).map_err(|_| TaskWireError::Invalid("result"))?
        else {
            return Err(TaskWireError::Invalid("result"));
        };
        if let Some(structured_content) = &self.result.structured_content {
            members.insert("structuredContent".to_owned(), structured_content.clone());
        }
        if let Some(meta) = &self.meta {
            members.insert(
                "_meta".to_owned(),
                Value::Object(
                    meta.entries()
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect(),
                ),
            );
        }
        for (key, value) in &self.additional {
            if key == TASK_MISSING_RESULT_TYPE_DIAGNOSTIC {
                continue;
            }
            if members.insert(key.clone(), value.clone()).is_some() {
                return Err(TaskWireError::Invalid("result"));
            }
        }
        Ok(Value::Object(members))
    }
}

fn json_values_equal_ignoring_object_order(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, left_value)| {
                    right.get(key).is_some_and(|right_value| {
                        json_values_equal_ignoring_object_order(left_value, right_value)
                    })
                })
        }
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| json_values_equal_ignoring_object_order(left, right))
        }
        _ => left == right,
    }
}

fn option_json_values_equal(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => json_values_equal_ignoring_object_order(left, right),
        _ => false,
    }
}

fn option_open_metadata_equal(left: Option<&OpenMetadata>, right: Option<&OpenMetadata>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            let left_entries = left.entries();
            let right_entries = right.entries();
            left_entries.len() == right_entries.len()
                && left_entries.iter().all(|(key, left_value)| {
                    right_entries.get(key).is_some_and(|right_value| {
                        json_values_equal_ignoring_object_order(left_value, right_value)
                    })
                })
        }
        _ => false,
    }
}

fn additional_maps_equal(
    current: &BTreeMap<String, Value>,
    baseline: &BTreeMap<String, Value>,
) -> bool {
    let mut compared = 0_usize;
    for (key, value) in current {
        if key == TASK_MISSING_RESULT_TYPE_DIAGNOSTIC {
            continue;
        }
        let Some(baseline_value) = baseline.get(key) else {
            return false;
        };
        if !json_values_equal_ignoring_object_order(value, baseline_value) {
            return false;
        }
        compared += 1;
    }
    compared == baseline.len()
}

impl Serialize for FinalTaskCallToolResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate_members().map_err(serde::ser::Error::custom)?;
        if let Some(exact) = &self.exact_wire
            && self.matches_baseline(exact)
        {
            // Compare the typed snapshots in memory. A peer may spell an
            // omitted default explicitly (for example, isError:false); that is
            // not a public-field mutation and must not discard its exact
            // source, while unchanged results emit the pre-validated raw JSON
            // directly without reparsing or cloning large payloads.
            return exact.raw.serialize(serializer);
        }
        self.canonical_value()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FinalTaskCallToolResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        Self::decode_exact_wire(&wire).map_err(D::Error::custom)
    }
}

/// Shared final task fields.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TaskBase {
    #[serde(rename = "taskId")]
    pub task_id: TaskId,
    pub status: TaskStatus,
    #[serde(
        rename = "statusMessage",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub status_message: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: TaskTimestamp,
    #[serde(rename = "lastUpdatedAt")]
    pub last_updated_at: TaskTimestamp,
    #[serde(rename = "ttlMs")]
    pub ttl_ms: Option<TaskDuration>,
    #[serde(
        rename = "pollIntervalMs",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub poll_interval_ms: Option<TaskDuration>,
}

/// Presence state for a required, nullable `ttlMs` member.
///
/// Serde routes an absent member through `Default`, while a present JSON null
/// invokes `deserialize_option`. Keeping those states separate makes omission,
/// unlimited TTL, and a finite TTL unambiguous at the wire boundary.
enum RequiredTaskTtl {
    /// The `ttlMs` member was absent.
    Omitted,
    /// The `ttlMs` member was present with JSON null.
    Unlimited,
    /// The `ttlMs` member was present with a schema-valid JSON number.
    Limited(TaskDuration),
}

impl Default for RequiredTaskTtl {
    fn default() -> Self {
        Self::Omitted
    }
}

impl<'de> Deserialize<'de> for RequiredTaskTtl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<TaskDuration>::deserialize(deserializer).map(|value| match value {
            Some(duration) => Self::Limited(duration),
            None => Self::Unlimited,
        })
    }
}

struct OptionalTaskField<T>(Option<T>);

impl<T> Default for OptionalTaskField<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T> Deserialize<'de> for OptionalTaskField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskBaseWire {
    #[serde(rename = "taskId")]
    task_id: TaskId,
    #[serde(deserialize_with = "crate::messages::deserialize_string_discriminant")]
    status: TaskStatus,
    #[serde(rename = "statusMessage", default)]
    status_message: OptionalTaskField<String>,
    #[serde(rename = "createdAt")]
    created_at: TaskTimestamp,
    #[serde(rename = "lastUpdatedAt")]
    last_updated_at: TaskTimestamp,
    #[serde(rename = "ttlMs", default)]
    ttl_ms: RequiredTaskTtl,
    #[serde(rename = "pollIntervalMs", default)]
    poll_interval_ms: OptionalTaskField<TaskDuration>,
}

impl<'de> Deserialize<'de> for TaskBase {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire: TaskBaseWire = crate::types::deserialize_wire_object(deserializer)?;
        Ok(Self {
            task_id: wire.task_id,
            status: wire.status,
            status_message: wire.status_message.0,
            created_at: wire.created_at,
            last_updated_at: wire.last_updated_at,
            ttl_ms: match wire.ttl_ms {
                RequiredTaskTtl::Omitted => {
                    return Err(D::Error::custom(
                        "task requires an explicit ttlMs member; use null for unlimited",
                    ));
                }
                RequiredTaskTtl::Unlimited => None,
                RequiredTaskTtl::Limited(duration) => Some(duration),
            },
            poll_interval_ms: wire.poll_interval_ms.0,
        })
    }
}

/// Status-discriminated final Task payload.
#[derive(Clone, Debug)]
pub enum Task {
    Working(TaskBase),
    InputRequired {
        base: TaskBase,
        input_requests: TaskInputRequests,
    },
    Completed {
        base: TaskBase,
        result: FinalTaskCallToolResult,
    },
    Failed {
        base: TaskBase,
        error: FinalTaskError,
    },
    Cancelled(TaskBase),
}

impl Task {
    /// Status implied by the payload variant. The editable [`TaskBase::status`]
    /// must match this value before a task can be stored or sent.
    #[must_use]
    pub const fn variant_status(&self) -> TaskStatus {
        match self {
            Self::Working(_) => TaskStatus::Working,
            Self::InputRequired { .. } => TaskStatus::InputRequired,
            Self::Completed { .. } => TaskStatus::Completed,
            Self::Failed { .. } => TaskStatus::Failed,
            Self::Cancelled(_) => TaskStatus::Cancelled,
        }
    }

    /// Borrow outstanding requests only from a consistent input-required
    /// snapshot. Clients send the task ID without serializing the snapshot,
    /// so they cannot rely on the Task encoder to catch an edited status.
    #[must_use]
    pub fn input_requests(&self) -> Option<&TaskInputRequests> {
        match self {
            Self::InputRequired {
                base,
                input_requests,
            } if base.status == TaskStatus::InputRequired => Some(input_requests),
            _ => None,
        }
    }

    /// Returns common fields.
    #[must_use]
    pub fn base(&self) -> &TaskBase {
        match self {
            Self::Working(base) | Self::Cancelled(base) => base,
            Self::InputRequired { base, .. }
            | Self::Completed { base, .. }
            | Self::Failed { base, .. } => base,
        }
    }

    /// Compares two Tasks by their serialized JSON value semantics, optionally
    /// ignoring `lastUpdatedAt`, without reparsing identical retained completed
    /// result wire buffers through `serde_json::Value`.
    pub fn wire_values_equal(
        &self,
        other: &Self,
        ignore_last_updated_at: bool,
    ) -> Result<bool, TaskWireError> {
        if self.base().status != self.variant_status()
            || other.base().status != other.variant_status()
        {
            return Err(TaskWireError::Invalid("status"));
        }
        let mut left_base =
            serde_json::to_value(self.base()).map_err(|_| TaskWireError::Invalid("task"))?;
        let mut right_base =
            serde_json::to_value(other.base()).map_err(|_| TaskWireError::Invalid("task"))?;
        if ignore_last_updated_at {
            if let Some(object) = left_base.as_object_mut() {
                object.remove("lastUpdatedAt");
            }
            if let Some(object) = right_base.as_object_mut() {
                object.remove("lastUpdatedAt");
            }
        }
        let payload_equal = match (self, other) {
            (Self::Working(_), Self::Working(_)) | (Self::Cancelled(_), Self::Cancelled(_)) => true,
            (
                Self::InputRequired {
                    input_requests: left,
                    ..
                },
                Self::InputRequired {
                    input_requests: right,
                    ..
                },
            ) => {
                TaskInputLedger::check_count(left)?;
                TaskInputLedger::check_count(right)?;
                let left = serde_json::to_value(left)
                    .map_err(|_| TaskWireError::Invalid("inputRequests"))?;
                let right = serde_json::to_value(right)
                    .map_err(|_| TaskWireError::Invalid("inputRequests"))?;
                left == right
            }
            (Self::Completed { result: left, .. }, Self::Completed { result: right, .. }) => {
                left.wire_values_equal(right)?
            }
            (Self::Failed { error: left, .. }, Self::Failed { error: right, .. }) => {
                let left =
                    serde_json::to_value(left).map_err(|_| TaskWireError::Invalid("error"))?;
                let right =
                    serde_json::to_value(right).map_err(|_| TaskWireError::Invalid("error"))?;
                left == right
            }
            (left, right) => {
                left.validate_variant_serializable()?;
                right.validate_variant_serializable()?;
                false
            }
        };
        Ok(left_base == right_base && payload_equal)
    }

    fn validate_variant_serializable(&self) -> Result<(), TaskWireError> {
        match self {
            Self::Working(_) | Self::Cancelled(_) => Ok(()),
            Self::InputRequired { input_requests, .. } => {
                TaskInputLedger::check_count(input_requests)?;
                serde_json::to_value(input_requests)
                    .map(|_| ())
                    .map_err(|_| TaskWireError::Invalid("inputRequests"))
            }
            Self::Completed { result, .. } => {
                result.validate_members()?;
                if result
                    .exact_wire
                    .as_ref()
                    .is_some_and(|exact| result.matches_baseline(exact))
                {
                    return Ok(());
                }
                serde_json::to_value(result)
                    .map(|_| ())
                    .map_err(|_| TaskWireError::Invalid("result"))
            }
            Self::Failed { error, .. } => serde_json::to_value(error)
                .map(|_| ())
                .map_err(|_| TaskWireError::Invalid("error")),
        }
    }
}

impl Serialize for Task {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(None)?;
        serialize_task_members(&mut map, self)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for Task {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        decode_task_wire(&wire).map_err(D::Error::custom)
    }
}

/// Decodes a standalone Task from its admitted source. Completed Tasks keep
/// the exact nested `tools/call` result so peer member order and numeric
/// lexemes are not reconstructed through `serde_json::Value`.
fn decode_task_wire(wire: &str) -> Result<Task, TaskWireError> {
    let Value::Object(members) =
        serde_json::from_str(wire).map_err(|_| TaskWireError::Invalid("task"))?
    else {
        return Err(TaskWireError::Invalid("task"));
    };
    decode_task_members(wire, members)
}

fn decode_task_members(wire: &str, mut members: Map<String, Value>) -> Result<Task, TaskWireError> {
    let status: TaskStatus = serde_json::from_value(
        members
            .get("status")
            .filter(|value| value.is_string())
            .cloned()
            .ok_or(TaskWireError::Invalid("status"))?,
    )
    .map_err(|_| TaskWireError::Invalid("status"))?;
    let special = match status {
        TaskStatus::InputRequired => Some(("inputRequests", members.remove("inputRequests"))),
        TaskStatus::Completed => Some(("result", members.remove("result"))),
        TaskStatus::Failed => Some(("error", members.remove("error"))),
        TaskStatus::Working | TaskStatus::Cancelled => None,
    };
    if matches!(status, TaskStatus::Working | TaskStatus::Cancelled)
        && (members.contains_key("inputRequests")
            || members.contains_key("result")
            || members.contains_key("error"))
    {
        return Err(TaskWireError::Invalid("task"));
    }
    let base: TaskBase = serde_json::from_value(Value::Object(members))
        .map_err(|_| TaskWireError::Invalid("task"))?;
    match (status, special) {
        (TaskStatus::Working, _) => Ok(Task::Working(base)),
        (TaskStatus::Cancelled, _) => Ok(Task::Cancelled(base)),
        (TaskStatus::InputRequired, Some((_, Some(Value::Object(inputs))))) => {
            if inputs.len() > MAX_TASK_INPUT_MAP_ENTRIES {
                return Err(TaskWireError::Invalid("inputRequests"));
            }
            // The enclosing source is admitted. Avoid reconstructing and
            // reparsing a raw JSON document for each individual descriptor.
            let mut input_requests = TaskInputRequests::new();
            for (key, value) in inputs {
                let request = FinalEmbeddedInputRequest::from_admitted_value(value)
                    .map_err(|_| TaskWireError::Invalid("inputRequests"))?;
                input_requests.insert(key, request);
            }
            TaskInputLedger::validate_requests(&input_requests)?;
            Ok(Task::InputRequired {
                base,
                input_requests,
            })
        }
        (TaskStatus::Completed, Some((_, Some(value)))) => {
            let raw = raw_completed_task_result(wire)?.to_owned();
            let result = FinalTaskCallToolResult::decode_exact_wire_with_value(raw, value)?;
            Ok(Task::Completed { base, result })
        }
        (TaskStatus::Failed, Some((_, Some(value)))) => {
            let error = FinalTaskError::from_admitted_value(value)
                .map_err(|_| TaskWireError::Invalid("error"))?;
            Ok(Task::Failed { base, error })
        }
        _ => Err(TaskWireError::Invalid("task")),
    }
}

fn serialize_task_members<M>(map: &mut M, task: &Task) -> Result<(), M::Error>
where
    M: SerializeMap,
{
    let base = task.base();
    // The public base is editable independently of the variant. In
    // particular, Working and Cancelled have identical payload shapes.
    if base.status != task.variant_status() {
        return Err(serde::ser::Error::custom(
            "task status does not match its variant",
        ));
    }
    if let Task::InputRequired { input_requests, .. } = task {
        TaskInputLedger::check_count(input_requests).map_err(serde::ser::Error::custom)?;
    }
    map.serialize_entry("taskId", &base.task_id)?;
    map.serialize_entry("status", &base.status)?;
    if let Some(status_message) = &base.status_message {
        map.serialize_entry("statusMessage", status_message)?;
    }
    map.serialize_entry("createdAt", &base.created_at)?;
    map.serialize_entry("lastUpdatedAt", &base.last_updated_at)?;
    map.serialize_entry("ttlMs", &base.ttl_ms)?;
    if let Some(poll_interval_ms) = &base.poll_interval_ms {
        map.serialize_entry("pollIntervalMs", poll_interval_ms)?;
    }
    match task {
        Task::InputRequired { input_requests, .. } => {
            map.serialize_entry("inputRequests", input_requests)?;
        }
        Task::Completed { result, .. } => map.serialize_entry("result", result)?,
        Task::Failed { error, .. } => map.serialize_entry("error", error)?,
        Task::Working(_) | Task::Cancelled(_) => {}
    }
    Ok(())
}

/// Borrows the raw nested result member directly from an admitted Task wire
/// object. `RawValue` retains the exact peer substring, including escaped
/// object-member and string spellings, until the completed-result codec owns
/// a stable copy for later lossless re-emission.
fn raw_completed_task_result(wire: &str) -> Result<&RawValue, TaskWireError> {
    #[derive(Deserialize)]
    struct RawTaskResult<'a> {
        #[serde(borrow)]
        result: Option<&'a RawValue>,
    }

    serde_json::from_str::<RawTaskResult<'_>>(wire)
        .map_err(|_| TaskWireError::Invalid("result"))?
        .result
        .ok_or(TaskWireError::Invalid("result"))
}

/// Required final request parameters shared by all task methods.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRequestMeta {
    #[serde(rename = "_meta")]
    pub meta: OpenMetadata,
}

impl TaskRequestMeta {
    fn validate(&self) -> Result<(), TaskWireError> {
        if self
            .meta
            .protocol_version()
            .map_err(|_| TaskWireError::Invalid("_meta"))?
            != Some(FINAL_PROTOCOL_VERSION)
            || self
                .meta
                .client_capabilities()
                .map_err(|_| TaskWireError::Invalid("_meta"))?
                .is_none()
        {
            return Err(TaskWireError::Invalid("_meta"));
        }
        Ok(())
    }
}

/// Parameters for `tasks/get`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetTaskParams {
    #[serde(flatten)]
    pub request: TaskRequestMeta,
    #[serde(rename = "taskId")]
    pub task_id: TaskId,
}
/// Parameters for `tasks/cancel`.
pub type CancelTaskParams = GetTaskParams;
/// Parameters for `tasks/update`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTaskParams {
    #[serde(flatten)]
    pub request: TaskRequestMeta,
    #[serde(rename = "taskId")]
    pub task_id: TaskId,
    #[serde(
        rename = "inputResponses",
        serialize_with = "serialize_task_input_responses",
        deserialize_with = "deserialize_task_input_responses"
    )]
    pub input_responses: TaskInputResponses,
}

fn serialize_task_input_responses<S>(
    responses: &TaskInputResponses,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    TaskInputLedger::validate_response_count(responses).map_err(serde::ser::Error::custom)?;
    responses.serialize(serializer)
}

fn deserialize_task_input_responses<'de, D>(deserializer: D) -> Result<TaskInputResponses, D::Error>
where
    D: Deserializer<'de>,
{
    struct Responses;

    impl<'de> serde::de::Visitor<'de> for Responses {
        type Value = TaskInputResponses;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded object of Task input responses")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut responses = TaskInputResponses::new();
            while let Some(key) = map.next_key::<String>()? {
                if responses.len() == MAX_TASK_INPUT_MAP_ENTRIES {
                    return Err(A::Error::custom("too many Task input responses"));
                }
                let std::collections::btree_map::Entry::Vacant(slot) = responses.entry(key) else {
                    return Err(A::Error::custom("duplicate Task input response key"));
                };
                slot.insert(map.next_value()?);
            }
            Ok(responses)
        }
    }

    deserializer.deserialize_map(Responses)
}

/// JSON-RPC task request wire value. Its `method` is validated by [`TaskMethodRequest::decode`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TaskMethodRequest<P> {
    pub jsonrpc: String,
    pub id: RequestId,
    pub method: String,
    pub params: P,
}

impl<'de, P: Deserialize<'de>> Deserialize<'de> for TaskMethodRequest<P> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<P> {
            jsonrpc: String,
            id: RequestId,
            method: String,
            params: P,
        }

        let wire: Wire<P> = crate::types::deserialize_wire_object(deserializer)?;
        Ok(Self {
            jsonrpc: wire.jsonrpc,
            id: wire.id,
            method: wire.method,
            params: wire.params,
        })
    }
}

impl<P> TaskMethodRequest<P> {
    /// Creates an exact JSON-RPC request with this method's fixed wire name.
    #[must_use]
    pub fn new(id: RequestId, method: impl Into<String>, params: P) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
        }
    }
}

impl TaskMethodRequest<GetTaskParams> {
    /// Decodes and validates `tasks/get`.
    pub fn decode(value: Value) -> Result<Self, TaskWireError> {
        let request: Self =
            serde_json::from_value(value).map_err(|_| TaskWireError::Invalid("tasks/get"))?;
        if request.jsonrpc != JSONRPC_VERSION || request.method != TASK_GET {
            return Err(TaskWireError::Invalid("tasks/get"));
        }
        request.params.request.validate()?;
        Ok(request)
    }
}
impl TaskMethodRequest<CancelTaskParams> {
    /// Decodes and validates `tasks/cancel`.
    pub fn decode_cancel(value: Value) -> Result<Self, TaskWireError> {
        let request: Self =
            serde_json::from_value(value).map_err(|_| TaskWireError::Invalid("tasks/cancel"))?;
        if request.jsonrpc != JSONRPC_VERSION || request.method != TASK_CANCEL {
            return Err(TaskWireError::Invalid("tasks/cancel"));
        }
        request.params.request.validate()?;
        Ok(request)
    }
}
impl TaskMethodRequest<UpdateTaskParams> {
    /// Decodes and validates `tasks/update` against its input ledger.
    pub fn decode_update(value: Value, ledger: &TaskInputLedger) -> Result<Self, TaskWireError> {
        let request: Self =
            serde_json::from_value(value).map_err(|_| TaskWireError::Invalid("tasks/update"))?;
        if request.jsonrpc != JSONRPC_VERSION || request.method != TASK_UPDATE {
            return Err(TaskWireError::Invalid("tasks/update"));
        }
        request.params.request.validate()?;
        ledger.validate_responses(&request.params.input_responses)?;
        Ok(request)
    }
}

// The same Task fields are flattened into create, get and notification
// envelopes. Optional fields still belong to the Task when omitted.
const TASK_FIELDS: &[&str] = &[
    "taskId",
    "status",
    "statusMessage",
    "createdAt",
    "lastUpdatedAt",
    "ttlMs",
    "pollIntervalMs",
    "inputRequests",
    "result",
    "error",
];

// Each envelope consumes its own discriminator and metadata first. Move the
// remaining fields, including potentially large input maps and tool results.
fn decode_enveloped_task(
    wire: &str,
    members: Map<String, Value>,
) -> Result<(Task, BTreeMap<String, Value>), TaskWireError> {
    let mut fields = Map::new();
    let mut additional = BTreeMap::new();
    for (key, value) in members {
        if TASK_FIELDS.contains(&key.as_str()) {
            fields.insert(key, value);
        } else {
            additional.insert(key, value);
        }
    }
    Ok((decode_task_members(wire, fields)?, additional))
}

/// The `tasks/create` result envelope.
#[derive(Clone, Debug)]
pub struct CreateTaskResult {
    pub task: Task,
    pub meta: Option<OpenMetadata>,
    pub additional: BTreeMap<String, Value>,
}

impl Serialize for CreateTaskResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = serializer.serialize_map(None)?;
        members.serialize_entry("resultType", "task")?;
        serialize_task_members(&mut members, &self.task)?;
        if let Some(meta) = &self.meta {
            meta.validate_as_ordinary()
                .map_err(serde::ser::Error::custom)?;
            members.serialize_entry("_meta", meta)?;
        }
        for (key, value) in &self.additional {
            if matches!(key.as_str(), "resultType" | "_meta") || TASK_FIELDS.contains(&key.as_str())
            {
                return Err(serde::ser::Error::custom(
                    "task create additional member collides",
                ));
            }
            members.serialize_entry(key, value)?;
        }
        members.end()
    }
}
impl<'de> Deserialize<'de> for CreateTaskResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        Self::decode_exact_wire(&wire).map_err(D::Error::custom)
    }
}

impl CreateTaskResult {
    /// Decodes a Tasks `tools/call` result from its admitted source JSON.
    ///
    /// The nested completed-task result retains its source member order and
    /// numeric lexemes. Callers that already retain response source must use
    /// this entry point instead of routing through `serde_json::Value`.
    pub(crate) fn decode_exact_wire(wire: &str) -> Result<Self, TaskWireError> {
        let Value::Object(mut members) =
            serde_json::from_str(wire).map_err(|_| TaskWireError::Invalid("task"))?
        else {
            return Err(TaskWireError::Invalid("task"));
        };
        if members.remove("resultType") != Some(Value::String("task".to_owned())) {
            return Err(TaskWireError::Invalid("resultType"));
        }
        let meta = members
            .remove("_meta")
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| TaskWireError::Invalid("_meta"))?;
        let (task, additional) = decode_enveloped_task(wire, members)?;
        Ok(Self {
            task,
            meta,
            additional,
        })
    }
}

/// Final `complete` result envelope used by get, update, and cancel.
#[derive(Clone, Debug)]
pub struct CompleteTaskResult {
    pub task: Task,
    pub meta: Option<OpenMetadata>,
    pub additional: BTreeMap<String, Value>,
}

/// Bounded compatibility diagnostics for peer task result envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskResultPeerDiagnostic {
    /// A final Tasks peer omitted `resultType`; it was admitted as `complete`
    /// for compatibility, while local emission remains explicit.
    MissingResultType,
}

const TASK_MISSING_RESULT_TYPE_DIAGNOSTIC: &str = "\0fastmcp/tasks/missing-result-type";

fn result_type_diagnostic(
    additional: &BTreeMap<String, Value>,
) -> Option<TaskResultPeerDiagnostic> {
    additional
        .contains_key(TASK_MISSING_RESULT_TYPE_DIAGNOSTIC)
        .then_some(TaskResultPeerDiagnostic::MissingResultType)
}

fn remove_complete_result_type(
    members: &mut Map<String, Value>,
) -> Result<Option<TaskResultPeerDiagnostic>, TaskWireError> {
    // Only actual absence can produce the local compatibility diagnostic.
    members.remove(TASK_MISSING_RESULT_TYPE_DIAGNOSTIC);
    match members.remove("resultType") {
        None => Ok(Some(TaskResultPeerDiagnostic::MissingResultType)),
        Some(Value::String(value)) if value == "complete" => Ok(None),
        Some(_) => Err(TaskWireError::Invalid("resultType")),
    }
}

/// Exact empty `complete` acknowledgement used by `tasks/update` and
/// `tasks/cancel`.
#[derive(Clone, Debug, Default)]
pub struct EmptyTaskResult {
    /// Optional final result metadata.
    pub meta: Option<OpenMetadata>,
    /// Schema-open result siblings retained without authority.
    pub additional: BTreeMap<String, Value>,
}

impl Serialize for EmptyTaskResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = Map::new();
        members.insert(
            "resultType".to_owned(),
            Value::String("complete".to_owned()),
        );
        if let Some(meta) = &self.meta {
            meta.validate_as_ordinary()
                .map_err(serde::ser::Error::custom)?;
            members.insert(
                "_meta".to_owned(),
                serde_json::to_value(meta).map_err(serde::ser::Error::custom)?,
            );
        }
        for (key, value) in &self.additional {
            if key == TASK_MISSING_RESULT_TYPE_DIAGNOSTIC {
                continue;
            }
            if key == "_meta" || members.insert(key.clone(), value.clone()).is_some() {
                return Err(serde::ser::Error::custom(
                    "task acknowledgement additional member collides",
                ));
            }
        }
        Value::Object(members).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EmptyTaskResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        let Value::Object(mut members) = serde_json::from_str(&wire).map_err(D::Error::custom)?
        else {
            return Err(D::Error::custom("task acknowledgement must be an object"));
        };
        let diagnostic = remove_complete_result_type(&mut members).map_err(D::Error::custom)?;
        let meta = members
            .remove("_meta")
            .map(serde_json::from_value)
            .transpose()
            .map_err(D::Error::custom)?;
        if diagnostic.is_some() {
            members.insert(
                TASK_MISSING_RESULT_TYPE_DIAGNOSTIC.to_owned(),
                Value::Bool(true),
            );
        }
        Ok(Self {
            meta,
            additional: members.into_iter().collect(),
        })
    }
}

/// `tasks/get`'s detailed `complete` result.
pub type GetTaskResult = CompleteTaskResult;
/// `tasks/update`'s empty `complete` acknowledgement.
pub type UpdateTaskResult = EmptyTaskResult;
/// `tasks/cancel`'s empty `complete` acknowledgement.
pub type CancelTaskResult = EmptyTaskResult;
impl Serialize for CompleteTaskResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = serializer.serialize_map(None)?;
        members.serialize_entry("resultType", "complete")?;
        serialize_task_members(&mut members, &self.task)?;
        if let Some(meta) = &self.meta {
            meta.validate_as_ordinary()
                .map_err(serde::ser::Error::custom)?;
            members.serialize_entry("_meta", meta)?;
        }
        for (key, value) in &self.additional {
            if key == TASK_MISSING_RESULT_TYPE_DIAGNOSTIC {
                continue;
            }
            if matches!(key.as_str(), "resultType" | "_meta") || TASK_FIELDS.contains(&key.as_str())
            {
                return Err(serde::ser::Error::custom(
                    "task complete additional member collides",
                ));
            }
            members.serialize_entry(key, value)?;
        }
        members.end()
    }
}
impl<'de> Deserialize<'de> for CompleteTaskResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        let Value::Object(mut members) = serde_json::from_str(&wire).map_err(D::Error::custom)?
        else {
            return Err(D::Error::custom("task result must be an object"));
        };
        let diagnostic = remove_complete_result_type(&mut members).map_err(D::Error::custom)?;
        let meta = members
            .remove("_meta")
            .map(serde_json::from_value)
            .transpose()
            .map_err(D::Error::custom)?;
        let (task, mut additional) =
            decode_enveloped_task(&wire, members).map_err(D::Error::custom)?;
        if diagnostic.is_some() {
            additional.insert(
                TASK_MISSING_RESULT_TYPE_DIAGNOSTIC.to_owned(),
                Value::Bool(true),
            );
        }
        Ok(Self {
            task,
            meta,
            additional,
        })
    }
}

impl CompleteTaskResult {
    /// Returns the bounded compatibility diagnostic attached during peer decode.
    #[must_use]
    pub fn peer_diagnostic(&self) -> Option<TaskResultPeerDiagnostic> {
        result_type_diagnostic(&self.additional)
    }
}

impl EmptyTaskResult {
    /// Returns the bounded compatibility diagnostic attached during peer decode.
    #[must_use]
    pub fn peer_diagnostic(&self) -> Option<TaskResultPeerDiagnostic> {
        result_type_diagnostic(&self.additional)
    }
}

/// Parameters carried by `notifications/tasks`.
#[derive(Clone, Debug)]
pub struct TaskStatusNotificationParams {
    pub task: Task,
    pub meta: Option<OpenMetadata>,
    pub additional: BTreeMap<String, Value>,
}
impl Serialize for TaskStatusNotificationParams {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = serializer.serialize_map(None)?;
        serialize_task_members(&mut members, &self.task)?;
        if let Some(meta) = &self.meta {
            members.serialize_entry("_meta", meta)?;
        }
        for (key, value) in &self.additional {
            if key == "_meta" || TASK_FIELDS.contains(&key.as_str()) {
                return Err(serde::ser::Error::custom(
                    "task notification additional member collides",
                ));
            }
            members.serialize_entry(key, value)?;
        }
        members.end()
    }
}
impl<'de> Deserialize<'de> for TaskStatusNotificationParams {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireValue::deserialize(deserializer)?.into_json();
        let Value::Object(mut members) = serde_json::from_str(&wire).map_err(D::Error::custom)?
        else {
            return Err(D::Error::custom(
                "task notification params must be an object",
            ));
        };
        let meta = match members.remove("_meta") {
            None => None,
            Some(Value::Object(entries)) => Some(
                OpenMetadata::try_from_notification_entries(entries).map_err(D::Error::custom)?,
            ),
            Some(_) => {
                return Err(D::Error::custom(
                    "task notification _meta must be an object",
                ));
            }
        };
        let (task, additional) = decode_enveloped_task(&wire, members).map_err(D::Error::custom)?;
        Ok(Self {
            task,
            meta,
            additional,
        })
    }
}

/// Exact `notifications/tasks` JSON-RPC notification.
#[derive(Clone, Debug)]
pub struct TaskStatusNotification {
    pub params: TaskStatusNotificationParams,
}

impl TaskStatusNotification {
    /// Creates an exact `notifications/tasks` notification.
    #[must_use]
    pub const fn new(params: TaskStatusNotificationParams) -> Self {
        Self { params }
    }
}

impl Serialize for TaskStatusNotification {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut members = serializer.serialize_map(Some(3))?;
        members.serialize_entry("jsonrpc", JSONRPC_VERSION)?;
        members.serialize_entry("method", TASK_STATUS_NOTIFICATION)?;
        // Serialize the typed params directly: completed results retain their
        // admitted member order, escapes, and numeric spellings as RawValue.
        members.serialize_entry("params", &self.params)?;
        members.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskStatusNotificationWire {
    jsonrpc: String,
    method: String,
    params: TaskStatusNotificationParams,
}

impl<'de> Deserialize<'de> for TaskStatusNotification {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire: TaskStatusNotificationWire = crate::types::deserialize_wire_object(deserializer)?;
        if wire.jsonrpc != JSONRPC_VERSION || wire.method != TASK_STATUS_NOTIFICATION {
            return Err(D::Error::custom("invalid notifications/tasks notification"));
        }
        Ok(Self::new(wire.params))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_subscription_fragment_preserves_order_duplicates_and_core_filter() {
        let mut filter = SubscriptionFilter {
            tools_list_changed: Some(true),
            ..SubscriptionFilter::default()
        };
        set_task_subscription_ids(
            &mut filter,
            vec![
                TaskId::parse("task-b").expect("task id"),
                TaskId::parse("task-a").expect("task id"),
                TaskId::parse("task-b").expect("task id"),
            ],
        )
        .expect("compose Tasks fragment");

        let decoded = task_subscription_ids(&filter)
            .expect("decode Tasks fragment")
            .expect("present Tasks fragment");
        assert_eq!(
            decoded.iter().map(TaskId::as_str).collect::<Vec<_>>(),
            ["task-b", "task-a", "task-b"]
        );
        assert_eq!(filter.tools_list_changed, Some(true));
    }

    #[test]
    fn malformed_task_subscription_fragment_rejects_without_mutation() {
        let filter = SubscriptionFilter {
            additional: BTreeMap::from([(
                TASK_SUBSCRIPTION_IDS_KEY.to_owned(),
                serde_json::json!("task-a"),
            )]),
            ..SubscriptionFilter::default()
        };
        let baseline = filter.clone();

        assert_eq!(
            task_subscription_ids(&filter),
            Err(TaskWireError::Invalid("taskIds"))
        );
        assert_eq!(filter.additional, baseline.additional);
        assert_eq!(filter.tools_list_changed, baseline.tools_list_changed);
    }

    #[test]
    fn task_subscription_fragment_rejects_collision_and_one_past_limit() {
        let mut collision = SubscriptionFilter {
            additional: BTreeMap::from([(
                TASK_SUBSCRIPTION_IDS_KEY.to_owned(),
                serde_json::json!([]),
            )]),
            ..SubscriptionFilter::default()
        };
        assert_eq!(
            set_task_subscription_ids(&mut collision, Vec::new()),
            Err(TaskWireError::Invalid("taskIds"))
        );

        let mut oversized = SubscriptionFilter::default();
        let ids = (0..=MAX_TASK_SUBSCRIPTION_IDS)
            .map(|index| TaskId::parse(format!("task-{index}")))
            .collect::<Result<Vec<_>, _>>()
            .expect("bounded identifiers");
        assert_eq!(
            set_task_subscription_ids(&mut oversized, ids),
            Err(TaskWireError::Invalid("taskIds"))
        );
        assert!(oversized.additional.is_empty());
    }

    fn base(status: TaskStatus) -> TaskBase {
        TaskBase {
            task_id: TaskId::parse("task-1").expect("id"),
            status,
            status_message: None,
            created_at: TaskTimestamp::parse("2026-07-28T12:00:00.000Z").expect("timestamp"),
            last_updated_at: TaskTimestamp::parse("2026-07-28T12:00:00.000Z").expect("timestamp"),
            ttl_ms: Some(
                TaskDuration::from_json_integer(JsonInteger::from(1_u64))
                    .expect("nonnegative test duration"),
            ),
            poll_interval_ms: None,
        }
    }

    #[test]
    fn task_base_requires_named_fields_and_string_status() {
        use serde_json::json;

        let mut valid = serde_json::to_value(base(TaskStatus::Working)).unwrap();
        valid["statusMessage"] = json!("running");
        valid["pollIntervalMs"] = json!(1);
        let decoded: TaskBase = serde_json::from_value(valid.clone()).unwrap();
        let mut tagged = valid.clone();
        tagged["status"] = json!({"working":null});
        let positional = json!([
            valid["taskId"],
            valid["status"],
            valid["statusMessage"],
            valid["createdAt"],
            valid["lastUpdatedAt"],
            valid["ttlMs"],
            valid["pollIntervalMs"]
        ]);
        for invalid in [tagged, positional] {
            let wire = serde_json::to_string(&invalid).unwrap();
            assert!(serde_json::from_str::<TaskBase>(&wire).is_err());
            assert!(serde_json::from_value::<TaskBase>(invalid).is_err());
        }
        assert_eq!(serde_json::to_value(decoded).unwrap(), valid);
    }

    #[test]
    fn authored_tasks_refuse_inconsistent_status_and_oversized_input_maps() {
        use crate::messages::FinalEmbeddedRootsListParams;
        use serde_json::json;

        fn check<T: Serialize + serde::de::DeserializeOwned>(value: &T, valid: bool) {
            let wire = serde_json::to_string(value);
            let object = serde_json::to_value(value);
            if valid {
                let decoded: T = serde_json::from_str(&wire.unwrap()).unwrap();
                assert_eq!(serde_json::to_value(decoded).unwrap(), object.unwrap());
            } else {
                assert!(wire.is_err());
                assert!(object.is_err());
            }
        }

        let envelopes = |task: &Task, valid| {
            check(task, valid);
            let create = CreateTaskResult {
                task: task.clone(),
                meta: None,
                additional: BTreeMap::new(),
            };
            let get = CompleteTaskResult {
                task: task.clone(),
                meta: None,
                additional: BTreeMap::new(),
            };
            let notification = TaskStatusNotification::new(TaskStatusNotificationParams {
                task: task.clone(),
                meta: None,
                additional: BTreeMap::new(),
            });
            check(&create, valid);
            check(&get, valid);
            check(&notification, valid);
        };
        let roots = FinalEmbeddedInputRequest::Roots(FinalEmbeddedRootsListParams::default());
        let mut inputs: TaskInputRequests = (0..MAX_TASK_INPUT_MAP_ENTRIES)
            .map(|index| (format!("key-{index}"), roots.clone()))
            .collect();
        for task in [
            Task::Working(base(TaskStatus::Working)),
            Task::Cancelled(base(TaskStatus::Cancelled)),
            Task::Completed {
                base: base(TaskStatus::Completed),
                result: serde_json::from_value(json!({"content":[]})).unwrap(),
            },
            Task::Failed {
                base: base(TaskStatus::Failed),
                error: serde_json::from_value(json!({"code":-1,"message":"failed"})).unwrap(),
            },
            Task::InputRequired {
                base: base(TaskStatus::InputRequired),
                input_requests: inputs.clone(),
            },
        ] {
            assert_eq!(task.variant_status(), task.base().status);
            assert_eq!(
                task.input_requests().is_some(),
                task.base().status == TaskStatus::InputRequired
            );
            envelopes(&task, true);
            let original = serde_json::to_value(&task).unwrap();
            let mut edited = task.clone();
            let status = match &mut edited {
                Task::Working(base)
                | Task::Cancelled(base)
                | Task::InputRequired { base, .. }
                | Task::Completed { base, .. }
                | Task::Failed { base, .. } => &mut base.status,
            };
            *status = if *status == TaskStatus::Working {
                TaskStatus::Cancelled
            } else {
                TaskStatus::Working
            };
            assert_eq!(edited.variant_status(), task.variant_status());
            assert_ne!(edited.variant_status(), edited.base().status);
            assert!(edited.input_requests().is_none());
            envelopes(&edited, false);
            assert_eq!(serde_json::to_value(task).unwrap(), original);
        }
        inputs.insert("extra".to_owned(), roots);
        let over_limit = Task::InputRequired {
            base: base(TaskStatus::InputRequired),
            input_requests: inputs,
        };
        envelopes(&over_limit, false);
    }

    #[test]
    fn failed_task_error_preserves_data_presence_and_rejects_ambiguous_members() {
        use serde_json::json;

        let wire = json!({"code":-1,"message":"failed","future":{"data":1}});
        let original: FinalTaskError = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(original.data, None);
        assert_eq!(serde_json::to_value(&original).unwrap(), wire);
        for key in ["code", "message", "data"] {
            let mut edited = original.clone();
            edited.additional.insert(key.to_owned(), Value::Null);
            assert!(serde_json::to_value(&edited).is_err());
            let failed = Task::Failed {
                base: base(TaskStatus::Failed),
                error: edited,
            };
            assert!(serde_json::to_string(&failed).is_err());
        }
        for ambiguous in [
            r#"{"code":-1,"code":0,"message":"failed"}"#,
            r#"{"code":-1,"message":"failed","data":null,"d\u0061ta":1}"#,
            r#"{"code":-1,"message":"failed","future":{"data":1,"data":2}}"#,
        ] {
            assert!(serde_json::from_str::<FinalTaskError>(ambiguous).is_err());
        }
        let mut explicit = wire.clone();
        explicit["data"] = Value::Null;
        let decoded: FinalTaskError = serde_json::from_value(explicit.clone()).unwrap();
        assert_eq!(decoded.data, Some(Value::Null));
        assert_eq!(serde_json::to_value(decoded).unwrap(), explicit);
        assert_eq!(serde_json::to_value(original).unwrap(), wire);
    }

    #[test]
    fn task_ledger_checks_edited_roots_and_elicitation_before_accepting_answers() {
        use crate::messages::{ElicitMode, FinalEmbeddedElicitationParams as Elicitation};
        use serde_json::json;

        let requests: TaskInputRequests = serde_json::from_value(json!({
            "roots":{"method":"roots/list"},
            "form":{"method":"elicitation/create","params":{
                "message":"Choose","requestedSchema":{
                    "type":"object","properties":{"name":{"type":"string"}}
                }
            }},
            "url":{"method":"elicitation/create","params":{
                "mode":"url","message":"Review","url":"https://example.org/review"
            }}
        }))
        .unwrap();
        let answers: TaskInputResponses = serde_json::from_value(json!({
            "roots":{"roots":[]}, "form":{"action":"decline"}, "url":{"action":"decline"}
        }))
        .unwrap();
        let ledger = TaskInputLedger::from_requests(&requests).unwrap();
        TaskInputLedger::validate_requests(&requests).unwrap();
        ledger.validate_responses(&answers).unwrap();
        for (key, answer) in &answers {
            requests[key].validate_response(answer).unwrap();
            let mut edited = requests.clone();
            let request = edited.get_mut(key).unwrap();
            match request {
                FinalEmbeddedInputRequest::Roots(params) => {
                    let meta = json!({"io.modelcontextprotocol/clientCapabilities":{}});
                    params.meta = Some(serde_json::from_value(meta).unwrap());
                }
                FinalEmbeddedInputRequest::Elicitation(Elicitation::Form(p)) => {
                    p.mode = ElicitMode::Url;
                }
                FinalEmbeddedInputRequest::Elicitation(Elicitation::Url(p)) => {
                    p.mode = ElicitMode::Form;
                }
                FinalEmbeddedInputRequest::Sampling(_) => unreachable!(),
            }
            assert_eq!(
                request.validate_response(answer),
                Err(FinalInputResponseCorrelationError::InvalidInputRequest)
            );
            assert!(serde_json::to_value(&edited).is_err());
            assert_eq!(
                TaskInputLedger::validate_requests(&edited),
                Err(TaskWireError::Invalid("inputRequests"))
            );
            assert_eq!(
                TaskInputLedger::from_requests(&edited),
                Err(TaskWireError::Invalid("inputRequests"))
            );
            ledger.validate_responses(&answers).unwrap();
            assert_eq!(TaskInputLedger::from_requests(&requests).unwrap(), ledger);
        }
    }

    #[test]
    fn task_duration_accepts_positive_integral_spellings_and_canonicalizes_output() {
        for input in ["1", "1.0", "1e0", "1.00e0", "18446744073709551615"] {
            let duration: TaskDuration =
                serde_json::from_str(input).expect("positive integral duration is admitted");
            assert!(duration.try_as_millis().is_ok());
            assert_eq!(
                serde_json::to_string(&duration).expect("admitted duration serializes"),
                duration
                    .try_as_millis()
                    .expect("admitted duration fits")
                    .to_string(),
                "accepted input {input:?} emits canonical integer text"
            );
        }
    }

    #[test]
    fn task_duration_rejects_zero_negative_fractional_and_out_of_range_without_mutation() {
        let accepted: TaskDuration =
            serde_json::from_str("1").expect("positive boundary duration is admitted");
        let accepted_wire = serde_json::to_string(&accepted).expect("accepted duration serializes");

        for input in ["0", "-1", "1.5", "18446744073709551616"] {
            assert!(
                serde_json::from_str::<TaskDuration>(input).is_err(),
                "changing only the duration value to {input:?} is rejected by the composed profile"
            );
            assert_eq!(
                serde_json::to_string(&accepted).expect("accepted duration remains serializable"),
                accepted_wire,
                "a rejected duration mutation cannot alter accepted task state"
            );
        }
    }

    #[test]
    fn tasks_wire_round_trip_preserves_open_error_and_ledger() {
        let requests = serde_json::from_value::<TaskInputRequests>(serde_json::json!({ "sample": { "method": "sampling/createMessage", "params": { "messages": [], "maxTokens": 16 } }, "roots": { "method": "roots/list" } })).expect("input descriptors");
        let ledger = TaskInputLedger::from_requests(&requests).expect("ledger");
        let responses = serde_json::from_value::<TaskInputResponses>(serde_json::json!({ "sample": { "role": "assistant", "model": "m", "content": { "type": "text", "text": "ok" } }, "roots": { "roots": [] } })).expect("input responses");
        ledger
            .validate_responses(&responses)
            .expect("matching responses");
        let arbitrary_precision_code: Value =
            serde_json::from_str("123456789012345678901234567890")
                .expect("arbitrary-precision JSON integer");
        let task = Task::Failed { base: base(TaskStatus::Failed), error: serde_json::from_value(serde_json::json!({ "code": arbitrary_precision_code, "message": "no", "x-peer": { "n": 1 } })).expect("open error") };
        let wire = serde_json::to_value(CreateTaskResult {
            task,
            meta: None,
            additional: BTreeMap::new(),
        })
        .expect("serialize");
        let wire_source = serde_json::to_string(&wire).expect("task result wire serializes");
        let decoded: CreateTaskResult =
            serde_json::from_str(&wire_source).expect("deserialize admitted task result source");
        assert_eq!(serde_json::to_value(decoded).expect("reserialize"), wire);

        let get: GetTaskResult = serde_json::from_value(serde_json::json!({
            "resultType": "complete",
            "taskId": "task-1",
            "status": "working",
            "createdAt": "2026-07-28T12:00:00.000Z",
            "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
            "ttlMs": 1.0
        }))
        .expect("complete get result");
        assert_eq!(
            serde_json::to_value(get).expect("get result serializes")["resultType"],
            "complete"
        );
        let acknowledgement: UpdateTaskResult =
            serde_json::from_value(serde_json::json!({ "resultType": "complete" }))
                .expect("empty update acknowledgement");
        assert_eq!(
            serde_json::to_value(acknowledgement).expect("acknowledgement serializes"),
            serde_json::json!({ "resultType": "complete" })
        );
        let get_request = TaskMethodRequest::<GetTaskParams>::decode(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tasks/get",
            "params": {
                "taskId": "task-1",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {
                        "extensions": { "io.modelcontextprotocol/tasks": {} }
                    }
                }
            }
        }))
        .expect("final task request");
        assert_eq!(get_request.method, TASK_GET);
    }

    #[test]
    fn task_form_answers_validate_required_fields_and_exact_bounds() {
        use serde_json::json;

        let requests: TaskInputRequests = serde_json::from_value(json!({
            "roots":{"method":"roots/list"},
            "form":{"method":"elicitation/create","params":{
                "message":"Choose a quantity","requestedSchema":{
                    "type":"object","properties":{"quantity":{"type":"number","minimum":0}},
                    "required":["quantity"]
                }
            }},
            "url":{"method":"elicitation/create","params":{
                "mode":"url","message":"Review","url":"https://example.org/review"
            }}
        }))
        .unwrap();
        let ledger = TaskInputLedger::from_requests(&requests).unwrap();
        let before = ledger.clone();
        for wire in [
            r#"{"form":{"action":"accept","content":{}}}"#,
            r#"{"form":{"action":"accept","content":{"quantity":-1e-1000}}}"#,
            r#"{"form":{"action":"accept","content":{"quantity":"1"}}}"#,
            r#"{"url":{"action":"accept","content":{"quantity":1}}}"#,
        ] {
            let responses = serde_json::from_str(wire).unwrap();
            assert!(ledger.validate_responses(&responses).is_err(), "{wire}");
            assert_eq!(ledger, before);
        }
        for wire in [
            r#"{"form":{"action":"accept","content":{"quantity":0}}}"#,
            r#"{"form":{"action":"accept","content":{"quantity":18446744073709551617}}}"#,
            r#"{"form":{"action":"decline"},"url":{"action":"accept"}}"#,
            r#"{"form":{"action":"cancel"},"unknown":{"action":"accept","content":{}}}"#,
        ] {
            let responses = serde_json::from_str(wire).unwrap();
            ledger.validate_responses(&responses).unwrap();
            assert_eq!(ledger, before);
        }
        let mut nonfinite: TaskInputResponses = serde_json::from_value(json!({
            "form":{"action":"accept","content":{"quantity":0}}
        }))
        .unwrap();
        let Some(FinalEmbeddedInputResponse::Elicitation(answer)) = nonfinite.get_mut("form")
        else {
            panic!("expected a form answer");
        };
        answer.content.as_mut().unwrap().insert(
            "quantity".to_owned(),
            crate::messages::ElicitContentValue::Float(f64::NAN),
        );
        assert_eq!(
            ledger.validate_responses(&nonfinite),
            Err(TaskWireError::Invalid("form response content"))
        );
        let mut changed = serde_json::to_value(&requests).unwrap();
        changed["form"]["params"]["requestedSchema"]["properties"]["quantity"]["minimum"] =
            json!(1);
        let changed = serde_json::from_value(changed).unwrap();
        assert_ne!(TaskInputLedger::from_requests(&changed).unwrap(), ledger);

        let mut fields = requests;
        let root = fields["roots"].clone();
        while fields.len() < MAX_TASK_INPUT_MAP_ENTRIES {
            fields.insert(format!("root-{}", fields.len()), root.clone());
        }
        TaskInputLedger::validate_requests(&fields).unwrap();
        TaskInputLedger::from_requests(&fields).unwrap();
        fields.insert("one-too-many".to_owned(), root);
        assert_eq!(
            TaskInputLedger::validate_requests(&fields),
            Err(TaskWireError::Invalid("inputRequests"))
        );
        assert_eq!(
            TaskInputLedger::from_requests(&fields),
            Err(TaskWireError::Invalid("inputRequests"))
        );
    }

    #[test]
    fn task_sampling_ledger_remembers_history_and_rejects_edited_requests() {
        use crate::FinalSamplingMessageContent;
        use crate::common_types::SamplingContentBlock;
        use serde_json::json;

        let requests = |id: &str| {
            serde_json::from_value::<TaskInputRequests>(json!({
                "sample":{"method":"sampling/createMessage","params":{
                    "maxTokens":16,"tools":[{"name":"lookup","inputSchema":{"type":"object"}}],
                    "messages":[
                        {"role":"assistant","content":{
                            "type":"tool_use","name":"lookup","id":id,"input":{}
                        }},
                        {"role":"user","content":{
                            "type":"tool_result","toolUseId":id,"content":[]
                        }}
                    ]
                }}
            }))
            .unwrap()
        };
        let original = requests("previous");
        TaskInputLedger::validate_requests(&original).unwrap();
        let issued = TaskInputLedger::from_requests(&original).unwrap();
        let other = TaskInputLedger::from_requests(&requests("other")).unwrap();
        assert_ne!(issued, other);
        let replay = serde_json::from_value(json!({
            "sample":{"role":"assistant","model":"local","content":{
                "type":"tool_use","name":"lookup","id":"previous","input":{}
            }}
        }))
        .unwrap();
        assert_eq!(
            issued.validate_responses(&replay),
            Err(TaskWireError::Invalid("sampling response content"))
        );
        other.validate_responses(&replay).unwrap();

        for edit in ["unfinished", "nonfinite", "duplicate"] {
            let mut edited = original.clone();
            let Some(FinalEmbeddedInputRequest::Sampling(params)) = edited.get_mut("sample") else {
                panic!("expected a sampling descriptor");
            };
            match edit {
                "unfinished" => params.messages.truncate(1),
                "nonfinite" => params.temperature = Some(f64::INFINITY),
                _ => {
                    let FinalSamplingMessageContent::Block(SamplingContentBlock::ToolUse {
                        additional,
                        ..
                    }) = &mut params.messages[0].content
                    else {
                        panic!("expected a historical call");
                    };
                    additional.insert("id".to_owned(), json!("previous"));
                }
            }
            assert_eq!(
                TaskInputLedger::validate_requests(&edited),
                Err(TaskWireError::Invalid("inputRequests"))
            );
            assert_eq!(
                TaskInputLedger::from_requests(&edited),
                Err(TaskWireError::Invalid("inputRequests"))
            );
            assert!(serde_json::to_value(&edited).is_err());
        }
        assert_eq!(TaskInputLedger::from_requests(&original).unwrap(), issued);
        assert!(serde_json::to_value(&original).is_ok());
    }

    #[test]
    fn task_sampling_ledger_binds_the_original_schema_for_each_key() {
        use serde_json::json;

        let mut wire = json!({"sample":{"method":"sampling/createMessage","params":{
            "maxTokens":16,"messages":[{"role":"user","content":{"type":"text","text":"go"}}],
            "tools":[{"name":"lookup","inputSchema":{
                "type":"object","properties":{"key":{"type":"string"}},"required":["key"]
            }}]
        }}});
        let ledger = |value: &Value| {
            let requests = serde_json::from_value(value.clone()).unwrap();
            TaskInputLedger::from_requests(&requests).unwrap()
        };
        let original = ledger(&wire);
        let schema = &mut wire["sample"]["params"]["tools"][0]["inputSchema"];
        schema["properties"]["key"]["type"] = json!("integer");
        let revised = ledger(&wire);
        assert_ne!(original, revised);
        let answer = |key: Value| {
            serde_json::from_value::<TaskInputResponses>(json!({
                "sample":{"role":"assistant","model":"local","content":{
                    "type":"tool_use","name":"lookup","id":"a","input":{"key":key}
                }}
            }))
            .unwrap()
        };
        let text = answer(json!("Ada"));
        let number = answer(json!(7));
        for (issued, valid, invalid) in [(&original, &text, &number), (&revised, &number, &text)] {
            assert_eq!(
                issued.validate_responses(invalid),
                Err(TaskWireError::Invalid("sampling response content"))
            );
            issued.validate_responses(valid).unwrap();
        }
        assert_eq!(revised, ledger(&wire));
    }

    #[test]
    fn task_sampling_refuses_ambiguous_edited_catalogs() {
        use serde_json::json;

        let mut requests: TaskInputRequests = serde_json::from_value(json!({
            "sample":{"method":"sampling/createMessage","params":{
                "maxTokens":16,"messages":[{"role":"user","content":{"type":"text","text":"go"}}],
                "tools":[{"name":"lookup","inputSchema":{"type":"object"}},
                         {"name":"other","inputSchema":{"type":"object"}}]
            }}
        }))
        .unwrap();
        TaskInputLedger::validate_requests(&requests).unwrap();
        let admitted = TaskInputLedger::from_requests(&requests).unwrap();
        if let Some(FinalEmbeddedInputRequest::Sampling(params)) = requests.get_mut("sample") {
            params.tools.as_mut().unwrap()[1].name = "lookup".to_owned();
        }
        assert_eq!(
            TaskInputLedger::validate_requests(&requests),
            Err(TaskWireError::Invalid("inputRequests"))
        );
        assert_eq!(
            TaskInputLedger::from_requests(&requests),
            Err(TaskWireError::Invalid("inputRequests"))
        );
        let reply = serde_json::from_value(json!({
            "sample":{"role":"assistant","model":"local","content":{
                "type":"tool_use","name":"other","id":"a","input":{}
            }}
        }))
        .unwrap();
        admitted.validate_responses(&reply).unwrap();
    }

    #[test]
    fn task_sampling_contract_retains_the_issued_tool_names() {
        use serde_json::json;

        let mut wire = json!({"sample":{"method":"sampling/createMessage","params":{
            "maxTokens":16,"messages":[{"role":"user","content":{"type":"text","text":"go"}}],
            "tools":[{"name":"lookup","inputSchema":{"type":"object"}}]
        }}});
        let ledger = |wire: Value| {
            let requests: TaskInputRequests = serde_json::from_value(wire).unwrap();
            TaskInputLedger::from_requests(&requests).unwrap()
        };
        let original = ledger(wire.clone());
        wire["sample"]["params"]["tools"][0]["name"] = json!("other");
        let changed = ledger(wire);
        assert_ne!(original, changed);
        let answer: TaskInputResponses = serde_json::from_value(json!({
            "sample":{"role":"assistant","model":"local","content":{
                "type":"tool_use","name":"lookup","id":"a","input":{}
            }}
        }))
        .unwrap();
        let before = changed.clone();
        assert_eq!(
            changed.validate_responses(&answer),
            Err(TaskWireError::Invalid("sampling response content"))
        );
        assert_eq!(changed, before);
        original.validate_responses(&answer).unwrap();
    }

    #[test]
    fn task_ledger_rejects_edited_sampling_content_without_changing_requests() {
        use crate::FinalSamplingMessageContent;
        use crate::common_types::SamplingContentBlock;
        use serde_json::json;

        let requests: TaskInputRequests = serde_json::from_value(json!({
            "sample":{"method":"sampling/createMessage","params":{
                "maxTokens":16,"messages":[{"role":"user","content":{"type":"text","text":"go"}}]
            }}
        }))
        .unwrap();
        let ledger = TaskInputLedger::from_requests(&requests).unwrap();
        let before = ledger.clone();
        let valid: TaskInputResponses = serde_json::from_value(json!({
            "sample":{"role":"assistant","model":"local","content":{
                "type":"image","mimeType":"image/png","data":"YQ=="
            }}
        }))
        .unwrap();
        let mut edited = valid.clone();
        if let Some(FinalEmbeddedInputResponse::Sampling(answer)) = edited.get_mut("sample")
            && let FinalSamplingMessageContent::Block(SamplingContentBlock::Image { data, .. }) =
                &mut answer.content
        {
            *data = "Y?==".to_owned();
        }
        assert_eq!(
            ledger.validate_responses(&edited),
            Err(TaskWireError::Invalid("sampling response content"))
        );
        assert_eq!(ledger, before);
        ledger.validate_responses(&valid).unwrap();
        assert_eq!(ledger, before);
    }

    #[test]
    fn tasks_rejects_one_wrong_response_kind_without_mutating_ledger() {
        let requests = serde_json::from_value::<TaskInputRequests>(
            serde_json::json!({ "roots": { "method": "roots/list" } }),
        )
        .expect("request");
        let ledger = TaskInputLedger::from_requests(&requests).expect("ledger");
        let before = requests.clone();
        let wrong = serde_json::from_value::<TaskInputResponses>(
            serde_json::json!({ "roots": { "action": "accept" } }),
        )
        .expect("well-formed response");
        assert_eq!(
            ledger.validate_responses(&wrong),
            Err(TaskWireError::InputResponseKind)
        );
        assert_eq!(
            serde_json::to_value(&requests).expect("before state"),
            serde_json::to_value(before).expect("after state"),
            "rejection must not alter task input state"
        );
    }

    #[test]
    fn task_control_envelopes_require_named_fields() {
        use serde_json::json;

        let requests = TaskInputRequests::new();
        let ledger = TaskInputLedger::from_requests(&requests).unwrap();
        let before = ledger.clone();
        for method in [TASK_GET, TASK_CANCEL, TASK_UPDATE] {
            let mut params = json!({"taskId":"task-1","_meta":{
                "io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities":{}
            }});
            if method == TASK_UPDATE {
                params["inputResponses"] = json!({});
            }
            let named = json!({"jsonrpc":"2.0","id":7,"method":method,"params":params});
            let positional = json!(["2.0", 7, method, params]);
            let decode = |value| match method {
                TASK_GET => TaskMethodRequest::decode(value).map(|request| request.id),
                TASK_CANCEL => TaskMethodRequest::decode_cancel(value).map(|request| request.id),
                TASK_UPDATE => {
                    TaskMethodRequest::decode_update(value, &ledger).map(|request| request.id)
                }
                _ => unreachable!(),
            };
            assert_eq!(decode(named.clone()).unwrap(), RequestId::Number(7));
            assert!(decode(positional).is_err());
            let mut extra = named.clone();
            extra["result"] = json!({});
            assert!(decode(extra).is_err());
            assert_eq!(decode(named).unwrap(), RequestId::Number(7));
        }
        assert_eq!(ledger, before);
    }

    #[test]
    fn task_update_checks_the_whole_response_map_before_correlation() {
        use serde_json::json;

        let requests = serde_json::from_value(json!({"roots":{"method":"roots/list"}})).unwrap();
        let ledger = TaskInputLedger::from_requests(&requests).unwrap();
        let before = ledger.clone();
        let mut wire = json!({
            "jsonrpc":"2.0","id":7,"method":"tasks/update","params":{
                "taskId":"task-1","_meta":{
                    "io.modelcontextprotocol/protocolVersion":FINAL_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities":{}
                },
                "inputResponses":{"roots":{"roots":[]}}
            }
        });
        let repeated = wire.to_string().replacen(
            r#""roots":{"roots":[]}"#,
            r#""roots":{"action":"decline"},"r\u006fots":{"roots":[]}"#,
            1,
        );
        assert_eq!(serde_json::from_str::<Value>(&repeated).unwrap(), wire);
        assert!(serde_json::from_str::<TaskMethodRequest<UpdateTaskParams>>(&repeated).is_err());
        for index in 1..MAX_TASK_INPUT_MAP_ENTRIES {
            wire["params"]["inputResponses"][format!("old-{index}")] = json!({"roots":[]});
        }
        let valid = TaskMethodRequest::decode_update(wire.clone(), &ledger).unwrap();
        assert_eq!(
            valid.params.input_responses.len(),
            MAX_TASK_INPUT_MAP_ENTRIES
        );
        assert_eq!(serde_json::to_value(&valid).unwrap(), wire);
        let mut too_many = valid.clone();
        let answer = valid.params.input_responses["roots"].clone();
        too_many
            .params
            .input_responses
            .insert("extra".into(), answer);
        assert!(serde_json::to_string(&too_many).is_err());
        assert!(serde_json::to_value(&too_many.params).is_err());
        let mut invalid = wire.clone();
        invalid["params"]["inputResponses"]["extra"] = json!({"roots":[]});
        assert!(serde_json::from_value::<UpdateTaskParams>(invalid["params"].clone()).is_err());
        assert!(TaskMethodRequest::decode_update(invalid, &ledger).is_err());
        assert_eq!(ledger, before);
        assert_eq!(
            TaskMethodRequest::decode_update(wire, &ledger).unwrap(),
            valid
        );
    }

    #[test]
    fn tasks_ledger_ignores_unknown_response_keys_before_validating_outstanding_input() {
        let requests = serde_json::from_value::<TaskInputRequests>(
            serde_json::json!({ "roots": { "method": "roots/list" } }),
        )
        .expect("request");
        let ledger = TaskInputLedger::from_requests(&requests).expect("ledger");
        let responses = serde_json::from_value::<TaskInputResponses>(serde_json::json!({
            "roots": { "roots": [] },
            "already-satisfied": { "action": "accept" }
        }))
        .expect("well-formed mixed response map");

        ledger
            .validate_responses(&responses)
            .expect("an unknown key is ignored before a matching outstanding key is validated");
    }

    #[test]
    fn tasks_ledger_still_rejects_wrong_kind_for_outstanding_key_with_unknown_key_present() {
        let requests = serde_json::from_value::<TaskInputRequests>(
            serde_json::json!({ "roots": { "method": "roots/list" } }),
        )
        .expect("request");
        let ledger = TaskInputLedger::from_requests(&requests).expect("ledger");
        let responses = serde_json::from_value::<TaskInputResponses>(serde_json::json!({
            "roots": { "action": "accept" },
            "already-satisfied": { "roots": [] }
        }))
        .expect("well-formed mixed response map");

        assert_eq!(
            ledger.validate_responses(&responses),
            Err(TaskWireError::InputResponseKind),
            "changing only the outstanding response kind preserves strict validation"
        );
    }

    #[test]
    fn completed_task_uses_exact_nested_call_tool_result_wire() {
        let wire = r#"{"resultType":"complete","taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{"x-first":1.20e+4,"content":[],"x-second":123456789012345678901234567890},"x-envelope":{"preserved":true}}"#;
        let decoded: GetTaskResult = serde_json::from_str(wire).expect("flattened completed task");
        let Task::Completed { result, .. } = &decoded.task else {
            panic!("fixture is a completed task");
        };
        let retained: Value = serde_json::from_str(
            result
                .exact_wire
                .as_ref()
                .map(|wire| wire.raw.get())
                .expect("peer result retains exact source"),
        )
        .expect("retained result source remains valid JSON");
        let canonical = result.canonical_value().expect("canonical result value");
        assert!(
            json_values_equal_ignoring_object_order(&retained, &canonical),
            "retained and canonical result snapshots differ: retained={retained:?}; canonical={canonical:?}"
        );
        assert_eq!(
            serde_json::to_string(&decoded).expect("re-serialize exact nested result"),
            wire,
            "completed task nesting retains member order and number lexemes"
        );

        let standalone_wire = r#"{"taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{"x-first":1.20e+4,"content":[],"x-second":123456789012345678901234567890}}"#;
        let standalone: Task =
            serde_json::from_str(standalone_wire).expect("standalone completed task");
        assert_eq!(
            serde_json::to_string(&standalone).expect("re-serialize standalone task"),
            standalone_wire,
            "the standalone Tasks ingress retains its nested result source as well"
        );

        let escaped_wire = r#"{"taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{"escaped\/key":"quoted \u0022 value","content":[]}}"#;
        let mut escaped: Task = serde_json::from_str(escaped_wire).expect("escaped completed task");
        assert_eq!(
            serde_json::to_string(&escaped).expect("re-serialize escaped task"),
            escaped_wire,
            "raw Tasks ingress retains escaped member and string spellings"
        );
        let Task::Completed { result, .. } = &mut escaped else {
            panic!("escaped fixture is completed");
        };
        result.additional.insert(
            "escaped/key".to_owned(),
            Value::String("changed".to_owned()),
        );
        let changed = serde_json::to_string(&escaped).expect("mutated task re-serializes");
        assert_ne!(changed, escaped_wire);
        assert!(
            changed.contains(r#""escaped/key":"changed""#),
            "changing only the decoded additional value must select canonical fallback emission"
        );
        assert!(
            !changed.contains(r"escaped\/key"),
            "fallback emission must not replay stale escaped peer source after mutation"
        );

        let with_result_type = wire.replace(
            "\"x-first\":1.20e+4",
            "\"resultType\":\"complete\",\"x-first\":1.20e+4",
        );
        assert!(serde_json::from_str::<GetTaskResult>(&with_result_type).is_err());

        let with_legacy_related_task = wire.replace(
            "\"content\":[]",
            "\"content\":[],\"_meta\":{\"io.modelcontextprotocol/related-task\":{\"taskId\":\"task-1\"}}",
        );
        assert!(serde_json::from_str::<GetTaskResult>(&with_legacy_related_task).is_err());
    }

    #[test]
    fn completed_task_exact_result_survives_explicit_default_members() {
        const RESULT: &str = r#"{"z-first":1.20e+4,"isError":false,"content":[{"type":"text","text":"quoted \u0022 value"}],"escaped\/key":9007199254740993,"structuredContent":null,"_meta":{"x-result":true},"a-last":{"kept":1}}"#;
        let body = format!(
            r#""taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{RESULT}"#,
        );
        let standalone_wire = format!("{{{body}}}");
        let task: Task = serde_json::from_str(&standalone_wire).expect("completed Task");
        assert_eq!(
            serde_json::to_string(&task).expect("standalone Task emission"),
            standalone_wire,
            "explicit defaults must not discard nested escapes, number spelling, or member order",
        );
        for discriminator in ["task", "complete"] {
            let wire = format!(r#"{{"resultType":"{discriminator}",{body}}}"#);
            let emitted = if discriminator == "task" {
                let created: CreateTaskResult =
                    serde_json::from_str(&wire).expect("completed creation receipt");
                assert!(matches!(
                    &created.task,
                    Task::Completed { result, .. } if !result.result.is_error
                ));
                serde_json::to_string(&created).expect("creation receipt emission")
            } else {
                let get: GetTaskResult =
                    serde_json::from_str(&wire).expect("completed read receipt");
                serde_json::to_string(&get).expect("read receipt emission")
            };
            assert_eq!(emitted, wire, "both Task envelopes retain the exact result");
        }
    }

    #[test]
    fn completed_task_exact_result_never_replays_mutated_typed_defaults() {
        const WIRE: &str =
            r#"{"content":[],"isError":false,"escaped\/key":1.20e+4,"structuredContent":null}"#;
        let mut result: FinalTaskCallToolResult =
            serde_json::from_str(WIRE).expect("completed result");
        result.result.is_error = true;
        let changed = serde_json::to_string(&result).expect("mutated error result");
        let value: Value = serde_json::from_str(&changed).expect("mutated result value");
        assert_eq!(value["isError"], Value::Bool(true));
        assert!(
            !changed.contains(r"escaped\/key"),
            "a changed typed payload must select canonical fallback instead of old peer source",
        );

        result.result.is_error = false;
        assert_eq!(
            serde_json::to_string(&result).expect("restored admitted result"),
            WIRE,
            "restoring the original typed snapshot may retain its exact source",
        );
        result.result.structured_content = None;
        let changed = serde_json::to_string(&result).expect("removed structured result");
        let value: Value = serde_json::from_str(&changed).expect("changed result value");
        assert!(
            value.get("structuredContent").is_none(),
            "a present null and an omitted optional member remain distinct",
        );
        assert_ne!(changed, WIRE);
    }

    #[test]
    fn completed_task_result_additional_members_cannot_override_omitted_known_fields() {
        for (key, value) in [
            ("content", serde_json::json!([])),
            ("isError", serde_json::json!(true)),
            ("structuredContent", serde_json::json!({"injected": true})),
            ("_meta", serde_json::json!({"x-injected": true})),
            ("resultType", serde_json::json!("complete")),
        ] {
            let mut result: FinalTaskCallToolResult =
                serde_json::from_str(r#"{"content":[],"isError":false}"#)
                    .expect("result with omitted optional fields");
            result.additional.insert(key.to_owned(), value);
            assert!(
                serde_json::to_string(&result).is_err(),
                "{key} is reserved even when the typed serializer omits its default",
            );
        }

        // A local compatibility diagnostic is never part of the emitted
        // protocol payload, even when typed canonical comparison succeeds.
        let result: FinalTaskCallToolResult = serde_json::from_str(
            r#"{"content":[],"isError":false,"\u0000fastmcp/tasks/missing-result-type":true}"#,
        )
        .expect("result carrying a non-wire diagnostic");
        let emitted: Value =
            serde_json::from_str(&serde_json::to_string(&result).expect("canonical emission"))
                .expect("emitted result");
        assert!(emitted.get(TASK_MISSING_RESULT_TYPE_DIAGNOSTIC).is_none());
    }

    #[test]
    fn task_complete_result_type_compatibility_is_diagnosed_but_null_and_wrong_kinds_reject() {
        let get_without_type = r#"{"taskId":"task-1","status":"working","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null}"#;
        let get: GetTaskResult = serde_json::from_str(get_without_type)
            .expect("missing get resultType defaults complete");
        assert_eq!(
            get.peer_diagnostic(),
            Some(TaskResultPeerDiagnostic::MissingResultType)
        );
        assert_eq!(
            serde_json::to_value(&get).expect("local get serialization")["resultType"],
            "complete"
        );

        for input in [
            r#"{"resultType":null}"#,
            r#"{"resultType":false}"#,
            r#"{"resultType":"task"}"#,
        ] {
            assert!(serde_json::from_str::<GetTaskResult>(input).is_err());
            assert!(serde_json::from_str::<UpdateTaskResult>(input).is_err());
            assert!(serde_json::from_str::<CancelTaskResult>(input).is_err());
        }
        for result in [
            serde_json::from_str::<UpdateTaskResult>("{}")
                .expect("update omission defaults complete"),
            serde_json::from_str::<CancelTaskResult>("{}")
                .expect("cancel omission defaults complete"),
        ] {
            assert_eq!(
                result.peer_diagnostic(),
                Some(TaskResultPeerDiagnostic::MissingResultType)
            );
        }
    }

    #[test]
    fn task_base_requires_ttl_and_rejects_present_null_optional_fields() {
        let wire = serde_json::json!({
            "resultType": "complete",
            "taskId": "task-1",
            "status": "working",
            "createdAt": "2026-07-28T12:00:00.000Z",
            "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
            "ttlMs": null
        });
        let accepted: GetTaskResult =
            serde_json::from_value(wire.clone()).expect("unlimited TTL is valid");
        assert_eq!(
            serde_json::to_value(&accepted).expect("unlimited TTL serializes"),
            wire
        );

        let mut finite_ttl = wire.clone();
        finite_ttl["ttlMs"] = serde_json::json!(60_000);
        let finite: GetTaskResult =
            serde_json::from_value(finite_ttl.clone()).expect("finite TTL is valid");
        assert_eq!(
            serde_json::to_value(&finite).expect("finite TTL serializes"),
            finite_ttl,
            "a finite ttlMs remains distinct from the null unlimited-TTL state"
        );

        for (field, value) in [
            ("ttlMs", serde_json::json!(-1.5)),
            ("pollIntervalMs", serde_json::json!(-2.5)),
        ] {
            let mut signed_fractional_duration = finite_ttl.clone();
            signed_fractional_duration[field] = value;
            assert!(
                serde_json::from_value::<GetTaskResult>(signed_fractional_duration).is_err(),
                "changing only {field} to a signed fractional duration violates the positive-integer Tasks profile"
            );
            assert_eq!(
                serde_json::to_value(&finite).expect("finite TTL remains serializable"),
                finite_ttl,
                "a rejected {field} mutation cannot alter the accepted finite-TTL baseline"
            );
        }

        let mut non_number_ttl = finite_ttl.clone();
        non_number_ttl["ttlMs"] = Value::String("-1.5".to_owned());
        assert!(
            serde_json::from_value::<GetTaskResult>(non_number_ttl).is_err(),
            "changing only ttlMs from a number to a string violates its nullable-number schema"
        );

        let mut null_poll_interval = finite_ttl.clone();
        null_poll_interval["pollIntervalMs"] = Value::Null;
        assert!(
            serde_json::from_value::<GetTaskResult>(null_poll_interval).is_err(),
            "changing only pollIntervalMs from a number to null violates its number-only schema"
        );

        let mut missing_ttl = wire.clone();
        missing_ttl
            .as_object_mut()
            .expect("result object")
            .remove("ttlMs");
        assert!(serde_json::from_value::<GetTaskResult>(missing_ttl).is_err());
        assert_eq!(
            serde_json::to_value(&accepted).expect("valid nullable TTL remains serializable"),
            wire,
            "rejecting only ttlMs omission does not change the valid nullable-TTL baseline"
        );

        let mut null_poll_interval = wire.clone();
        null_poll_interval["pollIntervalMs"] = Value::Null;
        assert!(serde_json::from_value::<GetTaskResult>(null_poll_interval).is_err());

        let mut null_status_message = wire;
        null_status_message["statusMessage"] = Value::Null;
        assert!(serde_json::from_value::<GetTaskResult>(null_status_message).is_err());
    }

    #[test]
    fn task_inputs_reject_duplicate_wire_members_before_descriptor_admission() {
        let task = r#"{
            "taskId":"task-1","status":"input_required","ttlMs":null,
            "createdAt":"2026-07-28T12:00:00Z","lastUpdatedAt":"2026-07-28T12:00:00Z",
            "inputRequests":{
                "sample":{"method":"sampling/createMessage","params":{
                    "messages":[],"maxTokens":8,
                    "tools":[{"name":"echo","inputSchema":{"type":"object","default":null}}]
                }}
            }
        }"#;
        let check = |source: &str, allowed: bool| {
            assert_eq!(serde_json::from_str::<Task>(source).is_ok(), allowed);
            let get = source.replacen('{', r#"{"resultType":"complete","#, 1);
            let create = source.replacen('{', r#"{"resultType":"task","#, 1);
            assert_eq!(serde_json::from_str::<GetTaskResult>(&get).is_ok(), allowed);
            assert_eq!(
                serde_json::from_str::<CreateTaskResult>(&create).is_ok(),
                allowed
            );
            let notice =
                format!(r#"{{"jsonrpc":"2.0","method":"notifications/tasks","params":{source}}}"#);
            assert_eq!(
                serde_json::from_slice::<TaskStatusNotification>(notice.as_bytes()).is_ok(),
                allowed
            );
        };
        let before: Value = serde_json::from_str(task).unwrap();
        let retained: Task = serde_json::from_str(task).unwrap();
        check(task, true);
        for (key, duplicate) in [
            (r#""status":"#, r#""status":"working","status":"#),
            (
                r#""inputRequests":"#,
                r#""inputRequests":{},"inputRequests":"#,
            ),
            (
                r#""sample":"#,
                r#""sample":{"method":"roots/list"},"s\u0061mple":"#,
            ),
            (r#""maxTokens":"#, r#""maxTokens":0,"max\u0054okens":"#),
            (r#""name":"#, r#""name":"first","name":"#),
        ] {
            let bad = task.replacen(key, duplicate, 1);
            assert_eq!(serde_json::from_str::<Value>(&bad).unwrap(), before);
            check(&bad, false);
        }
        assert_eq!(serde_json::to_value(&retained).unwrap(), before);
        let mut many = before;
        let mut inputs = Map::new();
        for index in 0..MAX_TASK_INPUT_MAP_ENTRIES {
            inputs.insert(
                index.to_string(),
                serde_json::json!({"method":"roots/list"}),
            );
        }
        many["inputRequests"] = Value::Object(inputs);
        check(&many.to_string(), true);
        many["inputRequests"]["extra"] = serde_json::json!({"method":"roots/list"});
        check(&many.to_string(), false);
        check(task, true);
    }

    #[test]
    fn task_exact_results_refuse_ambiguous_raw_content_before_replay() {
        let result = r#"{"content":[],"structuredContent":null,"extra":{"v":1.20e+4}}"#;
        let completed = |payload: &str| {
            format!(
                r#"{{"taskId":"task-1","status":"completed","ttlMs":null,
                    "createdAt":"2026-07-28T12:00:00Z","lastUpdatedAt":"2026-07-28T12:00:01Z",
                    "result":{payload}}}"#
            )
        };
        let baseline: FinalTaskCallToolResult = serde_json::from_str(result).unwrap();
        let task: Task = serde_json::from_str(&completed(result)).unwrap();
        for bad in [
            result.replacen(r#""content":"#, r#""content":null,"content":"#, 1),
            result.replacen(r#""v":"#, r#""v":2,"\u0076":"#, 1),
        ] {
            assert_eq!(
                serde_json::from_str::<Value>(&bad).unwrap(),
                serde_json::from_str::<Value>(result).unwrap()
            );
            assert!(serde_json::from_str::<FinalTaskCallToolResult>(&bad).is_err());
            assert!(serde_json::from_str::<Task>(&completed(&bad)).is_err());
        }
        assert_eq!(serde_json::to_string(&baseline).unwrap(), result);
        assert!(serde_json::to_string(&task).unwrap().contains(result));
    }

    #[test]
    fn task_acknowledgements_reject_ambiguous_fields_and_peer_diagnostics() {
        let repeated = r#"{"resultType":"task","result\u0054ype":"complete"}"#;
        assert!(serde_json::from_str::<UpdateTaskResult>(repeated).is_err());
        assert!(serde_json::from_str::<CancelTaskResult>(repeated).is_err());
        let mut ack = serde_json::json!({"resultType":"complete","extra":null});
        ack[TASK_MISSING_RESULT_TYPE_DIAGNOSTIC] = Value::Bool(true);
        let mut result: UpdateTaskResult = serde_json::from_value(ack).unwrap();
        assert_eq!(result.peer_diagnostic(), None);
        let canonical = serde_json::json!({"resultType":"complete","extra":null});
        assert_eq!(serde_json::to_value(&result).unwrap(), canonical);
        result
            .additional
            .insert("_meta".to_owned(), serde_json::json!({}));
        assert!(serde_json::to_string(&result).is_err());
        result.additional.remove("_meta");
        assert_eq!(serde_json::to_value(&result).unwrap(), canonical);

        let mut get = serde_json::to_value(base(TaskStatus::Working)).unwrap();
        get["resultType"] = Value::String("complete".to_owned());
        get[TASK_MISSING_RESULT_TYPE_DIAGNOSTIC] = Value::Bool(true);
        let explicit: GetTaskResult = serde_json::from_str(&get.to_string()).unwrap();
        assert_eq!(explicit.peer_diagnostic(), None);
        get.as_object_mut().unwrap().remove("resultType");
        let missing: GetTaskResult = serde_json::from_value(get).unwrap();
        assert_eq!(
            missing.peer_diagnostic(),
            Some(TaskResultPeerDiagnostic::MissingResultType)
        );
        assert_eq!(
            serde_json::to_value(explicit).unwrap(),
            serde_json::to_value(missing).unwrap()
        );
    }

    #[test]
    fn task_input_descriptors_are_checked_in_results_and_status_notifications() {
        use serde_json::json;

        let task = json!({
            "taskId":"task-1","status":"input_required","ttlMs":null,
            "createdAt":"2026-07-28T12:00:00Z","lastUpdatedAt":"2026-07-28T12:00:00Z",
            "inputRequests":{
                "first":{"method":"roots/list"},
                "second":{"method":"sampling/createMessage","params":{
                    "messages":[],"maxTokens":16,"toolChoice":{}
                }}
            }
        });
        let get = |mut task: Value| {
            task["resultType"] = json!("complete");
            serde_json::from_value::<GetTaskResult>(task)
        };
        let created = |mut task: Value| {
            task["resultType"] = json!("task");
            serde_json::from_value::<CreateTaskResult>(task)
        };
        let status = |mut task: Value| {
            task["_meta"] = json!({"io.modelcontextprotocol/subscriptionId":73});
            serde_json::from_value::<TaskStatusNotification>(json!({
                "jsonrpc":"2.0","method":"notifications/tasks","params":task
            }))
        };
        let notification = status(task.clone()).unwrap();
        let before = serde_json::to_value(&notification).unwrap();
        assert_eq!(before["params"]["inputRequests"], task["inputRequests"]);
        assert!(get(task.clone()).is_ok());
        assert!(created(task.clone()).is_ok());
        let mut tagged = task.clone();
        tagged["status"] = json!({"input_required":null});
        assert!(get(tagged.clone()).is_err());
        assert!(created(tagged.clone()).is_err());
        assert!(status(tagged).is_err());
        for choice in [Value::Null, json!([]), json!({"mode":null})] {
            let mut invalid = task.clone();
            invalid["inputRequests"]["second"]["params"]["toolChoice"] = choice;
            assert!(get(invalid.clone()).is_err());
            assert!(created(invalid.clone()).is_err());
            assert!(status(invalid).is_err());
        }
        assert_eq!(serde_json::to_value(status(task).unwrap()).unwrap(), before);
    }

    #[test]
    fn task_notifications_retain_open_metadata_without_granting_result_semantics() {
        use crate::common_types::MAX_METADATA_VALUE_BYTES;
        use serde_json::json;

        let mut params = serde_json::to_value(base(TaskStatus::Working)).unwrap();
        params["_meta"] = json!({
            "io.modelcontextprotocol/subscriptionId":7,
            "io.modelcontextprotocol/protocolVersion":false,
            "io.modelcontextprotocol/future":{"nested":null}
        });
        let admitted: TaskStatusNotificationParams =
            serde_json::from_value(params.clone()).unwrap();
        assert_eq!(serde_json::to_value(&admitted).unwrap(), params);
        for invalid in [
            Value::Null,
            json!([]),
            json!({"io.modelcontextprotocol/subscriptionId":false}),
            json!({"io.modelcontextprotocol/subscriptionId":1.5}),
            json!({"com.example/large":"x".repeat(MAX_METADATA_VALUE_BYTES)}),
        ] {
            let mut rejected = params.clone();
            rejected["_meta"] = invalid;
            assert!(serde_json::from_value::<TaskStatusNotificationParams>(rejected).is_err());
        }

        // Only the outer event has notification semantics. A nested tool
        // payload or a result built from the same Task still uses result rules.
        let mut completed = serde_json::to_value(base(TaskStatus::Completed)).unwrap();
        completed["_meta"] = params["_meta"].clone();
        completed["result"] = json!({"content":[]});
        assert!(serde_json::from_value::<TaskStatusNotificationParams>(completed.clone()).is_ok());
        completed["result"]["_meta"] = params["_meta"].clone();
        assert!(serde_json::from_value::<TaskStatusNotificationParams>(completed).is_err());
        let ordinary: OpenMetadata = serde_json::from_value(json!({"com.example/hint":1})).unwrap();
        for (meta, accepted) in [(Some(ordinary), true), (admitted.meta.clone(), false)] {
            let task = admitted.task.clone();
            let create = CreateTaskResult {
                task: task.clone(),
                meta: meta.clone(),
                additional: BTreeMap::new(),
            };
            let get = GetTaskResult {
                task,
                meta: meta.clone(),
                additional: BTreeMap::new(),
            };
            let ack = EmptyTaskResult {
                meta: meta.clone(),
                additional: BTreeMap::new(),
            };
            let mut nested: FinalTaskCallToolResult =
                serde_json::from_str(r#"{"content":[]}"#).unwrap();
            nested.meta = meta;
            assert_eq!(serde_json::to_string(&create).is_ok(), accepted);
            assert_eq!(serde_json::to_string(&get).is_ok(), accepted);
            assert_eq!(serde_json::to_string(&ack).is_ok(), accepted);
            assert_eq!(serde_json::to_string(&nested).is_ok(), accepted);
        }
        assert_eq!(serde_json::to_value(admitted).unwrap(), params);
    }

    #[test]
    fn task_envelopes_move_open_fields_and_reserve_every_task_member() {
        use serde_json::json;

        let mut wire = serde_json::to_value(base(TaskStatus::Working)).unwrap();
        wire["future"] = json!({"status":false,"inputRequests":null});
        wire["_meta"] = json!({"com.example/key":null});
        let mut event: TaskStatusNotificationParams = serde_json::from_value(wire.clone()).unwrap();
        // A notification has no result discriminator. This remains inert.
        event
            .additional
            .insert("resultType".into(), json!("future"));
        wire["resultType"] = json!("future");
        assert_eq!(serde_json::to_value(&event).unwrap(), wire);
        wire["resultType"] = json!("task");
        let mut create: CreateTaskResult = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&create).unwrap(), wire);
        wire["resultType"] = json!("complete");
        let mut get: GetTaskResult = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&get).unwrap(), wire);
        for key in [
            "taskId",
            "status",
            "statusMessage",
            "createdAt",
            "lastUpdatedAt",
            "ttlMs",
            "pollIntervalMs",
            "inputRequests",
            "result",
            "error",
            "_meta",
        ] {
            event.additional.insert(key.to_owned(), Value::Null);
            create.additional.insert(key.to_owned(), Value::Null);
            get.additional.insert(key.to_owned(), Value::Null);
            assert!(serde_json::to_string(&event).is_err(), "{key}");
            assert!(serde_json::to_string(&create).is_err(), "{key}");
            assert!(serde_json::to_string(&get).is_err(), "{key}");
            event.additional.remove(key);
            create.additional.remove(key);
            get.additional.remove(key);
        }
        assert_eq!(serde_json::to_value(get).unwrap(), wire);
    }

    #[test]
    fn task_status_notification_preserves_exact_completed_result_and_rejects_malformed_result() {
        const RESULT: &str = r#"{"x-first":1.20e+4,"content":[],"x-zero":-0,"escaped\/key":"quoted \u0022 value","x-last":123456789012345678901234567890}"#;
        let wire = format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/tasks","params":{{"taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{RESULT},"_meta":{{"io.modelcontextprotocol/subscriptionId":73}},"x-notification":{{"preserved":true}}}}}}"#
        );
        let notification: TaskStatusNotification =
            serde_json::from_str(&wire).expect("completed notification admits its exact source");
        let Task::Completed { result, .. } = &notification.params.task else {
            panic!("the completed notification must retain its result");
        };
        assert_eq!(serde_json::to_string(result).unwrap(), RESULT);

        #[derive(Deserialize)]
        struct RawNotification {
            params: RawParams,
        }
        #[derive(Deserialize)]
        struct RawParams {
            result: Box<RawValue>,
        }
        let encoded = serde_json::to_string(&notification).expect("notification serializes");
        let raw: RawNotification = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            raw.params.result.get(),
            RESULT,
            "the notification envelope must not reorder or normalize its nested result"
        );
        let round_trip: TaskStatusNotification = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            round_trip
                .params
                .meta
                .as_ref()
                .unwrap()
                .get("io.modelcontextprotocol/subscriptionId"),
            Some(&serde_json::json!(73))
        );
        assert_eq!(
            round_trip.params.additional["x-notification"],
            serde_json::json!({"preserved": true})
        );

        let malformed = wire.replace(r#""content":[]"#, r#""content":{}"#);
        assert!(
            serde_json::from_str::<TaskStatusNotification>(&malformed).is_err(),
            "changing only the known result content kind must reject the notification"
        );
        assert_eq!(
            serde_json::to_string(&notification).unwrap(),
            encoded,
            "rejecting malformed content must not mutate the accepted notification"
        );
    }

    #[test]
    fn task_status_notification_enforces_exact_method_vocabulary() {
        let wire = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/tasks",
            "params": {
                "taskId": "task-1",
                "status": "working",
                "createdAt": "2026-07-28T12:00:00.000Z",
                "lastUpdatedAt": "2026-07-28T12:00:00.000Z",
                "ttlMs": null,
                "x-notification": { "preserved": true }
            }
        });
        let notification: TaskStatusNotification =
            serde_json::from_value(wire.clone()).expect("exact notification");
        assert_eq!(
            serde_json::to_value(notification).expect("notification serializes"),
            wire
        );

        let positional = serde_json::json!(["2.0", "notifications/tasks", wire["params"]]);
        assert!(serde_json::from_value::<TaskStatusNotification>(positional).is_err());

        let mut wrong_method = wire;
        wrong_method["method"] = serde_json::json!("notifications/tasks/status");
        assert!(serde_json::from_value::<TaskStatusNotification>(wrong_method).is_err());
    }

    #[test]
    fn task_wire_values_equal_matches_exact_wire_and_detects_mutations_and_invalid_state() {
        let wire = r#"{"taskId":"task-1","status":"completed","createdAt":"2026-07-28T12:00:00.000Z","lastUpdatedAt":"2026-07-28T12:00:00.000Z","ttlMs":null,"result":{"x-first":1.20e+4,"content":[],"x-big":18446744073709551617}}"#;
        let first: Task = serde_json::from_str(wire).expect("valid completed task");
        let cloned = first.clone();
        assert!(first.wire_values_equal(&cloned, false).unwrap());

        let reparsed: Task = serde_json::from_str(wire).expect("reparsed completed task");
        assert!(first.wire_values_equal(&reparsed, false).unwrap());

        let mut stamped = first.clone();
        if let Task::Completed { base, .. } = &mut stamped {
            base.last_updated_at = TaskTimestamp::parse("2026-07-28T12:00:01.000Z").unwrap();
        }
        assert!(!first.wire_values_equal(&stamped, false).unwrap());
        assert!(first.wire_values_equal(&stamped, true).unwrap());

        let mut mutated = first.clone();
        if let Task::Completed { result, .. } = &mut mutated {
            result.result.is_error = true;
        }
        assert!(!first.wire_values_equal(&mutated, true).unwrap());

        let mut invalid_status = first.clone();
        if let Task::Completed { base, .. } = &mut invalid_status {
            base.status = TaskStatus::Working;
        }
        assert!(first.wire_values_equal(&invalid_status, true).is_err());

        let mut invalid_reserved = first.clone();
        if let Task::Completed { result, .. } = &mut invalid_reserved {
            result
                .additional
                .insert("resultType".to_owned(), serde_json::json!("complete"));
        }
        assert!(first.wire_values_equal(&invalid_reserved, true).is_err());
    }
}
