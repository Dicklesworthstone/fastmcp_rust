//! Client-local caching for cacheable MCP 2026-07-28 complete results.
//!
//! The cache deliberately accepts an already-canonical request projection as
//! opaque input. Canonicalization remains a protocol-layer concern; this
//! module only appends the client-local partition and invalidation generation
//! needed to decide whether a retained complete result is fresh.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use fastmcp_protocol::{
    CacheScope, CacheTtl, CoreResult, FinalCoreResult, ServerNotification, methods,
};

/// Default maximum number of retained final complete results per client.
pub const DEFAULT_FINAL_CACHE_CAPACITY: usize = 128;
/// Absolute maximum number of retained final complete results per client.
pub const MAX_FINAL_CACHE_CAPACITY: usize = 10_000;
/// Default aggregate encoded-byte budget for one client's final-result cache.
pub const DEFAULT_FINAL_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Absolute aggregate encoded-byte budget for one client's final-result cache.
pub const MAX_FINAL_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Opaque client-local partition for a final cache entry.
///
/// A caller must include the access-token instance discriminator whenever it
/// uses one cache across multiple credentials. The stdio [`crate::Client`]
/// keeps one cache per connection, so its default partition never crosses a
/// connection boundary.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CachePartitionKey(String);

impl CachePartitionKey {
    /// Creates a partition from a caller-owned opaque discriminator.
    #[must_use]
    pub fn new(discriminator: impl Into<String>) -> Self {
        Self(discriminator.into())
    }

    fn estimated_bytes(&self) -> usize {
        self.0.len()
    }
}

/// The result set whose generation controls a cached complete result.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum FinalCacheResultSet {
    /// Final server discovery data.
    ServerDiscovery,
    /// `tools/list` pages.
    Tools,
    /// `resources/list` pages.
    Resources,
    /// `resources/templates/list` pages.
    ResourceTemplates,
    /// `prompts/list` pages.
    Prompts,
    /// One exact `resources/read` URI.
    Resource(String),
}

impl FinalCacheResultSet {
    const fn method(&self) -> &'static str {
        match self {
            Self::ServerDiscovery => methods::SERVER_DISCOVER,
            Self::Tools => methods::TOOLS_LIST,
            Self::Resources => methods::RESOURCES_LIST,
            Self::ResourceTemplates => methods::RESOURCES_TEMPLATES_LIST,
            Self::Prompts => methods::PROMPTS_LIST,
            Self::Resource(_) => methods::RESOURCES_READ,
        }
    }
}

/// The complete client-side identity for one cacheable final request.
///
/// `semantic_projection` must be produced by the shared protocol cache-key
/// projection when that adapter is available. This cache intentionally never
/// parses, normalizes, or infers semantics from it. An absent cursor and an
/// empty cursor are distinct identities. Keep cursor bytes in the dedicated
/// `cursor` field and omit them from the query's semantic projection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FinalCacheKey {
    endpoint_configuration: String,
    protocol_version: String,
    normalized_capabilities: String,
    extension_settings: String,
    method: String,
    semantic_projection: String,
    cursor: Option<String>,
    policy_revision: u64,
    extension_revision: u64,
    representation_policy_revision: u64,
    limits_policy_revision: u64,
    partition: CachePartitionKey,
    result_set: FinalCacheResultSet,
}

impl FinalCacheKey {
    /// Creates a complete final cache identity from already-canonical inputs.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        endpoint_configuration: impl Into<String>,
        protocol_version: impl Into<String>,
        normalized_capabilities: impl Into<String>,
        extension_settings: impl Into<String>,
        method: impl Into<String>,
        semantic_projection: impl Into<String>,
        cursor: Option<String>,
        policy_revision: u64,
        extension_revision: u64,
        representation_policy_revision: u64,
        limits_policy_revision: u64,
        partition: CachePartitionKey,
        result_set: FinalCacheResultSet,
    ) -> Self {
        Self {
            endpoint_configuration: endpoint_configuration.into(),
            protocol_version: protocol_version.into(),
            normalized_capabilities: normalized_capabilities.into(),
            extension_settings: extension_settings.into(),
            method: method.into(),
            semantic_projection: semantic_projection.into(),
            cursor,
            policy_revision,
            extension_revision,
            representation_policy_revision,
            limits_policy_revision,
            partition,
            result_set,
        }
    }

    /// Returns the result set invalidated with this entry.
    #[must_use]
    pub const fn result_set(&self) -> &FinalCacheResultSet {
        &self.result_set
    }

    /// Compares every request-identity dimension except the page cursor.
    ///
    /// Keep the destructuring exhaustive so adding a key dimension also
    /// requires deciding how it binds cursor provenance.
    fn same_catalog_query(&self, other: &Self) -> bool {
        let Self {
            endpoint_configuration,
            protocol_version,
            normalized_capabilities,
            extension_settings,
            method,
            semantic_projection,
            cursor: _,
            policy_revision,
            extension_revision,
            representation_policy_revision,
            limits_policy_revision,
            partition,
            result_set,
        } = self;
        endpoint_configuration == &other.endpoint_configuration
            && protocol_version == &other.protocol_version
            && normalized_capabilities == &other.normalized_capabilities
            && extension_settings == &other.extension_settings
            && method == &other.method
            && semantic_projection == &other.semantic_projection
            && policy_revision == &other.policy_revision
            && extension_revision == &other.extension_revision
            && representation_policy_revision == &other.representation_policy_revision
            && limits_policy_revision == &other.limits_policy_revision
            && partition == &other.partition
            && result_set == &other.result_set
    }

    fn estimated_bytes(&self) -> usize {
        let result_set_bytes = match &self.result_set {
            FinalCacheResultSet::ServerDiscovery
            | FinalCacheResultSet::Tools
            | FinalCacheResultSet::Resources
            | FinalCacheResultSet::ResourceTemplates
            | FinalCacheResultSet::Prompts => 1,
            FinalCacheResultSet::Resource(uri) => 1usize.saturating_add(uri.len()),
        };
        self.endpoint_configuration
            .len()
            .saturating_add(self.protocol_version.len())
            .saturating_add(self.normalized_capabilities.len())
            .saturating_add(self.extension_settings.len())
            .saturating_add(self.method.len())
            .saturating_add(self.semantic_projection.len())
            .saturating_add(self.cursor.as_ref().map_or(0, String::len))
            .saturating_add(self.partition.estimated_bytes())
            .saturating_add(result_set_bytes)
            .saturating_add(std::mem::size_of::<u64>() * 4)
    }
}

/// A result-set-scoped generation captured before a request is sent.
///
/// The lifecycle epoch also fences requests that were already in flight when
/// the cache was cleared or its enabled state changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalCacheGeneration {
    epoch: u64,
    revision: u64,
    result_set: FinalCacheGenerationSet,
}

/// Request-local evidence that this exact catalog query previously supplied
/// or successfully used its cursor. This borrows the request key, not the
/// cache, so stale-entry eviction cannot erase the captured provenance.
#[derive(Debug)]
pub(crate) struct FinalCacheCursorOrigin<'key> {
    key: &'key FinalCacheKey,
    generation: FinalCacheGeneration,
}

/// Why a cache lookup did not return a fresh result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalCacheMiss {
    /// The caller disabled caching.
    Disabled,
    /// No entry exists for the exact key.
    Absent,
    /// The entry reached its per-page TTL.
    Stale,
    /// A notification advanced the result-set generation.
    Invalidated,
}

/// Result of looking up a final complete result.
#[derive(Clone, Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "this public synchronous lookup preserves direct CoreResult ownership; boxing would only add an allocation and degrade the returned API"
)]
pub enum FinalCacheLookup {
    /// A complete validated result that remains fresh.
    Fresh(CoreResult),
    /// The caller must fetch a result before it can continue.
    Miss(FinalCacheMiss),
}

/// Internal page provenance used to keep one flattened list within one
/// result-set generation and scope.
#[derive(Clone, Debug)]
pub(crate) struct FinalCachePage {
    pub(crate) result: CoreResult,
    pub(crate) generation: FinalCacheGeneration,
    pub(crate) scope: CacheScope,
}

/// Internal cache lookup including page provenance.
#[derive(Clone, Debug)]
pub(crate) enum FinalCachePageLookup {
    Fresh(Box<FinalCachePage>),
    Miss(FinalCacheMiss),
}

/// Result of attempting to retain a fetched result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalCacheInsert {
    /// The complete result was retained in the local credential partition.
    Stored,
    /// The result had no final complete cache hints or was otherwise ineligible.
    NotCacheable,
    /// A zero TTL makes the result immediately stale.
    ImmediatelyStale,
    /// An invalidation won while the request was in flight.
    InvalidatedDuringFetch,
    /// The monotonic expiry could not be represented.
    ExpiryOutOfRange,
    /// The encoded result and key exceed the configured cache byte budget.
    Oversized,
}

/// Bounded, client-local cache counters with no key or result labels.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FinalCacheStats {
    /// Fresh complete results returned from the cache.
    pub hits: u64,
    /// Lookups that did not return a fresh result.
    pub misses: u64,
    /// Entries rejected because their TTL expired.
    pub stale: u64,
    /// Complete results retained after a fetch.
    pub fills: u64,
    /// Result-set invalidations from notifications or a rejected known cursor.
    pub invalidations: u64,
    /// Entries evicted because the bounded cache was full.
    pub evictions: u64,
}

#[derive(Clone, Debug)]
struct FinalCacheEntry {
    // Keep the exact decoded result. `CacheableResult<T>` wraps a
    // `CompleteResult<T>`, so it cannot honestly wrap an already-composed
    // `CoreResult` without changing the result shape.
    result: CoreResult,
    scope: CacheScope,
    // Cache toggles fence requests, not already-committed content. Retained
    // entries keep their result-set revision and original expiry; lookup
    // attaches the current lifecycle epoch to each returned page snapshot.
    result_set_revision: u64,
    receipt: Instant,
    expires_at: Instant,
    encoded_bytes: usize,
}

impl FinalCacheEntry {
    /// A read can return several resources with distinct wire URIs.
    /// Only typed contents can establish that they are unrelated to an update.
    fn resource_contents_omit(&self, updated_uri: &str) -> bool {
        use fastmcp_protocol::common_types::EmbeddedResourceContents;

        let CoreResult::Final(FinalCoreResult::ResourcesRead { result, .. }) = &self.result else {
            return false;
        };
        result.payload.contents.iter().all(|content| match content {
            EmbeddedResourceContents::Text { uri, .. }
            | EmbeddedResourceContents::Blob { uri, .. } => uri.as_str() != updated_uri,
        })
    }
}

/// Fixed-cardinality generation classes. A resource update conservatively
/// advances the shared resource-read class so distinct peer URIs cannot grow
/// an unbounded generation map.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum FinalCacheGenerationSet {
    ServerDiscovery,
    Tools,
    Resources,
    ResourceTemplates,
    Prompts,
    Resource,
}

impl From<&FinalCacheResultSet> for FinalCacheGenerationSet {
    fn from(result_set: &FinalCacheResultSet) -> Self {
        match result_set {
            FinalCacheResultSet::ServerDiscovery => Self::ServerDiscovery,
            FinalCacheResultSet::Tools => Self::Tools,
            FinalCacheResultSet::Resources => Self::Resources,
            FinalCacheResultSet::ResourceTemplates => Self::ResourceTemplates,
            FinalCacheResultSet::Prompts => Self::Prompts,
            FinalCacheResultSet::Resource(_) => Self::Resource,
        }
    }
}

/// A bounded cache of exact final complete results.
///
/// Cache hits preserve admitted result data and advertise only their remaining
/// whole-millisecond lifetime, so forwarding a hit cannot renew its freshness.
///
/// Peer `public` hints are retained as data but do not weaken the supplied
/// [`CachePartitionKey`]. Cross-principal reuse requires a separately
/// revisioned trust policy and is intentionally not inferred from peer data.
#[derive(Debug)]
pub struct FinalResultCache {
    enabled: bool,
    trace_uncacheable: bool,
    capacity: usize,
    max_bytes: usize,
    retained_bytes: usize,
    entries: HashMap<FinalCacheKey, FinalCacheEntry>,
    generations: HashMap<FinalCacheGenerationSet, u64>,
    epoch: u64,
    epoch_exhausted: bool,
    stats: FinalCacheStats,
}

impl FinalResultCache {
    /// Creates an enabled cache with at least one retained-entry slot.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_limits(capacity, DEFAULT_FINAL_CACHE_MAX_BYTES)
    }

    /// Creates an enabled cache with independently bounded entry and byte
    /// budgets. Values above the published hard ceilings are clamped.
    #[must_use]
    pub fn with_limits(capacity: usize, max_bytes: usize) -> Self {
        Self {
            enabled: true,
            trace_uncacheable: false,
            capacity: capacity.clamp(1, MAX_FINAL_CACHE_CAPACITY),
            max_bytes: max_bytes.clamp(1, MAX_FINAL_CACHE_MAX_BYTES),
            retained_bytes: 0,
            entries: HashMap::new(),
            generations: HashMap::new(),
            epoch: 0,
            epoch_exhausted: false,
            stats: FinalCacheStats::default(),
        }
    }

    /// Returns whether lookups and fills are enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled && !self.trace_uncacheable
    }

    /// Enables or disables cache use without discarding retained entries.
    ///
    /// A change fences outstanding fetches, including fetches started while
    /// disabled. Retained entries remain subject to their original TTL and
    /// notification-driven invalidation; disabling does not pause expiry.
    /// Repeating the current setting is a no-op. Use [`Self::clear`] to discard
    /// entries explicitly. Exhausting the lifecycle epoch discards entries and
    /// permanently disables caching rather than reusing a request token.
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled != enabled && self.advance_epoch() {
            self.enabled = enabled;
        }
    }

    /// A trace-bearing request may change the peer's observable result. Do
    /// not share its results across callers or re-enable fills through the
    /// ordinary cache switch. A changed policy also fences old in-flight work.
    pub(crate) fn set_trace_uncacheable(&mut self, uncacheable: bool) {
        self.clear();
        self.trace_uncacheable = uncacheable;
    }

    /// Reconciles a conservatively fenced mutable-connection escape with its
    /// actual policy before lookup. Repeated unchanged observations preserve
    /// ordinary untraced cache entries.
    pub(crate) fn synchronize_trace_uncacheable(&mut self, uncacheable: bool) {
        if self.trace_uncacheable != uncacheable {
            self.set_trace_uncacheable(uncacheable);
        }
    }

    /// Returns bounded aggregate cache counters.
    #[must_use]
    pub const fn stats(&self) -> FinalCacheStats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn retained_size(&self) -> (usize, usize) {
        (self.entries.len(), self.retained_bytes)
    }

    /// Removes every retained entry and invalidates every outstanding fetch.
    ///
    /// Configuration and counters are preserved. If the lifecycle epoch is
    /// exhausted, caching is permanently disabled rather than reusing a token.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.retained_bytes = 0;
        self.advance_epoch();
    }

    /// Fences requests and previously returned page snapshots without
    /// invalidating committed content. Overflow is terminal, including when
    /// it occurs while re-enabling a disabled cache.
    fn advance_epoch(&mut self) -> bool {
        if self.epoch_exhausted {
            return false;
        }
        if let Some(epoch) = self.epoch.checked_add(1) {
            self.epoch = epoch;
            true
        } else {
            self.entries.clear();
            self.retained_bytes = 0;
            self.epoch_exhausted = true;
            self.enabled = false;
            false
        }
    }

    /// Captures the result-set generation before a request begins.
    #[must_use]
    pub fn begin_fetch(&self, result_set: &FinalCacheResultSet) -> FinalCacheGeneration {
        FinalCacheGeneration {
            epoch: self.epoch,
            revision: self.generation(result_set),
            result_set: FinalCacheGenerationSet::from(result_set),
        }
    }

    /// Looks up one complete result at the supplied monotonic instant.
    ///
    /// The returned `ttlMs` is capped by the entry's remaining lifetime. A
    /// fresh result with less than one millisecond left has a zero TTL and
    /// therefore cannot be retained by a downstream cache.
    pub fn lookup_at(&mut self, key: &FinalCacheKey, now: Instant) -> FinalCacheLookup {
        match self.lookup_page_at(key, now) {
            FinalCachePageLookup::Fresh(page) => FinalCacheLookup::Fresh(page.result),
            FinalCachePageLookup::Miss(miss) => FinalCacheLookup::Miss(miss),
        }
    }

    /// Probes whether a lookup could succeed without cloning a result or
    /// counting a hit. Ingress drivers use this only to decide whether to
    /// drain queued invalidations; the subsequent ordinary lookup remains
    /// the authority for freshness and generation at the time of replay.
    pub(crate) fn has_fresh_entry_at(&self, key: &FinalCacheKey, now: Instant) -> bool {
        self.is_enabled()
            && self.entries.get(key).is_some_and(|entry| {
                Self::entry_miss_at(entry, self.begin_fetch(key.result_set()), now).is_none()
            })
    }

    fn entry_miss_at(
        entry: &FinalCacheEntry,
        generation: FinalCacheGeneration,
        now: Instant,
    ) -> Option<FinalCacheMiss> {
        if entry.result_set_revision != generation.revision {
            Some(FinalCacheMiss::Invalidated)
        } else if now >= entry.expires_at {
            Some(FinalCacheMiss::Stale)
        } else {
            None
        }
    }

    /// Looks up one page while retaining its generation and scope for a
    /// caller that is assembling a full cursor-following list.
    pub(crate) fn lookup_page_at(
        &mut self,
        key: &FinalCacheKey,
        now: Instant,
    ) -> FinalCachePageLookup {
        if !self.is_enabled() {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return FinalCachePageLookup::Miss(FinalCacheMiss::Disabled);
        }

        let generation = self.begin_fetch(key.result_set());
        let Some(entry) = self.entries.get(key) else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return FinalCachePageLookup::Miss(FinalCacheMiss::Absent);
        };
        let expires_at = entry.expires_at;

        let miss = Self::entry_miss_at(entry, generation, now);

        if let Some(miss) = miss {
            if let Some(removed) = self.entries.remove(key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(removed.encoded_bytes);
            }
            self.stats.misses = self.stats.misses.saturating_add(1);
            if miss == FinalCacheMiss::Stale {
                self.stats.stale = self.stats.stale.saturating_add(1);
            }
            return FinalCachePageLookup::Miss(miss);
        }

        // Do not clone a potentially large result only to discard it on a miss.
        let mut result = entry.result.clone();
        // Round down so millisecond quantization cannot extend the remaining
        // lifetime at lookup. Clamp a caller-supplied instant before receipt
        // so even that cannot renew the original TTL.
        let remaining_ms = expires_at
            .saturating_duration_since(now.max(entry.receipt))
            .as_millis();
        if let CoreResult::Final(result) = &mut result {
            result.cap_cache_ttl_ms(u64::try_from(remaining_ms).unwrap_or(0));
        }
        let scope = entry.scope;
        self.stats.hits = self.stats.hits.saturating_add(1);
        FinalCachePageLookup::Fresh(Box::new(FinalCachePage {
            result,
            generation,
            scope,
        }))
    }

    /// Looks up one complete result using the current monotonic instant.
    pub fn lookup(&mut self, key: &FinalCacheKey) -> FinalCacheLookup {
        self.lookup_at(key, Instant::now())
    }

    /// Retains a fetched result only when its captured generation is current.
    ///
    /// Only a final result matching both the key's method and its result set
    /// can supersede an entry. A matching input-required or zero-TTL response
    /// retires the previous result for that exact key without advancing its
    /// generation. Mismatched results, invalidated fetches and failed TTL/size
    /// admission leave entries intact.
    pub fn insert_if_current_at(
        &mut self,
        key: FinalCacheKey,
        captured_generation: FinalCacheGeneration,
        result: CoreResult,
        receipt: Instant,
    ) -> FinalCacheInsert {
        if !self.is_enabled() || captured_generation != self.begin_fetch(key.result_set()) {
            return FinalCacheInsert::InvalidatedDuringFetch;
        }
        let CoreResult::Final(value) = &result else {
            return FinalCacheInsert::NotCacheable;
        };
        let method = value.method();
        if key.method != method || key.result_set.method() != method {
            return FinalCacheInsert::NotCacheable;
        }

        // Effective peer telemetry belongs to one response. Keep its typed
        // scope visible to catalog traversal, but never store or replay it.
        let hints = final_cache_hints(&result).filter(|_| value.trace_context().is_empty());
        let Some((ttl, scope)) = hints else {
            if let Some(previous) = self.entries.remove(&key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(previous.encoded_bytes);
            }
            return FinalCacheInsert::NotCacheable;
        };
        let ttl_ms = match ttl.try_as_millis() {
            Ok(ttl_ms) => ttl_ms,
            Err(_) => return FinalCacheInsert::ExpiryOutOfRange,
        };
        if ttl_ms == 0 {
            if let Some(previous) = self.entries.remove(&key) {
                self.retained_bytes = self.retained_bytes.saturating_sub(previous.encoded_bytes);
            }
            return FinalCacheInsert::ImmediatelyStale;
        }
        let Some(expires_at) = receipt.checked_add(Duration::from_millis(ttl_ms)) else {
            return FinalCacheInsert::ExpiryOutOfRange;
        };

        let encoded_bytes = match result.encode() {
            Ok(encoded) => key.estimated_bytes().saturating_add(encoded.len()),
            Err(_) => return FinalCacheInsert::Oversized,
        };
        if encoded_bytes > self.max_bytes {
            return FinalCacheInsert::Oversized;
        }

        if let Some(previous) = self.entries.remove(&key) {
            self.retained_bytes = self.retained_bytes.saturating_sub(previous.encoded_bytes);
        }
        while self.entries.len() >= self.capacity
            || self.retained_bytes > self.max_bytes.saturating_sub(encoded_bytes)
        {
            if !self.evict_oldest() {
                return FinalCacheInsert::Oversized;
            }
        }
        self.entries.insert(
            key,
            FinalCacheEntry {
                result,
                scope,
                result_set_revision: captured_generation.revision,
                receipt,
                expires_at,
                encoded_bytes,
            },
        );
        self.retained_bytes = self.retained_bytes.saturating_add(encoded_bytes);
        self.stats.fills = self.stats.fills.saturating_add(1);
        FinalCacheInsert::Stored
    }

    /// Retains a fetched result using the current monotonic instant.
    pub fn insert_if_current(
        &mut self,
        key: FinalCacheKey,
        captured_generation: FinalCacheGeneration,
        result: CoreResult,
    ) -> FinalCacheInsert {
        self.insert_if_current_at(key, captured_generation, result, Instant::now())
    }

    /// Advances the generation and removes all entries in the generation class.
    /// Resource reads share one bounded generation class.
    pub fn invalidate_result_set(&mut self, result_set: &FinalCacheResultSet) {
        self.invalidate_generation(FinalCacheGenerationSet::from(result_set), None);
    }

    fn invalidate_generation(
        &mut self,
        generation_set: FinalCacheGenerationSet,
        updated_uri: Option<&str>,
    ) {
        let current = self.generations.get(&generation_set).copied().unwrap_or(0);
        let Some(generation) = current.checked_add(1) else {
            // Reusing a saturated revision would admit a pre-invalidation fill.
            // Rotate the lifecycle epoch before restarting the bounded counters.
            self.clear();
            self.generations.clear();
            self.stats.invalidations = self.stats.invalidations.saturating_add(1);
            return;
        };
        self.generations.insert(generation_set, generation);
        self.entries.retain(|key, entry| {
            if FinalCacheGenerationSet::from(key.result_set()) != generation_set {
                return true;
            }
            // A URI update fences all in-flight reads via the shared revision.
            // Carry forward only previously current, committed reads for other
            // URIs, without extending their expiry or retaining per-URI state.
            if let (Some(updated), FinalCacheResultSet::Resource(uri)) =
                (updated_uri, key.result_set())
                && uri.as_str() != updated
                && entry.result_set_revision == current
                && entry.resource_contents_omit(updated)
            {
                entry.result_set_revision = generation;
                return true;
            }
            false
        });
        self.recount_retained_bytes();
        self.stats.invalidations = self.stats.invalidations.saturating_add(1);
    }

    /// Captures cursor provenance before lookup can remove a stale page.
    ///
    /// An arbitrary cursor, or one reused with another query, is not evidence
    /// that a retained catalog changed. Such a refusal must not evict valid
    /// pages. The scan is bounded by the existing cache entry/byte limits and
    /// uses only matching typed catalog pages, never open result members.
    pub(crate) fn capture_cursor_origin<'key>(
        &self,
        key: &'key FinalCacheKey,
    ) -> Option<FinalCacheCursorOrigin<'key>> {
        let cursor = key.cursor.as_deref()?;
        let generation = self.begin_fetch(key.result_set());
        let supplied_by_baseline = self.entries.iter().any(|(stored_key, entry)| {
            if entry.result_set_revision != generation.revision
                || !stored_key.same_catalog_query(key)
            {
                return false;
            }
            // A successful continuation proves its own cursor even when its
            // predecessor was already evicted, including a terminal page.
            final_catalog_proves_cursor(
                &entry.result,
                key.result_set(),
                stored_key.cursor.as_deref(),
                cursor,
            )
        });
        supplied_by_baseline.then_some(FinalCacheCursorOrigin { key, generation })
    }

    /// A collector following a typed nextCursor already knows its origin,
    /// even if the supplying page had zero TTL or was evicted. Never use
    /// this for an initial cursor supplied by the caller.
    pub(crate) fn traversal_cursor_origin<'key>(
        &self,
        key: &'key FinalCacheKey,
    ) -> Option<FinalCacheCursorOrigin<'key>> {
        key.cursor.as_ref()?;
        Some(FinalCacheCursorOrigin {
            key,
            generation: self.begin_fetch(key.result_set()),
        })
    }

    /// Retires a rejected cursor's baseline only while the request-local
    /// provenance still names the current cache generation.
    pub(crate) fn invalidate_rejected_cursor(
        &mut self,
        origin: FinalCacheCursorOrigin<'_>,
    ) -> bool {
        if origin.generation != self.begin_fetch(origin.key.result_set()) {
            return false;
        }
        self.invalidate_result_set(origin.key.result_set());
        true
    }

    /// Invalidates cacheable result sets selected by a final server notification.
    pub fn invalidate_notification(&mut self, notification: &ServerNotification) {
        match notification {
            ServerNotification::ToolsListChanged(_) => {
                self.invalidate_result_set(&FinalCacheResultSet::Tools);
            }
            ServerNotification::ResourcesListChanged(_) => {
                self.invalidate_result_set(&FinalCacheResultSet::Resources);
                self.invalidate_result_set(&FinalCacheResultSet::ResourceTemplates);
                // Catalog visibility changed. Individual resources/read
                // entries can no longer be trusted, including session-local
                // disable_resource mutations that publish list_changed rather
                // than resources/updated.
                self.invalidate_generation(FinalCacheGenerationSet::Resource, None);
            }
            ServerNotification::PromptsListChanged(_) => {
                self.invalidate_result_set(&FinalCacheResultSet::Prompts);
            }
            ServerNotification::ResourceUpdated(params) => {
                self.invalidate_generation(
                    FinalCacheGenerationSet::Resource,
                    Some(params.uri.as_str()),
                );
            }
            ServerNotification::Cancelled(_)
            | ServerNotification::Progress(_)
            | ServerNotification::Message(_)
            | ServerNotification::SubscriptionsAcknowledged(_) => {}
        }
    }

    fn generation(&self, result_set: &FinalCacheResultSet) -> u64 {
        self.generations
            .get(&FinalCacheGenerationSet::from(result_set))
            .copied()
            .unwrap_or(0)
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.receipt)
            .map(|(key, _)| key.clone())
        else {
            return false;
        };
        if let Some(removed) = self.entries.remove(&oldest) {
            self.retained_bytes = self.retained_bytes.saturating_sub(removed.encoded_bytes);
        }
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        true
    }

    fn recount_retained_bytes(&mut self) {
        self.retained_bytes = self.entries.values().fold(0usize, |total, entry| {
            total.saturating_add(entry.encoded_bytes)
        });
    }
}

impl Default for FinalResultCache {
    fn default() -> Self {
        Self::new(DEFAULT_FINAL_CACHE_CAPACITY)
    }
}

/// Only a complete page of the matching catalog can prove its successful
/// request cursor or supply a typed continuation for the next page.
fn final_catalog_proves_cursor(
    result: &CoreResult,
    result_set: &FinalCacheResultSet,
    accepted_cursor: Option<&str>,
    cursor: &str,
) -> bool {
    let next_cursor = match (result, result_set) {
        (
            CoreResult::Final(FinalCoreResult::ToolsList { result, .. }),
            FinalCacheResultSet::Tools,
        ) => result.payload.next_cursor.as_deref(),
        (
            CoreResult::Final(FinalCoreResult::ResourcesList { result, .. }),
            FinalCacheResultSet::Resources,
        ) => result.payload.next_cursor.as_deref(),
        (
            CoreResult::Final(FinalCoreResult::ResourceTemplatesList { result, .. }),
            FinalCacheResultSet::ResourceTemplates,
        ) => result.payload.next_cursor.as_deref(),
        (
            CoreResult::Final(FinalCoreResult::PromptsList { result, .. }),
            FinalCacheResultSet::Prompts,
        ) => result.payload.next_cursor.as_deref(),
        _ => return false,
    };
    accepted_cursor == Some(cursor) || next_cursor == Some(cursor)
}

/// Returns typed hints for a complete result, including traced pages. These
/// facts govern full-list consistency independently of cache admission.
pub(crate) fn final_cache_hints(result: &CoreResult) -> Option<(CacheTtl, CacheScope)> {
    let CoreResult::Final(result) = result else {
        return None;
    };
    match result {
        FinalCoreResult::Discover(result) => {
            let hints = result.cache_hints();
            Some((
                hints.ttl_ms().clone(),
                if hints.is_public() {
                    CacheScope::Public
                } else {
                    CacheScope::Private
                },
            ))
        }
        FinalCoreResult::ToolsList { result, .. } => {
            Some((result.payload.ttl_ms.clone(), result.payload.cache_scope))
        }
        FinalCoreResult::ResourcesList { result, .. } => {
            Some((result.payload.ttl_ms.clone(), result.payload.cache_scope))
        }
        FinalCoreResult::ResourceTemplatesList { result, .. } => {
            Some((result.payload.ttl_ms.clone(), result.payload.cache_scope))
        }
        FinalCoreResult::ResourcesRead { result, .. } => {
            Some((result.payload.ttl_ms.clone(), result.payload.cache_scope))
        }
        FinalCoreResult::PromptsList { result, .. } => {
            Some((result.payload.ttl_ms.clone(), result.payload.cache_scope))
        }
        FinalCoreResult::Completion { .. }
        | FinalCoreResult::ToolsCall { .. }
        | FinalCoreResult::ToolsCallInputRequired { .. }
        | FinalCoreResult::ResourcesReadInputRequired { .. }
        | FinalCoreResult::PromptsGet { .. }
        | FinalCoreResult::PromptsGetInputRequired { .. }
        | FinalCoreResult::SubscriptionsListen { .. } => None,
        #[cfg(feature = "tasks")]
        FinalCoreResult::ToolsCallTask { .. } => None,
    }
}

/// Asserts that a cache-hit replay re-encodes identically to the original
/// result except for the one member a cache hit is DESIGNED to change.
///
/// `edd54180` (2026-11-07, "fix(cache): propagate remaining freshness when
/// replaying results") ages `ttlMs` on every cache hit. So an exact
/// comparison of the two encodings cannot hold at all: the aged value is a
/// function of real elapsed milliseconds, and no constant satisfies it. The
/// assertions that compare whole encodings predate that decision -- the oldest
/// is `0f23cc2a`, 2026-10-22, sixteen days earlier -- and they were dying on
/// `ttlMs` before reaching the property they exist for, which is that the
/// stored result, its unknown members and their exact number spelling all
/// survive a replay. This helper restores that coverage and adds the aging
/// relation as its own assertion, so it checks strictly more than the exact
/// comparison did.
///
/// Both TTLs are read out of the encodings themselves and each side is
/// required to carry exactly one `ttlMs` member, so the rewrite below
/// substitutes a located value rather than guessing at a pattern, and a
/// payload with a nested `ttlMs` or a non-integer spelling fails loudly here
/// instead of silently comparing the wrong bytes.
#[cfg(test)]
pub(crate) fn assert_replay_preserves_everything_but_aged_ttl(
    original_encoded: &str,
    replay_encoded: &str,
    context: &str,
) {
    const MEMBER: &str = "\"ttlMs\":";

    let locate = |encoded: &str, side: &str| -> (usize, usize, u64) {
        assert_eq!(
            encoded.matches(MEMBER).count(),
            1,
            "{context}: {side} must carry exactly one ttlMs member for this \
             comparison to isolate it: {encoded}",
        );
        let start = encoded.find(MEMBER).expect("the member was just counted") + MEMBER.len();
        let digits = encoded[start..]
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(encoded.len() - start);
        let millis = encoded[start..start + digits]
            .parse::<u64>()
            .unwrap_or_else(|error| {
                panic!("{context}: {side} ttlMs is not a plain integer ({error}): {encoded}")
            });
        (start, digits, millis)
    };

    let (original_start, original_digits, original_millis) =
        locate(original_encoded, "the original");
    let (_, _, replay_millis) = locate(replay_encoded, "the replay");
    assert!(
        replay_millis <= original_millis,
        "{context}: a cache hit ages ttlMs downward, never upward \
         (original {original_millis}ms, replay {replay_millis}ms)",
    );

    let mut normalized = String::with_capacity(original_encoded.len());
    normalized.push_str(&original_encoded[..original_start]);
    normalized.push_str(&replay_millis.to_string());
    normalized.push_str(&original_encoded[original_start + original_digits..]);
    assert_eq!(normalized, replay_encoded, "{context}");
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use fastmcp_protocol::common_types::OpenMetadata;
    use fastmcp_protocol::{CoreRequest, FinalCoreRequest, FinalListParams};

    use super::*;

    fn key_with_revisions(
        partition: &str,
        cursor: Option<&str>,
        policy_revision: u64,
        extension_revision: u64,
        representation_policy_revision: u64,
        limits_policy_revision: u64,
    ) -> FinalCacheKey {
        FinalCacheKey::new(
            "stdio",
            "2026-07-28",
            "{}",
            "{}",
            "tools/list",
            "{\"includeTags\":null,\"excludeTags\":null}",
            cursor.map(ToOwned::to_owned),
            policy_revision,
            extension_revision,
            representation_policy_revision,
            limits_policy_revision,
            CachePartitionKey::new(partition),
            FinalCacheResultSet::Tools,
        )
    }

    fn key(partition: &str, cursor: Option<&str>) -> FinalCacheKey {
        key_with_revisions(partition, cursor, 1, 1, 1, 1)
    }

    fn tools_list_request() -> CoreRequest {
        CoreRequest::Final(FinalCoreRequest::ToolsList(FinalListParams {
            meta: OpenMetadata::default(),
            cursor: None,
            include_tags: None,
            exclude_tags: None,
        }))
    }

    fn tools_result_with_ttl(ttl_ms: &str, scope: &str, extra: Option<&str>) -> CoreResult {
        let suffix = extra.map_or_else(String::new, |extra| format!(",{extra}"));
        tools_list_request()
            .decode_result(&format!(
                r#"{{"resultType":"complete","tools":[],"ttlMs":{ttl_ms},"cacheScope":"{scope}"{suffix}}}"#
            ))
            .expect("the cache fixture is an admitted final complete result")
    }

    fn tools_result(ttl_ms: u64, scope: &str, extra: Option<&str>) -> CoreResult {
        tools_result_with_ttl(&ttl_ms.to_string(), scope, extra)
    }

    #[test]
    fn obs01_unsolicited_result_trace_retires_only_its_previous_cache_entry() {
        for trace_metadata in [
            r#""_meta":{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}"#,
            r#""_meta":{"baggage":"region=us"}"#,
        ] {
            let mut cache = FinalResultCache::default();
            let cache_key = key("credential-a", None);
            let sibling_key = key("credential-a", Some("other-page"));
            let receipt = Instant::now();
            let generation = cache.begin_fetch(cache_key.result_set());
            for retained_key in [&cache_key, &sibling_key] {
                assert_eq!(
                    cache.insert_if_current_at(
                        retained_key.clone(),
                        generation,
                        tools_result(60_000, "private", None),
                        receipt,
                    ),
                    FinalCacheInsert::Stored,
                );
            }
            assert!(matches!(
                cache.lookup_at(&cache_key, receipt),
                FinalCacheLookup::Fresh(_)
            ));
            let traced = tools_result(60_000, "private", Some(trace_metadata));
            let CoreResult::Final(final_result) = &traced else {
                unreachable!()
            };
            assert!(!final_result.trace_context().is_empty());
            assert_eq!(
                final_cache_hints(&traced),
                Some((CacheTtl::milliseconds(60_000), CacheScope::Private))
            );
            assert_eq!(
                cache.insert_if_current_at(cache_key.clone(), generation, traced, receipt),
                FinalCacheInsert::NotCacheable,
            );
            assert_eq!(cache.stats().fills, 2);
            assert_eq!(cache.begin_fetch(cache_key.result_set()), generation);
            assert!(matches!(
                cache.lookup_at(&cache_key, receipt),
                FinalCacheLookup::Miss(FinalCacheMiss::Absent)
            ));
            assert!(matches!(
                cache.lookup_at(&sibling_key, receipt),
                FinalCacheLookup::Fresh(_)
            ));
            assert_eq!(cache.entries.len(), 1);
            assert_eq!(
                cache.retained_bytes,
                cache.entries.get(&sibling_key).unwrap().encoded_bytes
            );
        }
    }

    #[test]
    fn obs01_recovered_malformed_result_trace_remains_cacheable_and_exact() {
        let result = tools_result(
            60_000,
            "private",
            Some(
                r#""_meta":{"traceparent":"invalid","tracestate":"vendor=orphan","baggage":false,"example.test/exact":1.2300e+42},"vendorNumber":922337203685477580812345678901234567890"#,
            ),
        );
        let CoreResult::Final(final_result) = &result else {
            unreachable!()
        };
        assert!(final_result.trace_context().is_empty());
        assert!(final_cache_hints(&result).is_some());
        let expected = result.encode().unwrap();
        assert!(!expected.contains("\"traceparent\""));
        assert!(!expected.contains("\"tracestate\""));
        assert!(!expected.contains("\"baggage\""));
        assert!(expected.contains("1.2300e+42"));
        assert!(expected.contains("922337203685477580812345678901234567890"));
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        let receipt = Instant::now();
        let generation = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), generation, result, receipt),
            FinalCacheInsert::Stored,
        );
        let FinalCacheLookup::Fresh(replayed) = cache.lookup_at(&cache_key, receipt) else {
            panic!("recovered telemetry must not disable ordinary result caching");
        };
        assert_eq!(replayed.encode().unwrap(), expected);
    }

    #[test]
    fn cursor_rejection_requires_the_exact_cached_query_and_security_identity() {
        type KeyMutation = fn(&mut FinalCacheKey);
        let variations: &[(&str, KeyMutation)] = &[
            ("endpoint", |key| key.endpoint_configuration.push('x')),
            ("version", |key| key.protocol_version.push('x')),
            ("capabilities", |key| key.normalized_capabilities.push('x')),
            ("extensions", |key| key.extension_settings.push('x')),
            ("method", |key| key.method = "resources/list".to_owned()),
            ("query", |key| key.semantic_projection.push('x')),
            ("unknown cursor", |key| {
                key.cursor = Some("foreign".to_owned());
            }),
            ("empty cursor", |key| key.cursor = Some(String::new())),
            ("absent cursor", |key| key.cursor = None),
            ("policy", |key| key.policy_revision += 1),
            ("extension revision", |key| key.extension_revision += 1),
            ("representation", |key| {
                key.representation_policy_revision += 1;
            }),
            ("limits", |key| key.limits_policy_revision += 1),
            ("partition", |key| {
                key.partition = CachePartitionKey::new("credential-b");
            }),
            ("result set", |key| {
                key.result_set = FinalCacheResultSet::Resources;
            }),
        ];
        for (dimension, mutate) in variations {
            let mut cache = FinalResultCache::default();
            let first = key("credential-a", None);
            let generation = cache.begin_fetch(first.result_set());
            let original = tools_result(60_000, "private", Some(r#""nextCursor":"page-2""#));
            let original_bytes = original.encode().unwrap();
            assert_eq!(
                cache.insert_if_current(first.clone(), generation, original),
                FinalCacheInsert::Stored
            );
            let mut rejected = key("credential-a", Some("page-2"));
            mutate(&mut rejected);
            let before_stats = cache.stats();
            let before_bytes = cache.retained_bytes;
            assert!(
                cache.capture_cursor_origin(&rejected).is_none(),
                "a rejected {dimension} variation is not a stale-baseline signal"
            );
            assert_eq!(cache.stats(), before_stats, "{dimension}");
            assert_eq!(cache.retained_bytes, before_bytes, "{dimension}");
            assert_eq!(
                cache.begin_fetch(first.result_set()),
                generation,
                "{dimension}"
            );
            assert_eq!(
                cache.entries[&first].result.encode().unwrap(),
                original_bytes,
                "a rejected {dimension} variation preserves the exact cached page"
            );
        }
    }

    #[test]
    fn rejected_issued_cursors_retire_the_current_baseline_including_empty_tokens() {
        for cursor in ["page-2", ""] {
            let mut cache = FinalResultCache::default();
            let first = key("credential-a", None);
            let generation = cache.begin_fetch(first.result_set());
            let extra = format!(r#""nextCursor":{}"#, serde_json::to_string(cursor).unwrap());
            let original = tools_result(60_000, "private", Some(&extra));
            assert_eq!(
                cache.insert_if_current(first.clone(), generation, original),
                FinalCacheInsert::Stored
            );
            let rejected = key("credential-a", Some(cursor));
            let origin = cache
                .capture_cursor_origin(&rejected)
                .expect("a retained page issued this exact query's cursor");
            assert!(cache.invalidate_rejected_cursor(origin));
            assert_ne!(cache.begin_fetch(first.result_set()), generation);
            assert_eq!(cache.stats().invalidations, 1);
            assert_eq!(cache.retained_bytes, 0);
            assert!(cache.entries.is_empty());
        }
    }

    #[test]
    fn rejected_cursor_from_an_obsolete_fetch_cannot_retire_newer_pages() {
        let mut cache = FinalResultCache::default();
        let first = key("credential-a", None);
        let obsolete = cache.begin_fetch(first.result_set());
        let original = tools_result(60_000, "private", Some(r#""nextCursor":"page-2""#));
        assert_eq!(
            cache.insert_if_current(first.clone(), obsolete, original.clone()),
            FinalCacheInsert::Stored
        );
        let rejected = key("credential-a", Some("page-2"));
        let origin = cache
            .capture_cursor_origin(&rejected)
            .expect("the original request captures its cursor provenance");
        cache.invalidate_result_set(first.result_set());
        let current = cache.begin_fetch(first.result_set());
        let original_bytes = original.encode().unwrap();
        assert_eq!(
            cache.insert_if_current(first.clone(), current, original),
            FinalCacheInsert::Stored
        );
        let before_stats = cache.stats();
        let before_bytes = cache.retained_bytes;
        assert!(!cache.invalidate_rejected_cursor(origin));
        assert_eq!(cache.stats(), before_stats);
        assert_eq!(cache.retained_bytes, before_bytes);
        assert_eq!(cache.begin_fetch(first.result_set()), current);
        assert_eq!(
            cache.entries[&first].result.encode().unwrap(),
            original_bytes
        );
    }

    #[test]
    fn cursor_provenance_survives_predecessor_eviction_and_stale_page_removal() {
        let mut cache = FinalResultCache::new(2);
        let first = key("credential-a", None);
        let second = key("credential-a", Some("page-2"));
        let third = key("credential-a", Some("page-3"));
        let generation = cache.begin_fetch(first.result_set());
        let receipt = Instant::now();
        for (page_key, ttl, next_cursor, elapsed) in [
            (first.clone(), 60_000, Some(r#""nextCursor":"page-2""#), 0),
            (second.clone(), 1, Some(r#""nextCursor":"page-3""#), 1),
            (third.clone(), 60_000, None, 2),
        ] {
            assert_eq!(
                cache.insert_if_current_at(
                    page_key,
                    generation,
                    tools_result(ttl, "private", next_cursor),
                    receipt + Duration::from_millis(elapsed),
                ),
                FinalCacheInsert::Stored
            );
        }
        assert!(!cache.entries.contains_key(&first));
        assert!(cache.entries.contains_key(&second));
        assert!(cache.entries.contains_key(&third));
        assert_eq!(cache.stats().evictions, 1);
        let origin = cache
            .capture_cursor_origin(&second)
            .expect("the successful continuation proves its cursor after predecessor eviction");
        assert!(matches!(
            cache.lookup_at(&second, receipt + Duration::from_millis(10)),
            FinalCacheLookup::Miss(FinalCacheMiss::Stale)
        ));
        assert!(!cache.entries.contains_key(&second));
        assert!(
            cache.capture_cursor_origin(&second).is_none(),
            "a scan performed only after lookup would have lost the request's provenance"
        );
        assert!(cache.entries.contains_key(&third));
        assert!(cache.invalidate_rejected_cursor(origin));
        assert!(cache.entries.is_empty());
        assert_eq!(cache.retained_bytes, 0);
        assert_eq!(cache.stats().invalidations, 1);
        assert_ne!(cache.begin_fetch(first.result_set()), generation);
    }

    #[test]
    fn final_catalog_hints_enter_the_cache_as_typed_cacheable_results() {
        let catalog = tools_result(73, "public", None);
        assert_eq!(
            final_cache_hints(&catalog),
            Some((CacheTtl::milliseconds(73), CacheScope::Public)),
            "a final catalog ttlMs/cacheScope pair becomes one typed cache hint"
        );
        let mut cache = FinalResultCache::default();
        let key = key("credential-a", None);
        let generation = cache.begin_fetch(key.result_set());
        assert_eq!(
            cache.insert_if_current(key.clone(), generation, catalog),
            FinalCacheInsert::Stored,
            "the typed cache hint owns the retained final result"
        );
        assert!(matches!(cache.lookup(&key), FinalCacheLookup::Fresh(_)));

        let request = CoreRequest::Final(FinalCoreRequest::ResourcesRead(
            fastmcp_protocol::FinalReadResourceParams {
                meta: OpenMetadata::default(),
                uri: serde_json::from_str("\"file:///input-required.txt\"")
                    .expect("absolute URI fixture"),
                input_responses: None,
                request_state: None,
            },
        ));
        let input_required = request
            .decode_result(
                r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"ttlMs":73,"cacheScope":"public"}"#,
            )
            .expect("input-required fixture decodes with inert cache lookalikes");
        assert_eq!(
            final_cache_hints(&input_required),
            None,
            "changing only complete to input_required keeps cache lookalikes inert"
        );
    }

    fn notification(method: &str, params: Option<serde_json::Value>) -> ServerNotification {
        ServerNotification::decode(&fastmcp_protocol::JsonRpcRequest::notification(
            method, params,
        ))
        .expect("the cache fixture is an admitted final server notification")
    }

    #[test]
    fn ttl_is_per_page_and_never_returns_stale_as_fresh() {
        let mut cache = FinalResultCache::default();
        let key = key("credential-a", Some("opaque-page-2"));
        let receipt = Instant::now();
        let generation = cache.begin_fetch(key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                key.clone(),
                generation,
                tools_result(20, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            cache.lookup_at(&key, receipt + Duration::from_millis(19)),
            FinalCacheLookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup_at(&key, receipt + Duration::from_millis(20)),
            FinalCacheLookup::Miss(FinalCacheMiss::Stale)
        ));
        assert_eq!(cache.stats().stale, 1);
    }

    #[test]
    fn cache_hits_age_every_cacheable_result_without_changing_peer_data() {
        let fixtures = [
            (
                "server/discover",
                FinalCacheResultSet::ServerDiscovery,
                r#""supportedVersions":["2026-07-28"],"capabilities":{}"#,
            ),
            (
                "tools/list",
                FinalCacheResultSet::Tools,
                r#""tools":[],"nextCursor":"page-2""#,
            ),
            (
                "resources/list",
                FinalCacheResultSet::Resources,
                r#""resources":[],"nextCursor":"page-2""#,
            ),
            (
                "resources/templates/list",
                FinalCacheResultSet::ResourceTemplates,
                r#""resourceTemplates":[],"nextCursor":"page-2""#,
            ),
            (
                "resources/read",
                FinalCacheResultSet::Resource("file:///aged.txt".to_owned()),
                r#""contents":[]"#,
            ),
            (
                "prompts/list",
                FinalCacheResultSet::Prompts,
                r#""prompts":[],"nextCursor":"page-2""#,
            ),
        ];
        for scope in ["private", "public"] {
            for (method, result_set, payload) in &fixtures {
                let mut params = serde_json::json!({
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                });
                if *method == "resources/read" {
                    params["uri"] = serde_json::json!("file:///aged.txt");
                }
                let request = CoreRequest::decode(
                    fastmcp_protocol::protocol_policy::ProtocolEra::Modern2026,
                    method,
                    Some(&params),
                )
                .unwrap();
                let result = request
                    .decode_result(&format!(
                        r#"{{"resultType":"complete",{payload},"ttlMs":100,"cacheScope":"{scope}","x-retained":{{"later":1.20e+4,"earlier":-0,"huge":9007199254740993123456789}},"_meta":{{"com.example/cache-test":{{"second":0e0,"first":1.20e+4}}}}}}"#
                    ))
                    .unwrap();
                let original = result.encode().unwrap();
                let mut cache_key = key("credential-a", None);
                cache_key.method = (*method).to_owned();
                cache_key.result_set = result_set.clone();
                let mut cache = FinalResultCache::default();
                let receipt = Instant::now();
                let generation = cache.begin_fetch(result_set);
                assert_eq!(
                    cache.insert_if_current_at(cache_key.clone(), generation, result, receipt),
                    FinalCacheInsert::Stored
                );

                // Out-of-order test instants also prove hits do not overwrite
                // the retained source or compound age across later lookups.
                for (at, remaining_ms) in [
                    (receipt, 100),
                    (receipt + Duration::from_millis(75), 25),
                    (receipt + Duration::from_millis(10), 90),
                    (receipt - Duration::from_millis(1), 100),
                    (receipt + Duration::from_micros(99_500), 0),
                ] {
                    let FinalCachePageLookup::Fresh(page) = cache.lookup_page_at(&cache_key, at)
                    else {
                        panic!("{method} must stay usable until its original expiry");
                    };
                    assert_eq!(page.generation, generation);
                    assert_eq!(
                        page.scope,
                        if scope == "public" {
                            CacheScope::Public
                        } else {
                            CacheScope::Private
                        }
                    );
                    assert_eq!(
                        page.result.encode().unwrap(),
                        original.replace("\"ttlMs\":100", &format!("\"ttlMs\":{remaining_ms}")),
                        "{method}: only the selected typed lifetime may change"
                    );
                }
                assert_eq!(cache.entries[&cache_key].result.encode().unwrap(), original);
                assert!(matches!(
                    cache.lookup_at(&cache_key, receipt + Duration::from_millis(100)),
                    FinalCacheLookup::Miss(FinalCacheMiss::Stale)
                ));
            }
        }
    }

    #[test]
    fn forwarding_cache_hits_cannot_restart_cursor_page_freshness() {
        let cache_key = key("credential-a", Some("opaque-page-2"));
        let receipt = Instant::now();
        let mut upstream = FinalResultCache::default();
        let generation = upstream.begin_fetch(cache_key.result_set());
        assert_eq!(
            upstream.insert_if_current_at(
                cache_key.clone(),
                generation,
                tools_result(100, "private", Some(r#""nextCursor":"page-3""#)),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        let forwarded_at = receipt + Duration::from_millis(75);
        let FinalCacheLookup::Fresh(hit) = upstream.lookup_at(&cache_key, forwarded_at) else {
            panic!("the original page is still fresh at forwarding");
        };
        let mut downstream = FinalResultCache::default();
        let downstream_generation = downstream.begin_fetch(cache_key.result_set());
        assert_eq!(
            downstream.insert_if_current_at(
                cache_key.clone(),
                downstream_generation,
                hit,
                forwarded_at,
            ),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            downstream.lookup_at(&cache_key, receipt + Duration::from_millis(99)),
            FinalCacheLookup::Fresh(_)
        ));
        assert!(matches!(
            downstream.lookup_at(&cache_key, receipt + Duration::from_millis(100)),
            FinalCacheLookup::Miss(FinalCacheMiss::Stale)
        ));

        let submillisecond_at = receipt + Duration::from_micros(99_500);
        let FinalCacheLookup::Fresh(hit) = upstream.lookup_at(&cache_key, submillisecond_at) else {
            panic!("the local page still has a submillisecond of validity");
        };
        assert_eq!(
            downstream.insert_if_current_at(
                cache_key,
                downstream_generation,
                hit,
                submillisecond_at,
            ),
            FinalCacheInsert::ImmediatelyStale,
            "rounding must never extend downstream freshness"
        );
    }

    #[test]
    fn zero_ttl_and_input_required_never_create_fresh_entries() {
        let mut cache = FinalResultCache::default();
        let key = key("credential-a", None);
        let generation = cache.begin_fetch(key.result_set());
        assert_eq!(
            cache.insert_if_current(key.clone(), generation, tools_result(0, "private", None)),
            FinalCacheInsert::ImmediatelyStale
        );

        let request = CoreRequest::Final(FinalCoreRequest::ResourcesRead(
            fastmcp_protocol::FinalReadResourceParams {
                meta: OpenMetadata::default(),
                uri: serde_json::from_str("\"file:///input-required.txt\"")
                    .expect("absolute URI fixture"),
                input_responses: None,
                request_state: None,
            },
        ));
        let input_required = request
            .decode_result(
                r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"ttlMs":99,"cacheScope":"public"}"#,
            )
            .expect("inert cache-like extras remain a typed input-required result");
        let input_key = FinalCacheKey::new(
            "stdio",
            "2026-07-28",
            "{}",
            "{}",
            "resources/read",
            "{\"uri\":\"file:///input-required.txt\"}",
            None,
            1,
            1,
            0,
            0,
            CachePartitionKey::new("credential-a"),
            FinalCacheResultSet::Resource("file:///input-required.txt".to_owned()),
        );
        let generation = cache.begin_fetch(input_key.result_set());
        assert_eq!(
            cache.insert_if_current(input_key, generation, input_required),
            FinalCacheInsert::NotCacheable
        );
    }

    #[test]
    fn revalidation_with_zero_ttl_retires_the_previously_fresh_result() {
        // The two cases differ only in the new TTL. The old entry is still
        // fresh in both, so a miss cannot be explained by its natural expiry.
        for ttl in [0, 1] {
            let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
            let generation = cache.begin_fetch(cache_key.result_set());
            let result = tools_result(ttl, "private", Some(r#""x-retained":"replacement""#));
            let expected = result.encode().expect("replacement result encodes");
            let inserted =
                cache.insert_if_current_at(cache_key.clone(), generation, result, receipt);
            assert_eq!(cache.begin_fetch(cache_key.result_set()), generation);
            if ttl == 0 {
                assert_eq!(inserted, FinalCacheInsert::ImmediatelyStale);
                assert!(matches!(
                    cache.lookup_at(&cache_key, receipt),
                    FinalCacheLookup::Miss(FinalCacheMiss::Absent)
                ));
                assert_eq!(cache.retained_bytes, 0);
                assert_eq!(cache.stats().fills, 1);
            } else {
                assert_eq!(inserted, FinalCacheInsert::Stored);
                let FinalCacheLookup::Fresh(fresh) = cache.lookup_at(&cache_key, receipt) else {
                    panic!("positive-TTL replacement must remain usable");
                };
                assert_eq!(fresh.encode().expect("fresh result encodes"), expected);
                assert!(matches!(
                    cache.lookup_at(&cache_key, receipt + Duration::from_millis(1)),
                    FinalCacheLookup::Miss(FinalCacheMiss::Stale)
                ));
                assert_eq!(cache.stats().fills, 2);
            }
            assert_eq!(cache.stats().evictions, 0);
        }
    }

    #[test]
    fn zero_ttl_revalidation_preserves_other_partitions_pages_and_generations() {
        let mut cache = FinalResultCache::default();
        let receipt = Instant::now();
        let keys = [
            key("credential-a", None),
            key("credential-b", None),
            key("credential-a", Some("page-2")),
        ];
        let generation = cache.begin_fetch(keys[0].result_set());
        for cache_key in &keys {
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    generation,
                    tools_result(100, "private", None),
                    receipt,
                ),
                FinalCacheInsert::Stored
            );
        }
        let retained = cache.retained_bytes;
        let removed = cache.entries[&keys[0]].encoded_bytes;
        let stats = cache.stats();
        // Repeating the retirement must not subtract the same bytes twice.
        for _ in 0..2 {
            assert_eq!(
                cache.insert_if_current_at(
                    keys[0].clone(),
                    generation,
                    tools_result(0, "private", None),
                    receipt,
                ),
                FinalCacheInsert::ImmediatelyStale
            );
            assert_eq!(cache.retained_bytes, retained - removed);
            assert_eq!(cache.entries.len(), 2);
            assert_eq!(cache.stats(), stats);
            assert_eq!(cache.begin_fetch(keys[0].result_set()), generation);
        }
        assert!(matches!(
            cache.lookup_at(&keys[0], receipt),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
        for cache_key in &keys[1..] {
            assert!(matches!(
                cache.lookup_at(cache_key, receipt + Duration::from_millis(99)),
                FinalCacheLookup::Fresh(_)
            ));
            assert!(matches!(
                cache.lookup_at(cache_key, receipt + Duration::from_millis(100)),
                FinalCacheLookup::Miss(FinalCacheMiss::Stale)
            ));
        }
        assert_eq!(cache.retained_bytes, 0);
        // The exact key remains reusable without a cache-wide reset.
        assert_eq!(
            cache.insert_if_current_at(
                keys[0].clone(),
                generation,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
    }

    #[test]
    fn obsolete_or_disabled_zero_ttl_revalidation_cannot_remove_a_retained_result() {
        for disabled in [false, true] {
            let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
            let captured = cache.begin_fetch(cache_key.result_set());
            if disabled {
                cache.set_enabled(false);
            } else {
                cache.clear();
                let current = cache.begin_fetch(cache_key.result_set());
                assert_eq!(
                    cache.insert_if_current_at(
                        cache_key.clone(),
                        current,
                        tools_result(100, "private", None),
                        receipt,
                    ),
                    FinalCacheInsert::Stored
                );
            }
            let attempted_generation = if disabled {
                // A current generation still confers no fill/retirement right
                // while the cache is disabled.
                cache.begin_fetch(cache_key.result_set())
            } else {
                captured
            };
            let retained = cache.retained_bytes;
            let stats = cache.stats();
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    attempted_generation,
                    tools_result(0, "private", None),
                    receipt,
                ),
                FinalCacheInsert::InvalidatedDuringFetch
            );
            assert_eq!(cache.retained_bytes, retained);
            assert_eq!(cache.stats(), stats);
            cache.set_enabled(true);
            assert!(matches!(
                cache.lookup_at(&cache_key, receipt),
                FinalCacheLookup::Fresh(_)
            ));
        }
    }

    fn resource_revalidation_fixture() -> (FinalCacheKey, CoreResult, CoreResult) {
        let cache_key = FinalCacheKey::new(
            "stdio",
            "2026-07-28",
            "{}",
            "{}",
            "resources/read",
            "{\"uri\":\"info://server\"}",
            None,
            1,
            1,
            0,
            0,
            CachePartitionKey::new("credential-a"),
            FinalCacheResultSet::Resource("info://server".to_owned()),
        );
        let request = CoreRequest::Final(FinalCoreRequest::ResourcesRead(
            fastmcp_protocol::FinalReadResourceParams {
                meta: OpenMetadata::default(),
                uri: serde_json::from_str("\"info://server\"").expect("absolute URI fixture"),
                input_responses: None,
                request_state: None,
            },
        ));
        let complete = request
            .decode_result(
                r#"{"resultType":"complete","contents":[],"ttlMs":100,"cacheScope":"private"}"#,
            )
            .expect("complete resource result is admitted");
        let input_required = request
            .decode_result(
                r#"{"resultType":"input_required","inputRequests":{"roots":{"method":"roots/list"}},"ttlMs":100,"cacheScope":"private"}"#,
            )
            .expect("input-required result retains inert cache lookalikes");
        (cache_key, complete, input_required)
    }

    #[test]
    fn mismatched_cache_result_or_key_cannot_replace_retire_or_evict() {
        use fastmcp_protocol::{LegacyCoreResult, ListToolsResult};

        let mut cache = FinalResultCache::new(1);
        let receipt = Instant::now();
        let tools = key("credential-a", None);
        let generation = cache.begin_fetch(tools.result_set());
        let original = tools_result(100, "private", Some(r#""retained":1.200e+03"#));
        let expected = original.encode().unwrap();
        assert_eq!(
            cache.insert_if_current_at(tools.clone(), generation, original, receipt),
            FinalCacheInsert::Stored
        );
        let retained = cache.retained_bytes;
        let stats = cache.stats();
        let (resource, complete, input_required) = resource_revalidation_fixture();
        let mut wrong_method = resource.clone();
        wrong_method.method.clone_from(&tools.method);
        let mut wrong_set = resource.clone();
        wrong_set.result_set = FinalCacheResultSet::Tools;
        let legacy = CoreResult::Legacy(LegacyCoreResult::ToolsList(ListToolsResult {
            tools: vec![],
            next_cursor: None,
        }));

        // A full one-slot cache catches evictions even if the mismatched key
        // differs from the retained key. Use a current token in every case.
        let later = receipt + Duration::from_millis(20);
        for (candidate, result) in [
            (tools.clone(), complete.clone()),
            (tools.clone(), input_required.clone()),
            (tools.clone(), legacy),
            (wrong_method, complete.clone()),
            (wrong_set, complete.clone()),
        ] {
            let current = cache.begin_fetch(candidate.result_set());
            assert_eq!(
                cache.insert_if_current_at(candidate.clone(), current, result, later),
                FinalCacheInsert::NotCacheable
            );
            assert_eq!(cache.begin_fetch(candidate.result_set()), current);
            assert_eq!(cache.begin_fetch(tools.result_set()), generation);
            assert_eq!(cache.stats(), stats);
            assert_eq!(cache.retained_bytes, retained);
            assert_eq!(cache.entries.len(), 1);
            let entry = &cache.entries[&tools];
            assert_eq!(entry.result.encode().unwrap(), expected);
            assert_eq!(entry.expires_at, receipt + Duration::from_millis(100));
        }

        let expected = complete.encode().unwrap();
        let current = cache.begin_fetch(resource.result_set());
        assert_eq!(
            cache.insert_if_current_at(resource.clone(), current, complete, receipt),
            FinalCacheInsert::Stored
        );
        assert_eq!(cache.stats().evictions, 1);
        let stats = cache.stats();
        let retained = cache.retained_bytes;
        let zero = tools_result(0, "private", None);
        assert_eq!(
            cache.insert_if_current_at(resource.clone(), current, zero, later),
            FinalCacheInsert::NotCacheable
        );
        assert_eq!(cache.stats(), stats);
        assert_eq!(cache.retained_bytes, retained);
        assert_eq!(cache.begin_fetch(resource.result_set()), current);
        let entry = &cache.entries[&resource];
        assert_eq!(entry.result.encode().unwrap(), expected);
        assert_eq!(entry.expires_at, receipt + Duration::from_millis(100));
        assert!(matches!(
            cache.lookup_at(&resource, later),
            FinalCacheLookup::Fresh(_)
        ));
        assert_eq!(
            cache.insert_if_current_at(resource.clone(), current, input_required, later),
            FinalCacheInsert::NotCacheable
        );
        assert!(matches!(
            cache.lookup_at(&resource, later),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
    }

    #[test]
    fn input_required_revalidation_retires_complete_content_and_allows_later_refill() {
        let (cache_key, complete, input_required) = resource_revalidation_fixture();
        let mut cache = FinalResultCache::default();
        let receipt = Instant::now();
        let generation = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), generation, complete.clone(), receipt),
            FinalCacheInsert::Stored
        );
        let stats = cache.stats();
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), generation, input_required, receipt),
            FinalCacheInsert::NotCacheable
        );
        assert_eq!(cache.stats(), stats);
        assert_eq!(cache.retained_bytes, 0);
        assert_eq!(cache.begin_fetch(cache_key.result_set()), generation);
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), generation, complete, receipt),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt),
            FinalCacheLookup::Fresh(_)
        ));
    }

    #[test]
    fn obsolete_input_required_revalidation_cannot_remove_newer_complete_content() {
        let (cache_key, complete, input_required) = resource_revalidation_fixture();
        let mut cache = FinalResultCache::default();
        let receipt = Instant::now();
        let obsolete = cache.begin_fetch(cache_key.result_set());
        cache.invalidate_result_set(cache_key.result_set());
        let current = cache.begin_fetch(cache_key.result_set());
        let expected = complete.encode().expect("complete result encodes");
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), current, complete, receipt),
            FinalCacheInsert::Stored
        );
        let retained = cache.retained_bytes;
        let stats = cache.stats();
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), obsolete, input_required, receipt),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        assert_eq!(cache.retained_bytes, retained);
        assert_eq!(cache.stats(), stats);
        let FinalCacheLookup::Fresh(fresh) = cache.lookup_at(&cache_key, receipt) else {
            panic!("an obsolete response cannot retire a current result");
        };
        assert_eq!(fresh.encode().expect("fresh result encodes"), expected);
    }

    #[test]
    fn huge_and_fractional_peer_ttls_leave_existing_entry_unchanged() {
        let mut cache = FinalResultCache::default();
        let key = key("credential-a", None);
        let receipt = Instant::now();
        let generation = cache.begin_fetch(key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                key.clone(),
                generation,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        let before = cache.stats();
        let retained_before = cache.retained_bytes;

        let huge = tools_result_with_ttl("18446744073709551616", "private", None);
        assert_eq!(
            final_cache_hints(&huge)
                .expect("complete result retains cache hints")
                .0
                .as_str(),
            "18446744073709551616",
            "the peer TTL remains lossless until runtime expiry conversion"
        );
        assert_eq!(
            cache.insert_if_current_at(key.clone(), generation, huge, receipt),
            FinalCacheInsert::ExpiryOutOfRange
        );
        assert_eq!(cache.stats(), before);
        assert!(cache.entries.contains_key(&key));
        assert_eq!(cache.retained_bytes, retained_before);

        let fractional = tools_list_request().decode_result(
            r#"{"resultType":"complete","tools":[],"ttlMs":18446744073709551616.5,"cacheScope":"private"}"#,
        );
        assert!(
            fractional.is_err(),
            "changing only ttlMs to a fraction is rejected"
        );
        assert_eq!(cache.stats(), before);
        assert!(cache.entries.contains_key(&key));
        assert_eq!(cache.retained_bytes, retained_before);
    }

    #[test]
    fn public_peer_hint_stays_in_the_local_credential_partition() {
        let mut cache = FinalResultCache::default();
        let private_key = key("credential-a", None);
        let generation = cache.begin_fetch(private_key.result_set());
        assert_eq!(
            cache.insert_if_current(
                private_key.clone(),
                generation,
                tools_result(100, "public", None),
            ),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            cache.lookup(&private_key),
            FinalCacheLookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup(&key("credential-b", None)),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
    }

    #[test]
    fn policy_revisions_partition_the_complete_result_identity() {
        let mut cache = FinalResultCache::default();
        let baseline = key_with_revisions("credential-a", None, 1, 1, 1, 1);
        let generation = cache.begin_fetch(baseline.result_set());
        assert_eq!(
            cache.insert_if_current(
                baseline.clone(),
                generation,
                tools_result(100, "private", None),
            ),
            FinalCacheInsert::Stored
        );

        for revisions in [(2, 1, 1, 1), (1, 2, 1, 1), (1, 1, 2, 1), (1, 1, 1, 2)] {
            assert!(matches!(
                cache.lookup(&key_with_revisions(
                    "credential-a",
                    None,
                    revisions.0,
                    revisions.1,
                    revisions.2,
                    revisions.3,
                )),
                FinalCacheLookup::Miss(FinalCacheMiss::Absent)
            ));
        }
    }

    #[test]
    fn notifications_advance_generation_before_late_fetch_can_fill() {
        let mut cache = FinalResultCache::default();
        let key = key("credential-a", None);
        let generation = cache.begin_fetch(key.result_set());
        cache.invalidate_notification(&notification("notifications/tools/list_changed", None));
        assert_eq!(
            cache.insert_if_current(key.clone(), generation, tools_result(100, "private", None)),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        assert!(matches!(
            cache.lookup(&key),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
    }

    #[test]
    fn resource_update_invalidates_only_the_exact_resource_and_replays_unknown_members() {
        let mut cache = FinalResultCache::default();
        let resource_key = FinalCacheKey::new(
            "stdio",
            "2026-07-28",
            "{}",
            "{}",
            "resources/read",
            "{\"uri\":\"file:///changed.txt\"}",
            None,
            1,
            1,
            0,
            0,
            CachePartitionKey::new("credential-a"),
            FinalCacheResultSet::Resource("file:///changed.txt".to_owned()),
        );
        let request = CoreRequest::Final(FinalCoreRequest::ResourcesRead(
            fastmcp_protocol::FinalReadResourceParams {
                meta: OpenMetadata::default(),
                uri: serde_json::from_str("\"file:///changed.txt\"").expect("absolute URI fixture"),
                input_responses: None,
                request_state: None,
            },
        ));
        let result = request
            .decode_result(
                r#"{"resultType":"complete","contents":[],"ttlMs":100,"cacheScope":"private","x-retained":9007199254740993123456789}"#,
            )
            .expect("complete resource result with an unknown number is admitted");
        let expected = result.encode().expect("complete result re-encodes");
        let generation = cache.begin_fetch(resource_key.result_set());
        let receipt = Instant::now();
        let (other_resource, other_result, _) = resource_revalidation_fixture();
        let other_generation = cache.begin_fetch(other_resource.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                other_resource.clone(),
                other_generation,
                other_result.clone(),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        let other_bytes = cache.retained_bytes;
        assert_eq!(
            cache.insert_if_current_at(resource_key.clone(), generation, result.clone(), receipt),
            FinalCacheInsert::Stored
        );
        let FinalCacheLookup::Fresh(replayed) = cache.lookup_at(&resource_key, receipt) else {
            panic!("fresh cached resource result expected");
        };
        assert_eq!(
            replayed.encode().expect("cached result re-encodes"),
            expected
        );

        cache.invalidate_notification(&notification(
            "notifications/resources/updated",
            Some(serde_json::json!({"uri": "file:///changed.txt"})),
        ));
        assert!(matches!(
            cache.lookup_at(&resource_key, receipt),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
        assert_eq!(cache.retained_bytes, other_bytes);
        assert!(matches!(
            cache.lookup_at(&other_resource, receipt + Duration::from_millis(99)),
            FinalCacheLookup::Fresh(_)
        ));
        // Both reads started before the update. Neither may replace content in
        // the new shared revision, even though the unrelated committed hit survives.
        for (key, old, response) in [
            (resource_key, generation, result),
            (other_resource.clone(), other_generation, other_result),
        ] {
            assert_eq!(
                cache.insert_if_current_at(key, old, response, receipt),
                FinalCacheInsert::InvalidatedDuringFetch
            );
        }
        assert!(matches!(
            cache.lookup_at(&other_resource, receipt + Duration::from_millis(100)),
            FinalCacheLookup::Miss(FinalCacheMiss::Stale)
        ));
        assert_eq!(cache.retained_bytes, 0);
    }

    #[test]
    fn resources_list_changed_invalidates_cached_resource_reads() {
        let mut cache = FinalResultCache::default();
        let resource_key = FinalCacheKey::new(
            "stdio",
            "2026-07-28",
            "{}",
            "{}",
            "resources/read",
            "{\"uri\":\"info://server\"}",
            None,
            1,
            1,
            0,
            0,
            CachePartitionKey::new("credential-a"),
            FinalCacheResultSet::Resource("info://server".to_owned()),
        );
        let request = CoreRequest::Final(FinalCoreRequest::ResourcesRead(
            fastmcp_protocol::FinalReadResourceParams {
                meta: OpenMetadata::default(),
                uri: serde_json::from_str("\"info://server\"").expect("absolute URI fixture"),
                input_responses: None,
                request_state: None,
            },
        ));
        let result = request
            .decode_result(
                r#"{"resultType":"complete","contents":[],"ttlMs":100,"cacheScope":"private"}"#,
            )
            .expect("complete resource result is admitted");
        let generation = cache.begin_fetch(resource_key.result_set());
        assert_eq!(
            cache.insert_if_current(resource_key.clone(), generation, result),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            cache.lookup(&resource_key),
            FinalCacheLookup::Fresh(_)
        ));

        cache.invalidate_notification(&notification("notifications/resources/list_changed", None));
        assert!(matches!(
            cache.lookup(&resource_key),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
    }

    #[test]
    fn resource_update_generations_are_fixed_cardinality() {
        let mut cache = FinalResultCache::default();
        for index in 0..1_024 {
            cache.invalidate_notification(&notification(
                "notifications/resources/updated",
                Some(serde_json::json!({"uri": format!("file:///changed-{index}.txt")})),
            ));
        }

        assert_eq!(
            cache.generations.len(),
            1,
            "distinct resource URIs share one bounded resource generation"
        );
    }

    #[test]
    fn byte_budget_rejects_oversized_complete_result_without_eviction_loop() {
        let mut cache = FinalResultCache::with_limits(2, 96);
        let key = key("credential-a", None);
        let generation = cache.begin_fetch(key.result_set());
        let result = tools_result(
            100,
            "private",
            Some(r#""padding":"this exceeds the byte budget""#),
        );

        assert_eq!(
            cache.insert_if_current(key.clone(), generation, result),
            FinalCacheInsert::Oversized
        );
        assert!(matches!(
            cache.lookup(&key),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.retained_bytes, 0);
    }

    #[test]
    fn clear_fences_fetches_even_when_no_entries_were_retained() {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        let sets = [
            FinalCacheResultSet::ServerDiscovery,
            FinalCacheResultSet::Tools,
            FinalCacheResultSet::Resources,
            FinalCacheResultSet::ResourceTemplates,
            FinalCacheResultSet::Prompts,
            FinalCacheResultSet::Resource("file:///pending.txt".to_owned()),
        ];
        let before: Vec<_> = sets.iter().map(|set| cache.begin_fetch(set)).collect();
        let stats = cache.stats();
        cache.clear();
        for (set, captured) in sets.iter().zip(before) {
            assert_ne!(cache.begin_fetch(set), captured);
        }
        let old = FinalCacheGeneration {
            epoch: 0,
            revision: 0,
            result_set: FinalCacheGenerationSet::Tools,
        };
        assert_eq!(
            cache.insert_if_current(cache_key.clone(), old, tools_result(100, "private", None)),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        assert_eq!(cache.stats(), stats);
        assert_eq!(cache.retained_bytes, 0);
        assert!(cache.entries.is_empty());
        let current = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current(
                cache_key.clone(),
                current,
                tools_result(100, "private", None)
            ),
            FinalCacheInsert::Stored
        );
        assert!(matches!(
            cache.lookup(&cache_key),
            FinalCacheLookup::Fresh(_)
        ));
    }

    #[test]
    fn disable_and_reenable_fence_both_prior_and_disabled_fetches() {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        let receipt = Instant::now();
        let before_disable = cache.begin_fetch(cache_key.result_set());
        let original = tools_result(100, "private", Some(r#""x-retained":"original""#));
        let expected = original.encode().expect("original result encodes");
        assert_eq!(
            cache.insert_if_current_at(cache_key.clone(), before_disable, original, receipt),
            FinalCacheInsert::Stored
        );
        let retained_before = cache.retained_bytes;
        let stats_before = cache.stats();
        cache.set_enabled(false);
        assert_eq!(cache.retained_bytes, retained_before);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.stats(), stats_before);
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt),
            FinalCacheLookup::Miss(FinalCacheMiss::Disabled)
        ));
        let while_disabled = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                cache_key.clone(),
                while_disabled,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        cache.set_enabled(true);
        for captured in [before_disable, while_disabled] {
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    captured,
                    tools_result(100, "private", Some(r#""x-retained":"late""#)),
                    receipt,
                ),
                FinalCacheInsert::InvalidatedDuringFetch
            );
        }
        assert_eq!(cache.retained_bytes, retained_before);
        let FinalCacheLookup::Fresh(retained) = cache.lookup_at(&cache_key, receipt) else {
            panic!("re-enabling must make the original entry available");
        };
        assert_eq!(
            retained.encode().expect("retained result encodes"),
            expected
        );
        assert_eq!(
            cache.stats().fills,
            1,
            "late fills did not mutate the cache"
        );

        let current = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                cache_key.clone(),
                current,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        cache.set_enabled(true);
        assert_eq!(cache.begin_fetch(cache_key.result_set()), current);
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt),
            FinalCacheLookup::Fresh(_)
        ));
    }

    // These checks use explicit receipt/lookup instants rather than sleeps, so
    // scheduler load cannot consume the short TTLs in the fixtures.
    fn retained_cache_toggle_fixture() -> (FinalResultCache, FinalCacheKey, Instant) {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        let receipt = Instant::now();
        let generation = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                cache_key.clone(),
                generation,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        (cache, cache_key, receipt)
    }

    #[test]
    fn cache_toggle_preserves_original_ttl_and_byte_accounting() {
        let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
        let retained = cache.retained_bytes;
        let stats = cache.stats();
        for _ in 0..3 {
            cache.set_enabled(false);
            cache.set_enabled(true);
            assert_eq!(cache.retained_bytes, retained);
            assert_eq!(cache.stats(), stats);
            let entry = cache.entries.get(&cache_key).expect("retained entry");
            assert_eq!(entry.receipt, receipt);
            assert_eq!(entry.expires_at, receipt + Duration::from_millis(100));
        }
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt + Duration::from_millis(99)),
            FinalCacheLookup::Fresh(_)
        ));
        // Change only the lookup instant to the original expiration boundary.
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt + Duration::from_millis(100)),
            FinalCacheLookup::Miss(FinalCacheMiss::Stale)
        ));
        assert_eq!(cache.retained_bytes, 0);
        assert!(cache.entries.is_empty());
        assert_eq!(cache.stats().stale, 1);
        assert_eq!(cache.stats().fills, 1);
    }

    #[test]
    fn cache_toggle_does_not_restore_notification_invalidated_content() {
        // Both cases take the same disable/enable path. Only the presence of
        // a catalog invalidation while disabled differs.
        for invalidate in [false, true] {
            let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
            cache.set_enabled(false);
            let disabled_generation = cache.begin_fetch(cache_key.result_set());
            if invalidate {
                cache.invalidate_notification(&notification(
                    "notifications/tools/list_changed",
                    None,
                ));
            }
            cache.set_enabled(true);
            let lookup = cache.lookup_at(&cache_key, receipt);
            if invalidate {
                assert!(matches!(
                    lookup,
                    FinalCacheLookup::Miss(FinalCacheMiss::Absent)
                ));
                assert_eq!(cache.retained_bytes, 0);
            } else {
                assert!(matches!(lookup, FinalCacheLookup::Fresh(_)));
                assert!(cache.retained_bytes > 0);
            }
            assert_eq!(cache.stats().invalidations, u64::from(invalidate));
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    disabled_generation,
                    tools_result(100, "private", None),
                    receipt,
                ),
                FinalCacheInsert::InvalidatedDuringFetch
            );
            let current = cache.begin_fetch(cache_key.result_set());
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key,
                    current,
                    tools_result(100, "private", None),
                    receipt,
                ),
                FinalCacheInsert::Stored
            );
        }
    }

    #[test]
    fn cache_toggle_returns_current_page_epoch_without_resetting_revision() {
        let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
        cache.invalidate_result_set(cache_key.result_set());
        let revision_one = cache.begin_fetch(cache_key.result_set());
        assert_eq!(revision_one.revision, 1);
        assert_eq!(
            cache.insert_if_current_at(
                cache_key.clone(),
                revision_one,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
        let FinalCachePageLookup::Fresh(before) = cache.lookup_page_at(&cache_key, receipt) else {
            panic!("first page is fresh");
        };
        cache.set_enabled(false);
        let disabled = cache.begin_fetch(cache_key.result_set());
        cache.set_enabled(false);
        assert_eq!(cache.begin_fetch(cache_key.result_set()), disabled);
        cache.set_enabled(true);
        let FinalCachePageLookup::Fresh(after) = cache.lookup_page_at(&cache_key, receipt) else {
            panic!("retained page is fresh after re-enabling");
        };
        let current = cache.begin_fetch(cache_key.result_set());
        assert_eq!(after.generation, current);
        assert_ne!(after.generation, before.generation);
        assert_eq!(after.generation.revision, before.generation.revision);
        assert_eq!(after.generation.result_set, before.generation.result_set);
        assert_eq!(after.scope, before.scope);
        assert_eq!(
            after.result.encode().expect("retained page encodes"),
            before.result.encode().expect("original page encodes")
        );
        // Old pagination snapshots must not become current fill authority.
        assert_eq!(
            cache.insert_if_current_at(
                cache_key.clone(),
                before.generation,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        cache.set_enabled(true);
        assert_eq!(cache.begin_fetch(cache_key.result_set()), current);
    }

    #[test]
    fn cache_toggle_preserves_credential_cursor_and_policy_partitions() {
        for scope in ["private", "public"] {
            let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
            let generation = cache.begin_fetch(cache_key.result_set());
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    generation,
                    tools_result(100, scope, None),
                    receipt,
                ),
                FinalCacheInsert::Stored
            );
            cache.set_enabled(false);
            cache.set_enabled(true);
            for different_key in [
                key("credential-b", None),
                key("credential-a", Some("")),
                key_with_revisions("credential-a", None, 2, 1, 1, 1),
            ] {
                assert!(matches!(
                    cache.lookup_at(&different_key, receipt),
                    FinalCacheLookup::Miss(FinalCacheMiss::Absent)
                ));
            }
            assert!(matches!(
                cache.lookup_at(&cache_key, receipt),
                FinalCacheLookup::Fresh(_)
            ));
        }
    }

    #[test]
    fn cache_clear_while_disabled_removes_content_and_fences_every_old_fetch() {
        let (mut cache, cache_key, receipt) = retained_cache_toggle_fixture();
        let before_disable = cache.begin_fetch(cache_key.result_set());
        cache.set_enabled(false);
        let before_clear = cache.begin_fetch(cache_key.result_set());
        cache.clear();
        assert!(!cache.is_enabled());
        let after_clear = cache.begin_fetch(cache_key.result_set());
        cache.set_enabled(true);
        assert!(cache.is_enabled());
        assert!(cache.entries.is_empty());
        assert_eq!(cache.retained_bytes, 0);
        for captured in [before_disable, before_clear, after_clear] {
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    captured,
                    tools_result(100, "private", None),
                    receipt,
                ),
                FinalCacheInsert::InvalidatedDuringFetch
            );
        }
        assert!(matches!(
            cache.lookup_at(&cache_key, receipt),
            FinalCacheLookup::Miss(FinalCacheMiss::Absent)
        ));
        let current = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current_at(
                cache_key,
                current,
                tools_result(100, "private", None),
                receipt,
            ),
            FinalCacheInsert::Stored
        );
    }

    #[test]
    fn cache_toggle_exhaustion_clears_entries_and_cannot_reuse_tokens() {
        for initial_epoch in [u64::MAX - 1, u64::MAX] {
            let mut cache = FinalResultCache::default();
            cache.epoch = initial_epoch;
            let cache_key = key("credential-a", None);
            let receipt = Instant::now();
            let old = cache.begin_fetch(cache_key.result_set());
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    old,
                    tools_result(100, "private", None),
                    receipt,
                ),
                FinalCacheInsert::Stored
            );
            cache.set_enabled(false);
            if initial_epoch == u64::MAX - 1 {
                assert!(!cache.epoch_exhausted);
                assert!(cache.entries.contains_key(&cache_key));
            }
            let disabled = cache.begin_fetch(cache_key.result_set());
            cache.set_enabled(true);
            assert!(cache.epoch_exhausted);
            assert!(!cache.is_enabled());
            assert!(cache.entries.is_empty());
            assert_eq!(cache.retained_bytes, 0);
            for captured in [old, disabled] {
                assert_eq!(
                    cache.insert_if_current_at(
                        cache_key.clone(),
                        captured,
                        tools_result(100, "private", None),
                        receipt,
                    ),
                    FinalCacheInsert::InvalidatedDuringFetch
                );
            }
            for enabled in [false, true, true] {
                cache.set_enabled(enabled);
                assert!(!cache.is_enabled());
                assert_eq!(cache.epoch, u64::MAX);
            }
        }
    }

    #[test]
    fn cache_toggle_keeps_capacity_and_original_eviction_order() {
        let mut cache = FinalResultCache::new(2);
        let receipt = Instant::now();
        let keys = [
            key("credential-a", None),
            key("credential-a", Some("page-2")),
            key("credential-a", Some("page-3")),
        ];
        for (cache_key, offset_ms) in keys.iter().take(2).zip(0u64..2) {
            let generation = cache.begin_fetch(cache_key.result_set());
            assert_eq!(
                cache.insert_if_current_at(
                    cache_key.clone(),
                    generation,
                    tools_result(100, "private", None),
                    receipt + Duration::from_millis(offset_ms),
                ),
                FinalCacheInsert::Stored
            );
        }
        let retained = cache.retained_bytes;
        cache.set_enabled(false);
        cache.set_enabled(true);
        assert_eq!(cache.retained_bytes, retained);
        let generation = cache.begin_fetch(keys[2].result_set());
        assert_eq!(
            cache.insert_if_current_at(
                keys[2].clone(),
                generation,
                tools_result(100, "private", None),
                receipt + Duration::from_millis(2),
            ),
            FinalCacheInsert::Stored
        );
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.stats().fills, 3);
        assert_eq!(cache.stats().evictions, 1);
        assert!(!cache.entries.contains_key(&keys[0]));
        assert!(cache.entries.contains_key(&keys[1]));
        assert!(cache.entries.contains_key(&keys[2]));
        let retained_after = cache.retained_bytes;
        cache.recount_retained_bytes();
        assert_eq!(cache.retained_bytes, retained_after);
        assert!(cache.retained_bytes <= cache.max_bytes);
    }

    #[test]
    fn generation_token_cannot_be_reused_for_another_result_set() {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        let wrong_set = cache.begin_fetch(&FinalCacheResultSet::Prompts);
        assert_eq!(
            cache.insert_if_current(
                cache_key.clone(),
                wrong_set,
                tools_result(100, "private", None),
            ),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        assert!(cache.entries.is_empty());
        assert_eq!(cache.retained_bytes, 0);
        let right_set = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current(cache_key, right_set, tools_result(100, "private", None)),
            FinalCacheInsert::Stored
        );
    }

    #[test]
    fn saturated_result_set_revision_rotates_epoch_without_accepting_old_fills() {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        cache
            .generations
            .insert(FinalCacheGenerationSet::Tools, u64::MAX);
        let old = cache.begin_fetch(cache_key.result_set());
        cache.invalidate_result_set(cache_key.result_set());
        assert!(cache.is_enabled());
        assert_eq!(
            cache.insert_if_current(cache_key.clone(), old, tools_result(100, "private", None)),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        let current = cache.begin_fetch(cache_key.result_set());
        assert_ne!(old, current);
        assert_eq!(
            cache.insert_if_current(cache_key, current, tools_result(100, "private", None)),
            FinalCacheInsert::Stored
        );
        assert_eq!(cache.stats().invalidations, 1);
    }

    #[test]
    fn exhausted_lifecycle_epoch_cannot_be_reenabled_or_reuse_tokens() {
        let mut cache = FinalResultCache::default();
        let cache_key = key("credential-a", None);
        cache.epoch = u64::MAX;
        let old = cache.begin_fetch(cache_key.result_set());
        assert_eq!(
            cache.insert_if_current(cache_key.clone(), old, tools_result(100, "private", None)),
            FinalCacheInsert::Stored
        );
        cache.clear();
        cache.set_enabled(true);
        assert!(!cache.is_enabled());
        assert_eq!(cache.retained_bytes, 0);
        assert!(cache.entries.is_empty());
        assert_eq!(
            cache.insert_if_current(cache_key.clone(), old, tools_result(100, "private", None)),
            FinalCacheInsert::InvalidatedDuringFetch
        );
        assert!(matches!(
            cache.lookup(&cache_key),
            FinalCacheLookup::Miss(FinalCacheMiss::Disabled)
        ));
    }
}
