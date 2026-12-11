//! JWKS fetching and in-memory caching
//!
//! [`JwksClient`] fetches JSON Web Key Sets from a JWT verification strategy's JWKS URI,
//! caches them per strategy, and re-fetches when a token references a `kid` that
//! is not in the current cache.
//!
//! # Cache TTL
//! The TTL is taken from the `Cache-Control: max-age=N` response header, and is never shorter
//! than [`REFETCH_COOLDOWN`] nor longer than [`MAX_TTL`] (24 h), so a key the provider withdraws
//! stops being trusted within a day. When the header is absent, a default of **86 400 seconds
//! (24 h)** is used.
//!
//! A `kid` missing from fresh keys causes at most one re-fetch per [`REFETCH_COOLDOWN`] for
//! each cache entry, and a failed fetch is not tried again within it, so neither tokens naming
//! made-up `kid` values nor a key server that fails can make every request fetch from it. At most
//! one fetch runs for each cache entry, as a task of its own apart from the lookups waiting for
//! it, so a caller that goes away neither abandons the fetch nor escapes the cooldown, and leaves
//! nothing queued: the fetch completes and records its outcome, and the lookups waiting for it, or
//! arriving after it, are answered from that. After a
//! failed fetch the cached keys stay usable until a full cooldown past the later of the failure
//! and their expiry, even once expired, once per cache entry.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::jwt_bearer::errors::{JwtBearerError, JwtBearerResult};
use crate::observability::loggable;

/// The largest JWKS response the gateway reads.
const MAX_JWKS_BYTES: usize = 256 * 1024;

/// The exact URLs a JWKS fetch may reach although the Configured policy refuses them:
/// the BDD egress allow-list under `AG_TEST_MODE`, plus, in unit tests, the
/// loopback servers [`super::test_utils::start_jwks_server`] started. `None` in
/// production.
fn jwks_egress_allowlist() -> Option<String> {
    let allowlist = crate::egress::bdd_egress_allowlist();
    #[cfg(test)]
    {
        let fixtures = super::test_utils::jwks_fixture_origins();
        if !fixtures.is_empty() {
            return Some(
                allowlist
                    .into_iter()
                    .chain(fixtures)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
    }
    allowlist
}

/// Vet `jwks_uri` with the Configured egress policy when a strategy is saved
/// ([`crate::egress::configured_refuses`]): it must be an http(s) URL resolving
/// to neither cloud metadata, loopback nor an unspecified address; private
/// networks are allowed. A refusal is [`JwtBearerError::JwksUriBlocked`]. A host
/// that does not resolve, or not in time, passes, since every fetch vets it again.
pub(crate) async fn vet_jwks_uri(jwks_uri: &str) -> JwtBearerResult<()> {
    if crate::egress::configured_refuses(jwks_uri, jwks_egress_allowlist().as_deref()).await {
        return Err(JwtBearerError::JwksUriBlocked);
    }
    Ok(())
}

/// Build a per-fetch client for a JWKS URI, vetted with the Configured policy
/// ([`crate::egress::vet_configured`]), pinned to the addresses the host resolved to so it
/// cannot rebind between validation and connect, with redirects refused and
/// proxies ignored, since a proxy would resolve the host again. Built per
/// fetch because JWKS fetches are transient and cached.
async fn pinned_jwks_client(jwks_uri: &str) -> JwtBearerResult<reqwest::Client> {
    let raw = jwks_uri.to_string();
    let allowlist = jwks_egress_allowlist();
    let pinned = tokio::task::spawn_blocking(move || {
        crate::egress::pinned_configured_direct_client(
            &raw,
            Duration::from_secs(crate::http_client::SHORT_TIMEOUT_SECS),
            allowlist.as_deref(),
        )
    })
    .await
    .map_err(|e| JwtBearerError::JwksFetchFailed(format!("jwks_uri resolve task failed: {e}")))?;
    pinned
        .map(|(client, _target)| client)
        .map_err(egress_refusal)
}

fn egress_refusal(error: crate::egress::EgressError) -> JwtBearerError {
    warn!(error = %error, "JWKS URI refused by egress policy or not resolvable");
    match error {
        crate::egress::EgressError::Blocked(_) | crate::egress::EgressError::Parse(_) => JwtBearerError::JwksUriBlocked,
        other => JwtBearerError::JwksFetchFailed(other.to_string()),
    }
}

/// Read a JWKS answer of at most [`MAX_JWKS_BYTES`] and parse it.
async fn read_jwks(response: reqwest::Response) -> JwtBearerResult<JwksResponse> {
    let limits = crate::proxy::upstream_body::UpstreamBodyLimits::new(
        MAX_JWKS_BYTES,
        None,
        crate::http_client::SHORT_TIMEOUT_SECS,
    );
    let body = crate::proxy::upstream_body::read_bounded(response, limits)
        .await
        .map_err(|e| JwtBearerError::JwksFetchFailed(e.to_string()))?;
    serde_json::from_slice(&body).map_err(|e| JwtBearerError::JwksFetchFailed(format!("Failed to parse JWKS: {}", e)))
}

/// Default JWKS cache TTL when no `Cache-Control: max-age` header is present.
const DEFAULT_TTL_SECS: u64 = 86_400;

/// The longest keys are cached, whatever `max-age` the key set is served with, so a signing key
/// the provider withdraws stops being trusted within a day without a restart.
const MAX_TTL: Duration = Duration::from_secs(86_400);

/// The shortest time between two fetches for one cache entry: keys are cached at least this
/// long, a failed fetch is answered again without a fetch until it has passed (the cached keys
/// stay usable until this long past the later of the failure and their expiry, once per entry),
/// and a `kid` that fresh keys lack
/// re-fetches at most once within it, so a rotated key is picked up within this long of its first
/// use.
pub const REFETCH_COOLDOWN: Duration = Duration::from_secs(60);

/// How long fetched keys are cached: the key set's `max-age`, or [`DEFAULT_TTL_SECS`] without
/// one, kept between [`REFETCH_COOLDOWN`] and [`MAX_TTL`].
fn cache_ttl(max_age: Option<u64>) -> Duration {
    Duration::from_secs(max_age.unwrap_or(DEFAULT_TTL_SECS)).clamp(REFETCH_COOLDOWN, MAX_TTL)
}

// ── JSON Web Key types ────────────────────────────────────────────────────────

/// A single JSON Web Key as returned by a JWKS endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Jwk {
    /// Key type, e.g. `"RSA"` or `"EC"`.
    pub kty: String,

    /// Key use, e.g. `"sig"`.
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,

    /// Key ID — used to match a token's `kid` header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,

    /// Algorithm, e.g. `"RS256"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,

    // RSA parameters
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,

    // EC parameters
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,

    /// `AKP` public key (RFC 9964), base64url.
    #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// Whether the JWK carries an `AKP` private key (`priv`); its value is never kept.
    #[serde(rename = "priv", default, deserialize_with = "member_present", skip_serializing)]
    pub carries_private_key: bool,
}

fn member_present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer).map(|_| true)
}

/// Response from a JWKS endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksResponse {
    pub keys: Vec<Jwk>,
}

// ── Cache entry ───────────────────────────────────────────────────────────────

struct CacheEntry {
    /// Map of `kid` → `Jwk`.  Keys without a `kid` are stored under `""`.
    keys: HashMap<String, Jwk>,
    fetched_at: Instant,
    ttl: Duration,
    /// When this entry was fetched because fresh keys lacked a `kid`.
    unknown_kid_refetch_at: Option<Instant>,
    /// Until when these keys are still used once expired, because a fetch failed while they had
    /// expired or were to expire within [`REFETCH_COOLDOWN`]: one cooldown past the later of the
    /// failure and their expiry. Set once, so expired keys are used for at most one
    /// [`REFETCH_COOLDOWN`].
    stale_until: Option<Instant>,
}

impl CacheEntry {
    fn is_expired(&self) -> bool {
        self.fetched_at.elapsed() > self.ttl
    }

    /// Whether these keys have expired or expire within `period` from now.
    fn expires_within(
        &self,
        period: Duration,
    ) -> bool {
        self.fetched_at
            .elapsed()
            .saturating_add(period)
            > self.ttl
    }

    fn is_usable(&self) -> bool {
        !self.is_expired()
            || self
                .stale_until
                .is_some_and(|until| Instant::now() < until)
    }

    fn refetched_for_unknown_kid_recently(&self) -> bool {
        self.unknown_kid_refetch_at
            .is_some_and(|at| at.elapsed() < REFETCH_COOLDOWN)
    }
}

/// A fetch that failed, answered again without a fetch until [`REFETCH_COOLDOWN`] has passed.
struct FailedFetch {
    at: Instant,
    error: JwtBearerError,
}

/// The fetch of a strategy's keys under way: which fetch it is, the `kid` it was started for and
/// its answer for that `kid`, which every lookup waiting for it shares.
#[derive(Clone)]
struct InFlightFetch {
    id: u64,
    kid: String,
    answer: Shared<BoxFuture<'static, JwtBearerResult<Jwk>>>,
}

type InFlightFetches = Arc<std::sync::Mutex<HashMap<String, InFlightFetch>>>;

/// Numbers every fetch, so a fetch's task removes its own registry entry and never a later one.
static NEXT_FETCH_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Removes a strategy's in-flight fetch once the task running it has run and ended, panicking
/// included. A task dropped before it ever ran, as at runtime shutdown, never builds this guard;
/// [`JwksClient::in_flight_fetch`] replaces such an entry once its answer is known.
struct EndsInFlight {
    in_flight: InFlightFetches,
    strategy_id: String,
    id: u64,
}

impl Drop for EndsInFlight {
    fn drop(&mut self) {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if in_flight
            .get(&self.strategy_id)
            .is_some_and(|fetch| fetch.id == self.id)
        {
            in_flight.remove(&self.strategy_id);
        }
    }
}

// ── JwksClient ────────────────────────────────────────────────────────────────

/// Thread-safe JWKS client with per-strategy caching.
#[derive(Clone)]
pub struct JwksClient {
    /// strategy_id → cache entry
    cache: Arc<RwLock<HashMap<String, CacheEntry>>>,
    /// strategy_id → its last fetch, when that failed
    failed_fetches: Arc<RwLock<HashMap<String, FailedFetch>>>,
    /// strategy_id → the one fetch of its keys under way
    in_flight: InFlightFetches,
}

impl Default for JwksClient {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksClient {
    /// Create a new client.
    ///
    /// No shared HTTP client is stored: JWKS network GETs build a per-fetch
    /// pinned client ([`pinned_jwks_client`]) so DNS is resolved and pinned
    /// once per fetch.
    pub fn new() -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            failed_fetches: Arc::new(RwLock::new(HashMap::new())),
            in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Fetch JWKS from `jwks_uri` without caching.
    ///
    /// Used by the `validate_jwks_uri` admin endpoint to probe whether a URI is
    /// reachable and returns a parseable JWKS.
    ///
    /// Returns the parsed [`JwksResponse`] on success, or a [`JwtBearerError::JwksFetchFailed`]
    /// on any HTTP or parse error.
    pub async fn fetch_jwks(
        &self,
        jwks_uri: &str,
    ) -> JwtBearerResult<JwksResponse> {
        let client = pinned_jwks_client(jwks_uri).await?;

        let response = client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| JwtBearerError::JwksFetchFailed(e.to_string()))?;

        if !response.status().is_success() {
            return Err(JwtBearerError::JwksFetchFailed(format!("JWKS endpoint returned HTTP {}", response.status())));
        }

        read_jwks(response).await
    }

    /// Evict the cached JWKS for `strategy_id`.
    /// Should be called when a strategy is updated or deleted.
    /// FIXME: should be used in production code
    #[allow(dead_code)]
    pub async fn evict(
        &self,
        strategy_id: &str,
    ) {
        let mut cache = self.cache.write().await;
        if cache
            .remove(strategy_id)
            .is_some()
        {
            debug!("Evicted JWKS cache for strategy {}", strategy_id);
        }
    }

    /// Retrieve the JWK for the given `kid` from `strategy_id`'s JWKS.
    ///
    /// 1. If the cache is present and fresh, look up `kid` there.
    /// 2. If missing or expired, or if `kid` is not found, re-fetch once. At most one fetch runs
    ///    for each `strategy_id`, in a task of its own ([`Self::in_flight_fetch`]) that completes
    ///    and records its outcome even when every lookup waiting for it is dropped; a lookup that
    ///    finds one under way waits for it, in its own future, then answers its `kid` from what it
    ///    recorded ([`Self::answer_after_fetch`]), or, when the keys it fetched lack that `kid`,
    ///    waits for one more fetch, its own unknown-`kid` re-fetch. A `kid` that fresh keys lack
    ///    re-fetches only when the entry was not itself re-fetched for an unknown `kid` within
    ///    [`REFETCH_COOLDOWN`]. A fetch that failed within it is not tried again: its error is
    ///    returned at once.
    /// 3. If `kid` is still absent after a re-fetch, return [`JwtBearerError::KeyNotFound`];
    ///    when the cooldown prevents the re-fetch, return
    ///    [`JwtBearerError::KeyNotFoundDuringCooldown`].
    pub async fn get_key(
        &self,
        strategy_id: &str,
        jwks_uri: &str,
        kid: &str,
    ) -> JwtBearerResult<Jwk> {
        if let Some(answer) = self
            .cached_answer(strategy_id, kid)
            .await
        {
            return answer;
        }
        for _ in 0..2 {
            let fetch = self.in_flight_fetch(strategy_id, jwks_uri, kid);
            let answer = fetch.answer.await;
            if fetch.kid == kid {
                return answer;
            }
            if let Some(answer) = self
                .answer_after_fetch(strategy_id, kid, answer)
                .await
            {
                return answer;
            }
        }
        Err(JwtBearerError::KeyNotFound(kid.to_string()))
    }

    // ── private ───────────────────────────────────────────────────────────────

    /// The fetch of `strategy_id`'s keys under way, or a new one started for `kid`. At most one
    /// runs for each strategy, in a task of its own that records its outcome ([`Self::refresh`])
    /// and leaves the registry when it has run and ended ([`EndsInFlight`]), so a lookup that
    /// stops waiting neither cuts it short nor leaves anything behind. An entry whose answer is
    /// already known, left by a task dropped before it ran, is replaced by a new fetch.
    fn in_flight_fetch(
        &self,
        strategy_id: &str,
        jwks_uri: &str,
        kid: &str,
    ) -> InFlightFetch {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(fetch) = in_flight
            .get(strategy_id)
            .filter(|fetch| fetch.answer.peek().is_none())
        {
            return fetch.clone();
        }
        let id = NEXT_FETCH_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let client = self.clone();
        let (strategy, uri, started_for) = (strategy_id.to_string(), jwks_uri.to_string(), kid.to_string());
        let task = tokio::spawn(async move {
            let _ends = EndsInFlight {
                in_flight: client.in_flight.clone(),
                strategy_id: strategy.clone(),
                id,
            };
            client
                .refresh(&strategy, &uri, &started_for)
                .await
        });
        let fetch = InFlightFetch {
            id,
            kid: kid.to_string(),
            answer: async move {
                task.await
                    .unwrap_or_else(|error| {
                        Err(JwtBearerError::JwksFetchFailed(format!("the JWKS fetch task failed: {error}")))
                    })
            }
            .boxed()
            .shared(),
        };
        in_flight.insert(strategy_id.to_string(), fetch.clone());
        fetch
    }

    /// The answer for `kid` once a fetch started for another `kid` has ended with `shared`, that
    /// fetch's answer for its own `kid`: from the cache, the cooldown included, from the failure
    /// the fetch recorded, or the fetch's own failure, such as a task that panicked. `None` when
    /// the keys it fetched lack `kid` and nothing stops `kid` from being fetched for.
    async fn answer_after_fetch(
        &self,
        strategy_id: &str,
        kid: &str,
        shared: JwtBearerResult<Jwk>,
    ) -> Option<JwtBearerResult<Jwk>> {
        if let Some(answer) = self
            .cached_answer(strategy_id, kid)
            .await
        {
            return Some(answer);
        }
        if let Some(failed) = self
            .failed_fetches
            .read()
            .await
            .get(strategy_id)
            .filter(|failed| failed.at.elapsed() < REFETCH_COOLDOWN)
        {
            return Some(Err(failed.error.clone()));
        }
        match shared {
            Err(JwtBearerError::KeyNotFound(_) | JwtBearerError::KeyNotFoundDuringCooldown(_)) | Ok(_) => None,
            Err(error) => Some(Err(error)),
        }
    }

    /// The fetch task's work: look in the cache and at the last failed fetch again, since an
    /// earlier fetch may have ended just before this one started, then fetch the keys and record
    /// the outcome, the cooldown included.
    async fn refresh(
        &self,
        strategy_id: &str,
        jwks_uri: &str,
        kid: &str,
    ) -> JwtBearerResult<Jwk> {
        if let Some(answer) = self
            .cached_answer(strategy_id, kid)
            .await
        {
            return answer;
        }

        if let Some(failed) = self
            .failed_fetches
            .read()
            .await
            .get(strategy_id)
            .filter(|failed| failed.at.elapsed() < REFETCH_COOLDOWN)
        {
            debug!("JWKS fetch for strategy {} failed recently, not tried again yet", strategy_id);
            return Err(failed.error.clone());
        }

        let unknown_kid_refetch = self
            .cache
            .read()
            .await
            .get(strategy_id)
            .is_some_and(|entry| !entry.is_expired());
        if unknown_kid_refetch {
            debug!(
                "kid {} not found in fresh cache for strategy {}, re-fetching",
                loggable::untrusted(kid),
                strategy_id
            );
        }
        let unknown_kid_refetch_at = unknown_kid_refetch.then(Instant::now);

        info!("Fetching JWKS for strategy {} from {}", strategy_id, jwks_uri);
        let mut entry = match self
            .fetch_and_build_entry(jwks_uri)
            .await
        {
            Ok(entry) => entry,
            Err(error) => {
                return self
                    .fetch_failed(strategy_id, kid, unknown_kid_refetch_at, error)
                    .await;
            }
        };
        self.failed_fetches
            .write()
            .await
            .remove(strategy_id);
        entry.unknown_kid_refetch_at = unknown_kid_refetch_at;

        let jwk = entry.keys.get(kid).cloned();

        {
            let mut cache = self.cache.write().await;
            cache.insert(strategy_id.to_string(), entry);
        }

        jwk.ok_or_else(|| JwtBearerError::KeyNotFound(kid.to_string()))
    }

    /// Record that the fetch for `strategy_id` failed with `error`: it is answered again without a
    /// fetch for [`REFETCH_COOLDOWN`], an unknown-`kid` re-fetch starts the entry's cooldown at
    /// `unknown_kid_refetch_at`, and keys that have expired or expire within the cooldown stay
    /// usable until one cooldown past the later of now and their expiry. Returns the cached key
    /// for `kid` while it is usable, `error` otherwise.
    async fn fetch_failed(
        &self,
        strategy_id: &str,
        kid: &str,
        unknown_kid_refetch_at: Option<Instant>,
        error: JwtBearerError,
    ) -> JwtBearerResult<Jwk> {
        let now = Instant::now();
        self.failed_fetches
            .write()
            .await
            .insert(strategy_id.to_string(), FailedFetch { at: now, error: error.clone() });
        let mut cache = self.cache.write().await;
        let Some(entry) = cache.get_mut(strategy_id) else {
            return Err(error);
        };
        if unknown_kid_refetch_at.is_some() {
            entry.unknown_kid_refetch_at = unknown_kid_refetch_at;
        }
        if entry.expires_within(REFETCH_COOLDOWN) {
            let expires_at = entry.fetched_at + entry.ttl;
            entry
                .stale_until
                .get_or_insert_with(|| {
                    warn!(
                        "JWKS fetch for strategy {} failed; its cached keys are used until {:?} past their expiry, \
                         or past now if they have expired",
                        strategy_id, REFETCH_COOLDOWN
                    );
                    now.max(expires_at) + REFETCH_COOLDOWN
                });
        }
        match entry.keys.get(kid) {
            Some(jwk) if entry.is_usable() => Ok(jwk.clone()),
            _ => Err(error),
        }
    }

    /// What the cache answers for `kid` without a fetch: the key, or
    /// [`JwtBearerError::KeyNotFoundDuringCooldown`] for a `kid` that usable keys lack while
    /// the entry was re-fetched for an unknown `kid` within [`REFETCH_COOLDOWN`]. `None` when a
    /// fetch is needed.
    async fn cached_answer(
        &self,
        strategy_id: &str,
        kid: &str,
    ) -> Option<JwtBearerResult<Jwk>> {
        let cache = self.cache.read().await;
        let entry = cache.get(strategy_id)?;
        if !entry.is_usable() {
            debug!("JWKS cache expired for strategy {}, re-fetching", strategy_id);
            return None;
        }
        if let Some(jwk) = entry.keys.get(kid) {
            debug!("JWKS cache hit for strategy {} kid {}", strategy_id, kid);
            return Some(Ok(jwk.clone()));
        }
        if entry.refetched_for_unknown_kid_recently() {
            debug!(
                "kid {} not found for strategy {}; re-fetched recently, not again",
                loggable::untrusted(kid),
                strategy_id
            );
            return Some(Err(JwtBearerError::KeyNotFoundDuringCooldown(kid.to_string())));
        }
        None
    }

    async fn fetch_and_build_entry(
        &self,
        jwks_uri: &str,
    ) -> JwtBearerResult<CacheEntry> {
        // Vetted on every fetch: a stored strategy may predate the save check, and DNS answers change.
        let client = pinned_jwks_client(jwks_uri).await?;

        let response = client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| JwtBearerError::JwksFetchFailed(e.to_string()))?;

        let ttl = cache_ttl(parse_max_age(response.headers()));

        if !response.status().is_success() {
            return Err(JwtBearerError::JwksFetchFailed(format!("JWKS endpoint returned HTTP {}", response.status())));
        }

        let jwks = read_jwks(response).await?;

        let mut keys: HashMap<String, Jwk> = HashMap::new();
        for key in jwks.keys {
            let id = key
                .kid
                .clone()
                .unwrap_or_default();
            keys.insert(id, key);
        }

        debug!("Fetched {} key(s) from JWKS, TTL={:?}", keys.len(), ttl);

        Ok(CacheEntry {
            keys,
            fetched_at: Instant::now(),
            ttl,
            unknown_kid_refetch_at: None,
            stale_until: None,
        })
    }
}

/// Parse `Cache-Control: max-age=N` from response headers.
/// Returns `None` if the header is absent or unparseable.
fn parse_max_age(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let value = headers
        .get(reqwest::header::CACHE_CONTROL)?
        .to_str()
        .ok()?;

    for directive in value.split(',') {
        let directive = directive.trim();
        if let Some(rest) = directive.strip_prefix("max-age=") {
            return rest
                .trim()
                .parse::<u64>()
                .ok();
        }
    }
    None
}

/// Look up a key by `kid` in a static (inline) JWKS slice.
///
/// Used by the validator when the strategy's `JwksSource` is `Static { jwks }`.
/// No HTTP request is made and no caching is performed — the keys are already
/// present in the strategy configuration.
///
/// # Errors
/// Returns [`JwtBearerError::KeyNotFound`] when no key with a matching `kid` exists.
pub fn get_static_key(
    jwks: &[Jwk],
    kid: &str,
) -> JwtBearerResult<Jwk> {
    jwks.iter()
        .find(|k| k.kid.as_deref() == Some(kid))
        .cloned()
        .ok_or_else(|| JwtBearerError::KeyNotFound(kid.to_string()))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{CACHE_CONTROL, HeaderMap, HeaderValue};

    // ── parse_max_age ─────────────────────────────────────────────────────────

    #[test]
    fn test_parse_max_age_present() {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
        assert_eq!(parse_max_age(&headers), Some(3600));
    }

    #[test]
    fn test_parse_max_age_only_value() {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=7200"));
        assert_eq!(parse_max_age(&headers), Some(7200));
    }

    #[test]
    fn test_parse_max_age_absent() {
        let headers = HeaderMap::new();
        assert_eq!(parse_max_age(&headers), None);
    }

    #[test]
    fn test_parse_max_age_no_directive() {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, no-cache"));
        assert_eq!(parse_max_age(&headers), None);
    }

    // ── CacheEntry expiry ─────────────────────────────────────────────────────

    #[test]
    fn test_cache_entry_not_expired_when_fresh() {
        let entry = CacheEntry {
            keys: HashMap::new(),
            fetched_at: Instant::now(),
            ttl: Duration::from_secs(3600),
            unknown_kid_refetch_at: None,
            stale_until: None,
        };
        assert!(!entry.is_expired());
    }

    #[test]
    fn test_cache_entry_expired_with_zero_ttl() {
        let entry = CacheEntry {
            keys: HashMap::new(),
            fetched_at: Instant::now() - Duration::from_secs(1),
            ttl: Duration::from_secs(0),
            unknown_kid_refetch_at: None,
            stale_until: None,
        };
        assert!(entry.is_expired());
    }

    // ── JwksClient with mock HTTP ─────────────────────────────────────────────
    // These tests use axum to spin up an in-process HTTP server.

    use crate::jwt_bearer::test_utils::{rsa_jwks_body, start_jwks_server};

    // Dummy RSA n/e — only used to exercise caching logic, not signature verification.
    const DUMMY_N: &str = "sIwr7ZNXUF0";
    const DUMMY_E: &str = "AQAB";

    #[tokio::test]
    async fn test_get_key_cache_miss_fetches_from_server() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(3600)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        let jwk = client
            .get_key("provider-a", &jwks_uri, "key-1")
            .await
            .unwrap();
        assert_eq!(jwk.kid.as_deref(), Some("key-1"));
    }

    #[tokio::test]
    async fn test_get_key_cache_hit_does_not_change_ttl() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(3600)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        client
            .get_key("provider-b", &jwks_uri, "key-1")
            .await
            .unwrap();
        let ttl_after_first = {
            let cache = client.cache.read().await;
            cache
                .get("provider-b")
                .map(|e| e.ttl)
        };

        client
            .get_key("provider-b", &jwks_uri, "key-1")
            .await
            .unwrap();
        let ttl_after_second = {
            let cache = client.cache.read().await;
            cache
                .get("provider-b")
                .map(|e| e.ttl)
        };

        assert_eq!(ttl_after_first, ttl_after_second);
    }

    #[tokio::test]
    async fn test_get_key_unknown_kid_returns_error() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(3600)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        let result = client
            .get_key("provider-c", &jwks_uri, "missing-kid")
            .await;
        assert!(matches!(result, Err(JwtBearerError::KeyNotFound(_))));
    }

    /// A JWKS server whose answer can change, counting its fetches. Returns the JWKS URI, the
    /// body it serves, the fetch count and the server guard.
    async fn counting_jwks_server(
        body: &str
    ) -> (
        String,
        Arc<std::sync::Mutex<String>>,
        Arc<std::sync::atomic::AtomicUsize>,
        crate::jwt_bearer::test_utils::TestServer,
    ) {
        let served = Arc::new(std::sync::Mutex::new(body.to_string()));
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (answer, counter) = (served.clone(), fetches.clone());
        let app = axum::Router::new().route(
            "/.well-known/jwks.json",
            axum::routing::get(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = answer.lock().unwrap().clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "application/json")], body) }
            }),
        );
        let (base, server) = crate::jwt_bearer::test_utils::TestServer::serve(app).await;
        (format!("{base}/.well-known/jwks.json"), served, fetches, server)
    }

    fn fetched(fetches: &std::sync::atomic::AtomicUsize) -> usize {
        fetches.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn made_up_kids_refetch_at_most_once_per_cooldown_and_a_rotated_key_is_found() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-k", &jwks_uri, "key-1")
            .await
            .unwrap();

        *served.lock().unwrap() = rsa_jwks_body("key-2", DUMMY_N, DUMMY_E);
        let rotated = client
            .get_key("provider-k", &jwks_uri, "key-2")
            .await
            .unwrap();
        assert_eq!(rotated.kid.as_deref(), Some("key-2"));
        assert_eq!(fetched(&fetches), 2, "the first new kid re-fetches");

        for made_up in ["made-up-1", "made-up-2", "made-up-3"] {
            let result = client
                .get_key("provider-k", &jwks_uri, made_up)
                .await;
            assert!(matches!(result, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))), "{made_up}: {result:?}");
        }
        assert_eq!(fetched(&fetches), 2, "no re-fetch within the cooldown");
        assert!(
            client
                .get_key("provider-k", &jwks_uri, "key-2")
                .await
                .is_ok(),
            "a cached key is still found during the cooldown"
        );

        client
            .cache
            .write()
            .await
            .get_mut("provider-k")
            .unwrap()
            .unknown_kid_refetch_at = Some(Instant::now() - REFETCH_COOLDOWN);
        let after = client
            .get_key("provider-k", &jwks_uri, "made-up-4")
            .await;
        assert!(matches!(after, Err(JwtBearerError::KeyNotFound(_))), "{after:?}");
        assert_eq!(fetched(&fetches), 3, "after the cooldown one more re-fetch");
    }

    #[tokio::test]
    async fn the_cooldown_counts_from_the_last_unknown_kid_refetch_not_the_first_fetch() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-r", &jwks_uri, "key-1")
            .await
            .unwrap();
        *served.lock().unwrap() = rsa_jwks_body("key-2", DUMMY_N, DUMMY_E);

        let rotated = client
            .get_key("provider-r", &jwks_uri, "key-2")
            .await;

        assert!(rotated.is_ok(), "a key rotated right after the first fetch is found at once: {rotated:?}");
        assert_eq!(fetched(&fetches), 2);
    }

    #[tokio::test]
    async fn concurrent_made_up_kids_make_one_refetch_between_them() {
        let (jwks_uri, _served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-c2", &jwks_uri, "key-1")
            .await
            .unwrap();

        let lookups = (0..20).map(|index| {
            let client = client.clone();
            let jwks_uri = jwks_uri.clone();
            tokio::spawn(async move {
                client
                    .get_key("provider-c2", &jwks_uri, &format!("made-up-{index}"))
                    .await
            })
        });
        let answers: Vec<_> = futures::future::join_all(lookups)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();

        let refetched = answers
            .iter()
            .filter(|answer| matches!(answer, Err(JwtBearerError::KeyNotFound(_))))
            .count();
        let cooled = answers
            .iter()
            .filter(|answer| matches!(answer, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))))
            .count();
        assert_eq!((refetched, cooled), (1, 19), "the lookup that re-fetched, then the cooldown: {answers:?}");
        assert_eq!(fetched(&fetches), 2);
    }

    /// Looks `kid` up `count` times at once for `strategy_id`, and returns the answers.
    async fn concurrent_lookups(
        client: &JwksClient,
        strategy_id: &str,
        jwks_uri: &str,
        kid: &str,
        count: usize,
    ) -> Vec<JwtBearerResult<Jwk>> {
        let lookups = (0..count).map(|_| {
            let (client, strategy_id, jwks_uri, kid) =
                (client.clone(), strategy_id.to_string(), jwks_uri.to_string(), kid.to_string());
            tokio::spawn(async move {
                client
                    .get_key(&strategy_id, &jwks_uri, &kid)
                    .await
            })
        });
        futures::future::join_all(lookups)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect()
    }

    #[tokio::test]
    async fn concurrent_lookups_on_an_empty_cache_make_one_fetch_between_them() {
        let (jwks_uri, _served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();

        for found in concurrent_lookups(&client, "provider-empty", &jwks_uri, "key-1", 20).await {
            assert_eq!(found.unwrap().kid.as_deref(), Some("key-1"));
        }
        assert_eq!(fetched(&fetches), 1);
    }

    #[tokio::test]
    async fn concurrent_lookups_on_expired_keys_make_one_fetch_between_them() {
        let (jwks_uri, _served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-expired", &jwks_uri, "key-1")
            .await
            .unwrap();
        client
            .cache
            .write()
            .await
            .get_mut("provider-expired")
            .unwrap()
            .fetched_at = Instant::now() - Duration::from_secs(90_000);

        for found in concurrent_lookups(&client, "provider-expired", &jwks_uri, "key-1", 20).await {
            assert_eq!(found.unwrap().kid.as_deref(), Some("key-1"));
        }
        assert_eq!(fetched(&fetches), 2);
        assert!(
            !client
                .cache
                .read()
                .await
                .get("provider-expired")
                .unwrap()
                .is_expired()
        );
    }

    #[tokio::test]
    async fn concurrent_lookups_waiting_on_a_failed_fetch_get_its_error_without_fetching() {
        let (jwks_uri, _served, fetches, _server) = counting_jwks_server("not a key set").await;
        let client = JwksClient::new();

        for failed in concurrent_lookups(&client, "provider-failing", &jwks_uri, "key-1", 20).await {
            assert!(matches!(failed, Err(JwtBearerError::JwksFetchFailed(_))), "{failed:?}");
        }
        assert_eq!(fetched(&fetches), 1);
    }

    #[tokio::test]
    async fn a_failed_unknown_kid_refetch_still_starts_the_cooldown() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-x", &jwks_uri, "key-1")
            .await
            .unwrap();

        *served.lock().unwrap() = "not a key set".to_string();
        let failed = client
            .get_key("provider-x", &jwks_uri, "made-up-1")
            .await;
        assert!(matches!(failed, Err(JwtBearerError::JwksFetchFailed(_))), "{failed:?}");
        let cooled = client
            .get_key("provider-x", &jwks_uri, "made-up-2")
            .await;
        assert!(matches!(cooled, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))), "{cooled:?}");
        assert_eq!(fetched(&fetches), 2);
        assert!(
            client
                .get_key("provider-x", &jwks_uri, "key-1")
                .await
                .is_ok(),
            "the keys fetched before stay usable"
        );
    }

    #[tokio::test]
    async fn a_failed_fetch_is_answered_again_without_a_fetch_until_the_cooldown_ends() {
        let (jwks_uri, served, fetches, _server) = counting_jwks_server("not a key set").await;
        let client = JwksClient::new();

        for attempt in 0..3 {
            let failed = client
                .get_key("provider-down", &jwks_uri, "key-1")
                .await;
            assert!(matches!(failed, Err(JwtBearerError::JwksFetchFailed(_))), "{attempt}: {failed:?}");
        }
        assert_eq!(fetched(&fetches), 1, "the failure is answered again without a fetch");

        *served.lock().unwrap() = rsa_jwks_body("key-1", DUMMY_N, DUMMY_E);
        assert!(
            client
                .get_key("provider-other", &jwks_uri, "key-1")
                .await
                .is_ok(),
            "another cache entry fetches for itself"
        );
        client
            .failed_fetches
            .write()
            .await
            .get_mut("provider-down")
            .unwrap()
            .at = Instant::now() - REFETCH_COOLDOWN;
        let recovered = client
            .get_key("provider-down", &jwks_uri, "key-1")
            .await;
        assert!(recovered.is_ok(), "after the cooldown one more fetch: {recovered:?}");
        assert_eq!(fetched(&fetches), 3);
        assert!(
            !client
                .failed_fetches
                .read()
                .await
                .contains_key("provider-down"),
            "a fetch that succeeds clears the failure"
        );
    }

    #[tokio::test]
    async fn expired_keys_whose_refetch_failed_are_used_for_one_cooldown_without_another_fetch() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-ex", &jwks_uri, "key-1")
            .await
            .unwrap();
        let expire = |entry: &mut CacheEntry| entry.fetched_at = Instant::now() - Duration::from_secs(90_000);
        expire(
            client
                .cache
                .write()
                .await
                .get_mut("provider-ex")
                .unwrap(),
        );
        *served.lock().unwrap() = "not a key set".to_string();

        for attempt in 0..3 {
            let stale = client
                .get_key("provider-ex", &jwks_uri, "key-1")
                .await;
            assert_eq!(stale.unwrap().kid.as_deref(), Some("key-1"), "{attempt}");
        }
        let unknown = client
            .get_key("provider-ex", &jwks_uri, "key-2")
            .await;
        assert!(matches!(unknown, Err(JwtBearerError::JwksFetchFailed(_))), "{unknown:?}");
        assert_eq!(fetched(&fetches), 2, "one failed fetch, then the cooldown");

        let long_ago = Instant::now() - REFETCH_COOLDOWN;
        client
            .failed_fetches
            .write()
            .await
            .get_mut("provider-ex")
            .unwrap()
            .at = long_ago;
        client
            .cache
            .write()
            .await
            .get_mut("provider-ex")
            .unwrap()
            .stale_until = Some(long_ago);
        let refused = client
            .get_key("provider-ex", &jwks_uri, "key-1")
            .await;
        assert!(matches!(refused, Err(JwtBearerError::JwksFetchFailed(_))), "expired keys are used once: {refused:?}");
        assert_eq!(fetched(&fetches), 3);

        *served.lock().unwrap() = rsa_jwks_body("key-2", DUMMY_N, DUMMY_E);
        client
            .failed_fetches
            .write()
            .await
            .get_mut("provider-ex")
            .unwrap()
            .at = long_ago;
        assert!(
            client
                .get_key("provider-ex", &jwks_uri, "key-2")
                .await
                .is_ok()
        );
        expire(
            client
                .cache
                .write()
                .await
                .get_mut("provider-ex")
                .unwrap(),
        );
        *served.lock().unwrap() = "not a key set".to_string();
        assert!(
            client
                .get_key("provider-ex", &jwks_uri, "key-2")
                .await
                .is_ok(),
            "keys fetched anew get their own cooldown of use once expired"
        );
    }

    #[tokio::test]
    async fn keys_served_with_a_shorter_max_age_are_kept_for_the_cooldown() {
        for (max_age, kept) in [(0, REFETCH_COOLDOWN), (59, REFETCH_COOLDOWN), (61, Duration::from_secs(61))] {
            let (base, server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(max_age)).await;
            let jwks_uri = format!("{base}/.well-known/jwks.json");
            let client = JwksClient::new();
            client
                .get_key("provider-t", &jwks_uri, "key-1")
                .await
                .unwrap();
            assert_eq!(
                client
                    .cache
                    .read()
                    .await
                    .get("provider-t")
                    .unwrap()
                    .ttl,
                kept,
                "max-age={max_age}"
            );

            drop(server);
            let cached = client
                .get_key("provider-t", &jwks_uri, "key-1")
                .await;
            assert!(cached.is_ok(), "max-age={max_age}: answered from the cache, not fetched again: {cached:?}");
        }
    }

    #[test]
    fn the_cache_ttl_is_kept_between_the_cooldown_and_a_day() {
        let day = Duration::from_secs(86_400);
        for (max_age, ttl) in [
            (None, day),
            (Some(0), REFETCH_COOLDOWN),
            (Some(60), REFETCH_COOLDOWN),
            (Some(61), Duration::from_secs(61)),
            (Some(86_399), Duration::from_secs(86_399)),
            (Some(86_400), day),
            (Some(86_401), day),
            (Some(u64::MAX), day),
        ] {
            assert_eq!(cache_ttl(max_age), ttl, "max-age={max_age:?}");
        }
    }

    #[tokio::test]
    async fn keys_served_with_a_max_age_over_a_day_are_cached_for_a_day() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(31_536_000)).await;
        let client = JwksClient::new();

        client
            .get_key("provider-year", &format!("{base}/.well-known/jwks.json"), "key-1")
            .await
            .unwrap();

        assert_eq!(
            client
                .cache
                .read()
                .await
                .get("provider-year")
                .unwrap()
                .ttl,
            Duration::from_secs(86_400)
        );
    }

    /// A JWKS server that answers at once until told to hold its answers back. A held request
    /// notifies `arrived` as it comes in and is answered once `release` is notified. Returns the
    /// JWKS URI, the body it serves, the switch that holds answers back, `arrived`, `release`, the
    /// fetch count and the server guard.
    async fn holding_jwks_server(
        body: &str
    ) -> (
        String,
        Arc<std::sync::Mutex<String>>,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
        Arc<std::sync::atomic::AtomicUsize>,
        crate::jwt_bearer::test_utils::TestServer,
    ) {
        use std::sync::atomic::Ordering::SeqCst;

        let served = Arc::new(std::sync::Mutex::new(body.to_string()));
        let holding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = {
            let shared = (served.clone(), holding.clone(), arrived.clone(), release.clone(), fetches.clone());
            move || {
                let (served, holding, arrived, release, fetches) = shared.clone();
                async move {
                    fetches.fetch_add(1, SeqCst);
                    if holding.load(SeqCst) {
                        arrived.notify_one();
                        release.notified().await;
                    }
                    let body = served.lock().unwrap().clone();
                    ([(axum::http::header::CONTENT_TYPE, "application/json")], body)
                }
            }
        };
        let app = axum::Router::new().route("/.well-known/jwks.json", axum::routing::get(handler));
        let (base, server) = crate::jwt_bearer::test_utils::TestServer::serve(app).await;
        (format!("{base}/.well-known/jwks.json"), served, holding, arrived, release, fetches, server)
    }

    #[tokio::test]
    async fn a_lookup_dropped_while_its_fetch_runs_still_completes_the_fetch_and_starts_the_cooldown() {
        use std::sync::atomic::Ordering::SeqCst;

        let (jwks_uri, served, holding, arrived, release, fetches, _server) =
            holding_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-gone", &jwks_uri, "key-1")
            .await
            .unwrap();
        *served.lock().unwrap() = rsa_jwks_body("key-2", DUMMY_N, DUMMY_E);
        holding.store(true, SeqCst);

        let dropped = tokio::spawn({
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            async move {
                client
                    .get_key("provider-gone", &jwks_uri, "key-2")
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the re-fetch reaches the key server");
        dropped.abort();
        assert!(
            dropped
                .await
                .unwrap_err()
                .is_cancelled()
        );
        holding.store(false, SeqCst);
        release.notify_one();

        let rotated = client
            .get_key("provider-gone", &jwks_uri, "key-2")
            .await;
        let made_up = client
            .get_key("provider-gone", &jwks_uri, "made-up")
            .await;

        assert_eq!(
            rotated
                .unwrap()
                .kid
                .as_deref(),
            Some("key-2"),
            "the key published before the dropped lookup's fetch is found"
        );
        assert!(matches!(made_up, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))), "{made_up:?}");
        assert_eq!(fetches.load(SeqCst), 2, "the dropped lookup's fetch is the only re-fetch");
    }

    #[tokio::test]
    async fn lookups_dropped_during_a_slow_fetch_share_it_and_leave_no_task_behind() {
        use std::sync::atomic::Ordering::SeqCst;
        const LOOKUPS: usize = 50;

        let (jwks_uri, _served, holding, arrived, release, fetches, _server) =
            holding_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-slow", &jwks_uri, "key-1")
            .await
            .unwrap();
        holding.store(true, SeqCst);
        let tasks = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        let tasks_before_the_lookups = tasks();

        let lookups: Vec<_> = (0..LOOKUPS)
            .map(|index| {
                let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
                tokio::spawn(async move {
                    client
                        .get_key("provider-slow", &jwks_uri, &format!("made-up-{index}"))
                        .await
                })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the re-fetch reaches the key server");
        for _ in 0..LOOKUPS {
            tokio::task::yield_now().await;
        }
        let fetches_under_way = client
            .in_flight
            .lock()
            .unwrap()
            .len();
        for lookup in lookups {
            lookup.abort();
            assert!(
                lookup
                    .await
                    .unwrap_err()
                    .is_cancelled()
            );
        }
        let tasks_once_dropped = tasks();
        holding.store(false, SeqCst);
        release.notify_one();
        let late = client
            .get_key("provider-slow", &jwks_uri, "made-up-late")
            .await;

        assert_eq!(fetches_under_way, 1, "one fetch for every waiting lookup");
        assert!(
            tasks_once_dropped < tasks_before_the_lookups + LOOKUPS / 2,
            "only the fetch and its connections are left, not a task per dropped lookup: \
             {tasks_before_the_lookups} before the lookups, {tasks_once_dropped} once they were dropped"
        );
        assert!(matches!(late, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))), "{late:?}");
        assert_eq!(fetches.load(SeqCst), 2);
        assert!(
            client
                .in_flight
                .lock()
                .unwrap()
                .is_empty(),
            "the fetch leaves the registry when it ends"
        );
    }

    #[tokio::test]
    async fn an_unknown_kid_that_arrives_during_the_fetch_of_expired_keys_is_answered_from_what_it_fetched() {
        use std::sync::atomic::Ordering::SeqCst;

        let (jwks_uri, served, holding, arrived, release, fetches, _server) =
            holding_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-renewing", &jwks_uri, "key-1")
            .await
            .unwrap();
        client
            .cache
            .write()
            .await
            .get_mut("provider-renewing")
            .unwrap()
            .fetched_at = Instant::now() - Duration::from_secs(90_000);
        *served.lock().unwrap() = rsa_jwks_body("key-2", DUMMY_N, DUMMY_E);
        holding.store(true, SeqCst);

        let renewing = tokio::spawn({
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            async move {
                client
                    .get_key("provider-renewing", &jwks_uri, "key-1")
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the renewal reaches the key server");
        let unknown = tokio::spawn({
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            async move {
                client
                    .get_key("provider-renewing", &jwks_uri, "made-up")
                    .await
            }
        });
        let rotated = tokio::spawn({
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            async move {
                client
                    .get_key("provider-renewing", &jwks_uri, "key-2")
                    .await
            }
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        holding.store(false, SeqCst);
        release.notify_one();

        let renewed = renewing.await.unwrap();
        let unknown = unknown.await.unwrap();
        let rotated = rotated.await.unwrap();

        assert!(matches!(renewed, Err(JwtBearerError::KeyNotFound(_))), "key-1 was withdrawn: {renewed:?}");
        assert!(matches!(unknown, Err(JwtBearerError::KeyNotFound(_))), "{unknown:?}");
        assert_eq!(
            rotated
                .unwrap()
                .kid
                .as_deref(),
            Some("key-2")
        );
        assert_eq!(fetches.load(SeqCst), 3, "the renewal, then the unknown kid's own re-fetch");
        let again = client
            .get_key("provider-renewing", &jwks_uri, "made-up")
            .await;
        assert!(matches!(again, Err(JwtBearerError::KeyNotFoundDuringCooldown(_))), "{again:?}");
        assert_eq!(fetches.load(SeqCst), 3, "the unknown kid's re-fetch started the cooldown");
    }

    #[tokio::test]
    async fn lookups_waiting_on_a_failed_fetch_of_expired_keys_get_its_failure_or_their_stale_key() {
        use std::sync::atomic::Ordering::SeqCst;

        let (jwks_uri, served, holding, arrived, release, fetches, _server) =
            holding_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-failing", &jwks_uri, "key-1")
            .await
            .unwrap();
        expire_in(&client, "provider-failing", -1).await;
        *served.lock().unwrap() = "not a key set".to_string();
        holding.store(true, SeqCst);
        let lookup = |kid: &'static str| {
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            tokio::spawn(async move {
                client
                    .get_key("provider-failing", &jwks_uri, kid)
                    .await
            })
        };

        let starter = lookup("key-2");
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the renewal reaches the key server");
        let made_up = lookup("made-up");
        let known = lookup("key-1");
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        holding.store(false, SeqCst);
        release.notify_one();
        let (starter, made_up, known) = (starter.await.unwrap(), made_up.await.unwrap(), known.await.unwrap());

        assert!(matches!(starter, Err(JwtBearerError::JwksFetchFailed(_))), "{starter:?}");
        assert!(matches!(made_up, Err(JwtBearerError::JwksFetchFailed(_))), "{made_up:?}");
        assert_eq!(known.unwrap().kid.as_deref(), Some("key-1"), "the expired key is still used after the failure");
        assert_eq!(fetches.load(SeqCst), 2, "the failure is shared, not fetched again");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_lookups_on_several_threads_make_one_fetch_and_leave_the_registry_empty() {
        use std::sync::atomic::Ordering::SeqCst;
        const LOOKUPS: usize = 20;

        let (jwks_uri, _served, holding, arrived, release, fetches, _server) =
            holding_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-threads", &jwks_uri, "key-1")
            .await
            .unwrap();
        expire_in(&client, "provider-threads", -1).await;
        holding.store(true, SeqCst);

        let lookups: Vec<_> = (0..LOOKUPS)
            .map(|_| {
                let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
                tokio::spawn(async move {
                    client
                        .get_key("provider-threads", &jwks_uri, "key-1")
                        .await
                })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the renewal reaches the key server");
        holding.store(false, SeqCst);
        release.notify_one();

        for lookup in lookups {
            assert_eq!(
                lookup
                    .await
                    .unwrap()
                    .unwrap()
                    .kid
                    .as_deref(),
                Some("key-1")
            );
        }
        assert_eq!(fetches.load(SeqCst), 2, "one renewal for every lookup");
        assert!(
            client
                .in_flight
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_registry_entry_whose_answer_is_known_is_replaced_by_a_new_fetch() {
        let (jwks_uri, _served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        let ended: Shared<BoxFuture<'static, JwtBearerResult<Jwk>>> =
            async { Err(JwtBearerError::JwksFetchFailed("the task was dropped".to_string())) }
                .boxed()
                .shared();
        let _ = ended.clone().await;
        client
            .in_flight
            .lock()
            .unwrap()
            .insert(
                "provider-left".to_string(),
                InFlightFetch {
                    id: u64::MAX,
                    kid: "key-1".to_string(),
                    answer: ended,
                },
            );

        let found = client
            .get_key("provider-left", &jwks_uri, "key-1")
            .await;

        assert_eq!(found.unwrap().kid.as_deref(), Some("key-1"), "a new fetch, not the left entry's answer");
        assert_eq!(fetched(&fetches), 1);
        assert!(
            client
                .in_flight
                .lock()
                .unwrap()
                .get("provider-left")
                .is_none_or(|fetch| fetch.id != u64::MAX)
        );
    }

    /// Makes `strategy_id`'s keys expire `in_secs` from now: negative for keys that have expired.
    async fn expire_in(
        client: &JwksClient,
        strategy_id: &str,
        in_secs: i64,
    ) {
        let mut cache = client.cache.write().await;
        let entry = cache
            .get_mut(strategy_id)
            .unwrap();
        entry.ttl = Duration::from_secs(3600);
        entry.fetched_at = Instant::now() - Duration::from_secs((3600 - in_secs) as u64);
    }

    /// Lets `secs` pass for `strategy_id`: every moment recorded for it moves that far back.
    async fn elapse(
        client: &JwksClient,
        strategy_id: &str,
        secs: u64,
    ) {
        let by = Duration::from_secs(secs);
        if let Some(entry) = client
            .cache
            .write()
            .await
            .get_mut(strategy_id)
        {
            entry.fetched_at -= by;
            entry.unknown_kid_refetch_at = entry
                .unknown_kid_refetch_at
                .map(|at| at - by);
            entry.stale_until = entry
                .stale_until
                .map(|until| until - by);
        }
        if let Some(failed) = client
            .failed_fetches
            .write()
            .await
            .get_mut(strategy_id)
        {
            failed.at -= by;
        }
    }

    #[tokio::test]
    async fn keys_whose_fetch_fails_before_they_expire_stay_usable_a_full_cooldown_past_their_expiry() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-soon", &jwks_uri, "key-1")
            .await
            .unwrap();
        expire_in(&client, "provider-soon", 50).await;
        *served.lock().unwrap() = "not a key set".to_string();
        let lookup = |kid: &'static str| {
            let (client, jwks_uri) = (client.clone(), jwks_uri.clone());
            async move {
                client
                    .get_key("provider-soon", &jwks_uri, kid)
                    .await
            }
        };

        let before_expiry = lookup("made-up-1").await;
        elapse(&client, "provider-soon", 60).await;
        let after_expiry = lookup("made-up-2").await;
        let kept_after_the_second_failure = lookup("key-1").await;
        elapse(&client, "provider-soon", 45).await;
        let kept_until_a_cooldown_past_expiry = lookup("key-1").await;
        elapse(&client, "provider-soon", 10).await;
        let refused = lookup("key-1").await;

        assert!(matches!(before_expiry, Err(JwtBearerError::JwksFetchFailed(_))), "{before_expiry:?}");
        assert!(matches!(after_expiry, Err(JwtBearerError::JwksFetchFailed(_))), "{after_expiry:?}");
        assert_eq!(
            kept_after_the_second_failure
                .unwrap()
                .kid
                .as_deref(),
            Some("key-1"),
            "10 s past expiry"
        );
        assert_eq!(
            kept_until_a_cooldown_past_expiry
                .unwrap()
                .kid
                .as_deref(),
            Some("key-1"),
            "55 s past expiry"
        );
        assert!(matches!(refused, Err(JwtBearerError::JwksFetchFailed(_))), "65 s past expiry: {refused:?}");
        assert_eq!(fetched(&fetches), 3, "a fetch 50 s before and one 10 s after the expiry, both failed");
    }

    #[tokio::test]
    async fn a_fetch_that_fails_long_before_the_keys_expire_leaves_them_their_own_cooldown_once_expired() {
        let (jwks_uri, served, fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-later", &jwks_uri, "key-1")
            .await
            .unwrap();
        expire_in(&client, "provider-later", 600).await;
        *served.lock().unwrap() = "not a key set".to_string();
        let early = client
            .get_key("provider-later", &jwks_uri, "made-up")
            .await;
        assert!(matches!(early, Err(JwtBearerError::JwksFetchFailed(_))), "{early:?}");
        assert!(
            client
                .cache
                .read()
                .await
                .get("provider-later")
                .unwrap()
                .stale_until
                .is_none(),
            "keys fresh beyond the cooldown keep their one cooldown of use for when they expire"
        );

        expire_in(&client, "provider-later", -1).await;
        client
            .failed_fetches
            .write()
            .await
            .get_mut("provider-later")
            .unwrap()
            .at = Instant::now() - REFETCH_COOLDOWN;
        let kept = client
            .get_key("provider-later", &jwks_uri, "key-1")
            .await;

        assert_eq!(kept.unwrap().kid.as_deref(), Some("key-1"), "the failure on expiry still gets its cooldown");
        assert_eq!(fetched(&fetches), 3);
    }

    #[tokio::test]
    async fn a_made_up_kid_is_logged_as_one_escaped_value() {
        let (jwks_uri, _served, _fetches, _server) =
            counting_jwks_server(&rsa_jwks_body("key-1", DUMMY_N, DUMMY_E)).await;
        let client = JwksClient::new();
        client
            .get_key("provider-l", &jwks_uri, "key-1")
            .await
            .unwrap();
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        for _ in 0..2 {
            let _ = client
                .get_key("provider-l", &jwks_uri, "made-up\nERROR forged line")
                .await;
        }

        let text = logs.text();
        assert_eq!(
            text.matches(r#""made-up\nERROR forged line""#)
                .count(),
            2,
            "{text}"
        );
        assert!(!text.contains("made-up\nERROR"), "{text}");
    }

    #[tokio::test]
    async fn test_max_age_header_respected() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(1800)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        client
            .get_key("provider-d", &jwks_uri, "key-1")
            .await
            .unwrap();

        let cache = client.cache.read().await;
        let entry = cache
            .get("provider-d")
            .unwrap();
        assert_eq!(entry.ttl, Duration::from_secs(1800));
    }

    #[tokio::test]
    async fn test_missing_max_age_defaults_to_24h() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), None).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        client
            .get_key("provider-e", &jwks_uri, "key-1")
            .await
            .unwrap();

        let cache = client.cache.read().await;
        let entry = cache
            .get("provider-e")
            .unwrap();
        assert_eq!(entry.ttl, Duration::from_secs(DEFAULT_TTL_SECS));
    }

    #[tokio::test]
    async fn test_expired_cache_triggers_refetch() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(3600)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        {
            let mut cache = client.cache.write().await;
            cache.insert(
                "provider-f".to_string(),
                CacheEntry {
                    keys: HashMap::new(),
                    fetched_at: Instant::now() - Duration::from_secs(90_000),
                    ttl: Duration::from_secs(3600),
                    unknown_kid_refetch_at: None,
                    stale_until: None,
                },
            );
        }

        let jwk = client
            .get_key("provider-f", &jwks_uri, "key-1")
            .await
            .unwrap();
        assert_eq!(jwk.kid.as_deref(), Some("key-1"));
    }

    #[tokio::test]
    async fn test_evict_removes_cache_entry() {
        let (base, _server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), Some(3600)).await;
        let jwks_uri = format!("{}/.well-known/jwks.json", base);
        let client = JwksClient::new();

        client
            .get_key("provider-g", &jwks_uri, "key-1")
            .await
            .unwrap();
        assert!(
            client
                .cache
                .read()
                .await
                .contains_key("provider-g")
        );

        client
            .evict("provider-g")
            .await;
        assert!(
            !client
                .cache
                .read()
                .await
                .contains_key("provider-g")
        );
    }

    // ── get_static_key ────────────────────────────────────────────────────────

    fn make_jwk(kid: &str) -> Jwk {
        Jwk {
            kty: "RSA".to_string(),
            key_use: Some("sig".to_string()),
            kid: Some(kid.to_string()),
            alg: Some("RS256".to_string()),
            n: Some("dummy-n".to_string()),
            e: Some("AQAB".to_string()),
            crv: None,
            x: None,
            y: None,
            public_key: None,
            carries_private_key: false,
        }
    }

    #[test]
    fn test_get_static_key_returns_correct_key() {
        let jwks = vec![make_jwk("key-a"), make_jwk("key-b"), make_jwk("key-c")];

        let result = get_static_key(&jwks, "key-b");

        assert!(result.is_ok(), "should find key-b in the static JWKS");
        assert_eq!(result.unwrap().kid.as_deref(), Some("key-b"));
    }

    #[test]
    fn test_get_static_key_missing_kid_returns_key_not_found() {
        let jwks = vec![make_jwk("key-a"), make_jwk("key-b")];

        let result = get_static_key(&jwks, "key-z");

        assert!(
            matches!(result, Err(JwtBearerError::KeyNotFound(ref kid)) if kid == "key-z"),
            "should return KeyNotFound for an unknown kid, got: {:?}",
            result
        );
    }

    // ── SSRF guard in fetch_and_build_entry / fetch_jwks ─────────────────────

    #[tokio::test]
    async fn fetch_jwks_rejects_aws_metadata_ip() {
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("http://169.254.169.254/latest/meta-data/jwks.json")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block AWS metadata IP, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fetch_jwks_rejects_ecs_metadata() {
        // The ECS task metadata address is refused as cloud metadata.
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("http://169.254.170.2/v2/credentials/jwks.json")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block cloud metadata IP, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fetch_jwks_rejects_gcp_metadata_host() {
        // The GCP metadata host name is refused before it is resolved.
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("http://metadata.google.internal/.well-known/jwks.json")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block GCP metadata hostname, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fetch_jwks_rejects_embedded_credentials() {
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("http://user:pass@public.example.com/jwks.json")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block URLs with embedded credentials, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fetch_jwks_rejects_ipv6_metadata() {
        // The IPv6 AWS metadata address is refused as cloud metadata.
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("http://[fd00:ec2::254]/jwks.json")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block IPv6 AWS metadata, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn get_key_rejects_metadata_ip_without_network_io() {
        let client = JwksClient::new();
        let result = client
            .get_key("strat-ssrf", "http://169.254.169.254/jwks.json", "kid-1")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "get_key must block SSRF at the execution sink, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn get_key_rejects_metadata_uri() {
        // A token check refuses a cloud metadata URI before any request.
        let client = JwksClient::new();
        let result = client
            .get_key("strat-loopback", "http://169.254.169.254/jwks.json", "kid-1")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "get_key must block cloud metadata SSRF, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn fetch_jwks_rejects_non_http_scheme() {
        let client = JwksClient::new();
        let result = client
            .fetch_jwks("file:///etc/passwd")
            .await;
        assert!(
            matches!(result, Err(JwtBearerError::JwksUriBlocked)),
            "should block non-http scheme, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn a_loopback_or_metadata_jwks_uri_is_refused_without_a_request() {
        let client = JwksClient::new();
        for uri in [
            "https://127.0.0.1:1/jwks.json",
            "https://localhost:1/jwks.json",
            "https://[::1]:1/jwks.json",
            "https://0.0.0.0/jwks.json",
            "https://0x7f000001/jwks.json",
            "https://[::ffff:127.0.0.1]/jwks.json",
            "https://169.254.169.254/jwks.json",
            "https://[fd00:ec2::254]/jwks.json",
            "https://metadata.google.internal/jwks.json",
        ] {
            assert!(
                matches!(client.fetch_jwks(uri).await, Err(JwtBearerError::JwksUriBlocked)),
                "fetch must refuse {uri}"
            );
            assert!(
                matches!(
                    client
                        .get_key("strategy", uri, "kid")
                        .await,
                    Err(JwtBearerError::JwksUriBlocked)
                ),
                "a token check must refuse {uri}"
            );
            assert!(matches!(vet_jwks_uri(uri).await, Err(JwtBearerError::JwksUriBlocked)), "save must refuse {uri}");
        }
    }

    #[tokio::test]
    async fn a_private_network_jwks_uri_passes_the_vetting() {
        for uri in [
            "https://10.0.0.1/jwks.json",
            "https://172.16.0.1/jwks.json",
            "https://192.168.100.100:11443/jwks.json",
            "https://169.254.1.1/jwks.json",
        ] {
            assert!(
                vet_jwks_uri(uri)
                    .await
                    .is_ok(),
                "save must accept {uri}"
            );
        }
    }

    #[tokio::test]
    async fn a_stopped_jwks_fixture_is_no_longer_admitted() {
        let (base, server) = start_jwks_server(rsa_jwks_body("key-1", DUMMY_N, DUMMY_E), None).await;
        let uri = format!("{base}/.well-known/jwks.json");
        assert!(
            vet_jwks_uri(&uri)
                .await
                .is_ok(),
            "a running fixture is admitted"
        );
        drop(server);
        assert!(
            matches!(vet_jwks_uri(&uri).await, Err(JwtBearerError::JwksUriBlocked)),
            "a stopped fixture's loopback origin is refused like any other"
        );
    }

    #[tokio::test]
    async fn a_public_jwks_uri_passes_the_vetting() {
        assert!(
            vet_jwks_uri("https://1.2.3.4/.well-known/jwks.json")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_jwks_answer_over_the_size_cap_is_refused() {
        let keys = (0..MAX_JWKS_BYTES / 32)
            .map(|index| format!(r#"{{"kty":"RSA","kid":"key-{index}","n":"{DUMMY_N}","e":"{DUMMY_E}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let body = format!(r#"{{"keys":[{keys}]}}"#);
        assert!(body.len() > MAX_JWKS_BYTES);
        let (base, _server) = start_jwks_server(body, None).await;
        let result = JwksClient::new()
            .fetch_jwks(&format!("{base}/.well-known/jwks.json"))
            .await;
        assert!(matches!(result, Err(JwtBearerError::JwksFetchFailed(_))), "got: {result:?}");
    }
}
