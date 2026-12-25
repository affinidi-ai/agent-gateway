//! Cryptographic verification of a DID Auth challenge response.
//!
//! The caller proves control of their DID by returning a compact JWS whose
//! payload embeds the gateway-issued challenge. This module parses the JWS,
//! resolves the signing key from the DID Document, verifies the signature,
//! and validates the claim set (`challenge`, `aud`, `iat`, `exp`).
//!
//! Scope is intentionally narrow — the module owns exactly the pipeline
//! `handlers::authenticate_handler` needs. Session minting and challenge
//! bookkeeping live in `sessions.rs`.

use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use base64::Engine as _;
use chrono::Utc;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::Deserialize;
use serde_json::Value;

use crate::source_auth::models::DidAuthAuthConfig;

/// Maximum allowed clock skew, in seconds, when checking `iat` freshness.
pub const IAT_SKEW_SECONDS: i64 = 120;

/// Typed verification failure. Every variant carries a stable code so the HTTP
/// handler can pick a status + `problem+json` `type` slug, and the metrics
/// layer can use it as a `result` label.
#[derive(Debug, thiserror::Error)]
pub enum DidAuthVerifyError {
    #[error("challenge_response is not a valid compact JWS: {reason}")]
    MalformedJws { reason: String },

    #[error("JWS alg '{alg}' is not in the allow-list")]
    AlgorithmRejected { alg: String },

    #[error("JWS kid '{kid}' does not identify a verification method on {did}")]
    KidMismatch { kid: String, did: String },

    #[error("DID Document resolution failed for {did}: {reason}")]
    ResolverError { did: String, reason: String },

    #[error("DID Document resolution failed for {did}: it failed to resolve moments ago")]
    ResolverRecentlyFailed { did: String },

    #[error("too many DID Documents are being resolved")]
    ResolverBusy,

    #[error("verification method '{kid}' not found in DID Document for {did}")]
    VerificationMethodNotFound { did: String, kid: String },

    #[error("verification method '{kid}' does not expose a supported public key")]
    UnsupportedVerificationMethod { kid: String },

    #[error("JWS signature verification failed")]
    BadSignature,

    #[error("JWS payload is not a JSON object")]
    MalformedPayload,

    #[error("JWS payload challenge does not match the pending challenge")]
    ChallengeMismatch,

    #[error("JWS payload iat is missing or outside the allowed skew window")]
    IatOutOfRange,

    #[error("JWS payload is expired")]
    Expired,

    #[error("JWS payload audience does not match the configured audience")]
    AudienceMismatch,

    #[error("DID '{did}' is not in the surface allow-list")]
    DidNotAllowed { did: String },
}

impl DidAuthVerifyError {
    /// Stable machine-readable code used for metrics + `problem+json` `type`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedJws { .. } => "malformed_jws",
            Self::AlgorithmRejected { .. } => "algorithm_rejected",
            Self::KidMismatch { .. } => "kid_mismatch",
            Self::ResolverError { .. } | Self::ResolverRecentlyFailed { .. } => "resolver_error",
            Self::ResolverBusy => "resolver_busy",
            Self::VerificationMethodNotFound { .. } => "verification_method_not_found",
            Self::UnsupportedVerificationMethod { .. } => "unsupported_verification_method",
            Self::BadSignature => "bad_signature",
            Self::MalformedPayload => "malformed_payload",
            Self::ChallengeMismatch => "challenge_mismatch",
            Self::IatOutOfRange => "iat_out_of_range",
            Self::Expired => "expired",
            Self::AudienceMismatch => "audience_mismatch",
            Self::DidNotAllowed { .. } => "did_not_allowed",
        }
    }

    /// What a caller is told about this refusal. A resolver failure names the DID but not the
    /// resolver's own error text, which can describe the hosts and addresses the gateway tried;
    /// that text goes to the log only.
    pub fn caller_detail(&self) -> String {
        match self {
            Self::ResolverError { did, .. } | Self::ResolverRecentlyFailed { did } => {
                format!("DID Document resolution failed for {did}")
            }
            other => other.to_string(),
        }
    }

    /// The `result` label this refusal is counted under. A refusal from the failure memory, made
    /// without a fetch, has its own label so `resolver_error` counts real fetch failures only;
    /// callers get the same `resolver_error` code and details for both.
    pub fn metric_label(&self) -> &'static str {
        match self {
            Self::ResolverRecentlyFailed { .. } => "resolver_recently_failed",
            other => other.code(),
        }
    }
}

/// Whether a surface with `config` accepts `did`: any DID when `allowed_dids` is empty, else only
/// a listed one. The challenge, the answer's admission and the verified answer all use it.
pub(crate) fn did_allowed(
    config: &DidAuthAuthConfig,
    did: &str,
) -> bool {
    config.allowed_dids.is_empty()
        || config
            .allowed_dids
            .iter()
            .any(|d| d.trim() == did)
}

/// A successfully verified DID Auth challenge response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDidAuth {
    pub did: String,
    pub kid: String,
    pub alg: String,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Deserialize)]
struct JwsPayload {
    challenge: String,
    #[serde(default)]
    aud: Option<Value>,
    iat: Option<i64>,
    exp: Option<i64>,
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, DidAuthVerifyError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| DidAuthVerifyError::MalformedJws {
            reason: format!("base64url: {e}"),
        })
}

/// The `challenge` claim of a compact JWS, read without checking its signature. It only says
/// which challenge the caller says it answered; the answer is not trusted until it verifies.
pub fn claimed_challenge(jws_compact: &str) -> Option<String> {
    let payload = jws_compact
        .split('.')
        .nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()?
        .get("challenge")?
        .as_str()
        .map(str::to_string)
}

/// Public entry point.
///
/// Verifies `jws_compact` against `request_did` and `expected_challenge`,
/// using `config` for the algorithm allow-list, audience, and DID allow-list.
/// `resolver` is the shared DID resolver client (see
/// [`crate::gateways::did_cache::shared_resolver`]).
pub async fn verify_challenge_response(
    request_did: &str,
    jws_compact: &str,
    expected_challenge: &str,
    config: &DidAuthAuthConfig,
    resolver: &Arc<DIDCacheClient>,
) -> Result<VerifiedDidAuth, DidAuthVerifyError> {
    let doc_json = resolve_did_doc_as_json(resolver, request_did).await?;
    verify_challenge_response_with_doc(request_did, jws_compact, expected_challenge, config, &doc_json)
}

/// Test-friendly sibling that takes a pre-resolved DID Document instead of
/// calling out to the resolver. The full pipeline (JWS parsing, signature
/// verification, payload claim checks, allow-list enforcement) is identical
/// to the top-level `verify_challenge_response` — this variant only exists
/// so tests can supply a Document without going through the process-global
/// resolver singleton.
pub fn verify_challenge_response_with_doc(
    request_did: &str,
    jws_compact: &str,
    expected_challenge: &str,
    config: &DidAuthAuthConfig,
    doc_json: &Value,
) -> Result<VerifiedDidAuth, DidAuthVerifyError> {
    let (header, payload_bytes, signing_input, signature_bytes) = parse_compact_jws(jws_compact)?;

    let allowed_algs = config.effective_allowed_algorithms();
    if !allowed_algs
        .iter()
        .any(|a| a == &header.alg)
    {
        return Err(DidAuthVerifyError::AlgorithmRejected { alg: header.alg });
    }

    // The `kid` may be either the absolute form (`did:example:alice#key-1`)
    // or the fragment-only form (`#key-1`). In the fragment-only case the
    // DID component is empty and the identity binding is enforced later by
    // [`find_verification_method`], which searches the DID Document already
    // resolved from `request_did`. Reject only when `kid` names a *different*
    // DID than the caller claims.
    let kid_did = header
        .kid
        .split_once('#')
        .map(|(d, _)| d)
        .unwrap_or(header.kid.as_str());
    if !kid_did.is_empty() && kid_did != request_did {
        return Err(DidAuthVerifyError::KidMismatch {
            kid: header.kid.clone(),
            did: request_did.to_string(),
        });
    }

    let verification_method = find_verification_method(doc_json, &header.kid, request_did)?;

    verify_signature(
        header.alg.as_str(),
        &verification_method,
        &header.kid,
        signing_input.as_bytes(),
        &signature_bytes,
    )?;

    let payload: JwsPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| DidAuthVerifyError::MalformedPayload)?;

    if payload.challenge != expected_challenge {
        return Err(DidAuthVerifyError::ChallengeMismatch);
    }

    let now = Utc::now().timestamp();

    let iat = payload
        .iat
        .ok_or(DidAuthVerifyError::IatOutOfRange)?;
    if iat > now + IAT_SKEW_SECONDS || iat < now - IAT_SKEW_SECONDS.saturating_mul(30) {
        return Err(DidAuthVerifyError::IatOutOfRange);
    }

    if let Some(exp) = payload.exp
        && now >= exp
    {
        return Err(DidAuthVerifyError::Expired);
    }

    if let Some(expected_aud) = config.audience.as_deref() {
        let audience_ok = match &payload.aud {
            Some(Value::String(s)) => s == expected_aud,
            Some(Value::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str() == Some(expected_aud)),
            _ => false,
        };
        if !audience_ok {
            return Err(DidAuthVerifyError::AudienceMismatch);
        }
    }

    if !did_allowed(config, request_did) {
        return Err(DidAuthVerifyError::DidNotAllowed { did: request_did.to_string() });
    }

    Ok(VerifiedDidAuth {
        did: request_did.to_string(),
        kid: header.kid,
        alg: header.alg,
    })
}

/// Split the compact JWS into `(header, payload_bytes, signing_input,
/// signature_bytes)`.
fn parse_compact_jws(jws: &str) -> Result<(JwsHeader, Vec<u8>, String, Vec<u8>), DidAuthVerifyError> {
    let mut parts = jws.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| DidAuthVerifyError::MalformedJws {
            reason: "missing header".to_string(),
        })?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| DidAuthVerifyError::MalformedJws {
            reason: "missing payload".to_string(),
        })?;
    let signature_b64 = parts
        .next()
        .ok_or_else(|| DidAuthVerifyError::MalformedJws {
            reason: "missing signature".to_string(),
        })?;
    if parts.next().is_some() || header_b64.is_empty() || payload_b64.is_empty() || signature_b64.is_empty() {
        return Err(DidAuthVerifyError::MalformedJws {
            reason: "expected exactly three non-empty segments".to_string(),
        });
    }

    let header_bytes = b64url_decode(header_b64)?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes).map_err(|e| DidAuthVerifyError::MalformedJws {
        reason: format!("header JSON: {e}"),
    })?;
    let payload_bytes = b64url_decode(payload_b64)?;
    let signature_bytes = b64url_decode(signature_b64)?;
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    Ok((header, payload_bytes, signing_input, signature_bytes))
}

/// How many DID Auth answers resolve a DID at once in each slot pool ([`answer_pool`]). Without
/// `allowed_dids` anyone can start a sign-in for a DID they choose, and each answer makes the
/// gateway fetch that DID's document.
const MAX_CONCURRENT_RESOLUTIONS: usize = 8;

/// How many slots of a pool the answers of one [`SlotOwner`] hold at once, so no one tenant, and
/// no one surface without a tenant, can hold every slot of its pool.
const MAX_RESOLUTIONS_PER_OWNER: usize = 2;

/// How many answers a pool admits at once, resolving or waiting for a slot. Past this an answer is
/// refused as busy without waiting, so the answers kept in memory while they wait stay few.
const MAX_ADMITTED_ANSWERS: usize = 4 * MAX_CONCURRENT_RESOLUTIONS;

/// How many answers of one [`SlotOwner`] a pool admits at once, resolving or waiting for a slot,
/// so one owner cannot fill the places of a pool either.
const MAX_ADMITTED_ANSWERS_PER_OWNER: usize = 4 * MAX_RESOLUTIONS_PER_OWNER;

/// How long an answer waits for a free resolution slot before it is refused as busy.
const RESOLUTION_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The longest an answer's DID resolution may hold its slot. A DID host that has not answered by
/// then fails the answer, and the DID is remembered as failed.
const RESOLUTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a DID that failed to resolve is refused without another fetch.
const FAILED_RESOLUTION_MEMORY: std::time::Duration = std::time::Duration::from_secs(60);

/// How many failed DIDs are remembered at once, each by a fixed-size digest, so the memory they
/// take does not grow with the length of the DIDs. Past this, new failures are not remembered
/// until older ones expire.
const MAX_REMEMBERED_FAILURES: usize = 100_000;

/// The limits of both answer pools.
const ANSWER_POOL_LIMITS: PoolLimits = PoolLimits {
    slots: MAX_CONCURRENT_RESOLUTIONS,
    slots_per_owner: MAX_RESOLUTIONS_PER_OWNER,
    admitted: MAX_ADMITTED_ANSWERS,
    admitted_per_owner: MAX_ADMITTED_ANSWERS_PER_OWNER,
};

/// The pool for answers on surfaces whose DID Auth accepts any DID.
static OPEN_SURFACE_POOL: std::sync::LazyLock<ResolutionPool> = std::sync::LazyLock::new(ResolutionPool::for_answers);

/// The pool for answers on surfaces with `allowed_dids`. An answer for a DID the surface does not
/// list is refused before it asks for a slot, so answers for DIDs anyone chooses never take these
/// slots, and a failure anyone can cause through a surface that accepts any DID does not refuse
/// that DID here.
static LISTED_SURFACE_POOL: std::sync::LazyLock<ResolutionPool> = std::sync::LazyLock::new(ResolutionPool::for_answers);

/// The pool for DID Auth answers on a surface with `config`: surfaces that accept any DID share
/// one, and surfaces with `allowed_dids` share another, so answers for DIDs anyone chooses can
/// neither take every slot nor refuse a DID on surfaces that only listed DIDs reach.
fn answer_pool(config: &DidAuthAuthConfig) -> &'static ResolutionPool {
    if config.allowed_dids.is_empty() {
        &OPEN_SURFACE_POOL
    } else {
        &LISTED_SURFACE_POOL
    }
}

/// Whose answers share one quota of a pool's slots: the tenant of the answering surface, so all
/// surfaces of a tenant share one, or the surface itself when it has no tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SlotOwner {
    /// The answers on every surface of this tenant.
    Tenant(String),
    /// The answers on this surface, which has no tenant.
    Surface(String),
}

impl SlotOwner {
    /// The owner of answers on the surface `surface_id`, whose tenant is `tenant_id`.
    pub fn of(
        surface_id: &str,
        tenant_id: Option<&str>,
    ) -> Self {
        match tenant_id {
            Some(tenant_id) => Self::Tenant(tenant_id.to_string()),
            None => Self::Surface(surface_id.to_string()),
        }
    }
}

/// The limits of one pool.
#[derive(Debug, Clone, Copy)]
struct PoolLimits {
    /// Answers resolving at once.
    slots: usize,
    /// Answers of one owner resolving at once.
    slots_per_owner: usize,
    /// Answers admitted at once, resolving or waiting for a slot.
    admitted: usize,
    /// Answers of one owner admitted at once.
    admitted_per_owner: usize,
}

/// Resolution slots for DID Auth answers, shared between owners ([`SlotOwner`]) so that each holds
/// at most its share, and the memory of the DIDs that failed to resolve through them.
struct ResolutionPool {
    limits: PoolLimits,
    slots: tokio::sync::Semaphore,
    admitted: std::sync::Mutex<AdmittedAnswers>,
    failed: FailedResolutions,
}

/// The answers a pool admits now: how many in all, and the share of each owner that has any.
#[derive(Default)]
struct AdmittedAnswers {
    total: usize,
    shares: std::collections::HashMap<SlotOwner, OwnerShare>,
}

/// One owner's admitted answers, and the slots of the pool they may hold at once.
struct OwnerShare {
    admitted: usize,
    slots: Arc<tokio::sync::Semaphore>,
}

impl ResolutionPool {
    fn new(
        limits: PoolLimits,
        failed: FailedResolutions,
    ) -> Self {
        Self {
            limits,
            slots: tokio::sync::Semaphore::new(limits.slots),
            admitted: std::sync::Mutex::default(),
            failed,
        }
    }

    /// A pool for DID Auth answers, with [`ANSWER_POOL_LIMITS`].
    fn for_answers() -> Self {
        Self::new(ANSWER_POOL_LIMITS, FailedResolutions::new(FAILED_RESOLUTION_MEMORY, MAX_REMEMBERED_FAILURES))
    }

    /// A place for one more answer of `owner`, with the slots of `owner`'s share, or
    /// [`DidAuthVerifyError::ResolverBusy`] at once when the pool, or `owner`'s share of it, admits
    /// no more answers now.
    fn place(
        &self,
        owner: &SlotOwner,
    ) -> Result<(AdmittedPlace<'_>, Arc<tokio::sync::Semaphore>), DidAuthVerifyError> {
        let mut guard = self.lock_admitted();
        let admitted = &mut *guard;
        if admitted.total >= self.limits.admitted {
            return Err(DidAuthVerifyError::ResolverBusy);
        }
        let share = admitted
            .shares
            .entry(owner.clone())
            .or_insert_with(|| OwnerShare {
                admitted: 0,
                slots: Arc::new(tokio::sync::Semaphore::new(self.limits.slots_per_owner)),
            });
        if share.admitted >= self.limits.admitted_per_owner {
            return Err(DidAuthVerifyError::ResolverBusy);
        }
        share.admitted += 1;
        admitted.total += 1;
        let owner_slots = Arc::clone(&share.slots);
        Ok((
            AdmittedPlace {
                pool: self,
                owner: owner.clone(),
            },
            owner_slots,
        ))
    }

    fn lock_admitted(&self) -> std::sync::MutexGuard<'_, AdmittedAnswers> {
        self.admitted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One answer's place in a pool, given back when it is dropped. An owner's share is forgotten
/// with the last of its answers.
struct AdmittedPlace<'a> {
    pool: &'a ResolutionPool,
    owner: SlotOwner,
}

impl Drop for AdmittedPlace<'_> {
    fn drop(&mut self) {
        let mut guard = self.pool.lock_admitted();
        let admitted = &mut *guard;
        admitted.total = admitted
            .total
            .saturating_sub(1);
        if let Some(share) = admitted
            .shares
            .get_mut(&self.owner)
        {
            share.admitted = share
                .admitted
                .saturating_sub(1);
            if share.admitted == 0 {
                admitted
                    .shares
                    .remove(&self.owner);
            }
        }
    }
}

/// One DID Auth answer admitted to DID resolution. It holds a slot of its owner's share and one
/// of the pool until the answer is verified.
pub struct ResolutionAdmission<'a> {
    // Fields drop in order, so both slots are free again before the place is given back and the
    // owner's share can be forgotten.
    _slot: tokio::sync::SemaphorePermit<'a>,
    _owner_slot: tokio::sync::OwnedSemaphorePermit,
    _place: AdmittedPlace<'a>,
    /// The failure memory of the slot's pool, where a failed resolution is remembered.
    failed: &'a FailedResolutions,
}

impl ResolutionAdmission<'static> {
    /// Admit an answer of `owner` for `did` on a surface with `config`. It is refused at once when
    /// `did` failed to resolve moments ago in the surface's pool ([`answer_pool`]), and as
    /// [`DidAuthVerifyError::ResolverBusy`] at once when the pool, or `owner`'s share of it, admits
    /// no more answers now. Else it waits for a slot of `owner`'s share and one of the pool, and is
    /// refused as busy when they are not both free within [`RESOLUTION_SLOT_WAIT`].
    pub async fn admit(
        did: &str,
        config: &DidAuthAuthConfig,
        owner: &SlotOwner,
    ) -> Result<Self, DidAuthVerifyError> {
        admit(did, answer_pool(config), owner).await
    }
}

impl ResolutionAdmission<'_> {
    /// [`verify_challenge_response`] for the admitted answer, with the resolution bounded by
    /// [`RESOLUTION_TIMEOUT`] and a failed one remembered for [`FAILED_RESOLUTION_MEMORY`].
    pub async fn verify_challenge_response(
        self,
        request_did: &str,
        jws_compact: &str,
        expected_challenge: &str,
        config: &DidAuthAuthConfig,
        resolver: &Arc<DIDCacheClient>,
    ) -> Result<VerifiedDidAuth, DidAuthVerifyError> {
        let resolution = async {
            let result = resolver
                .resolve(request_did)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_value(&result.doc).map_err(|e| format!("serialize: {e}"))
        };
        let doc_json = resolve_remembering_failure(request_did, self.failed, RESOLUTION_TIMEOUT, resolution).await?;
        verify_challenge_response_with_doc(request_did, jws_compact, expected_challenge, config, &doc_json)
    }
}

/// [`ResolutionAdmission::admit`] in `pool`.
async fn admit<'a>(
    did: &str,
    pool: &'a ResolutionPool,
    owner: &SlotOwner,
) -> Result<ResolutionAdmission<'a>, DidAuthVerifyError> {
    refuse_recent_failure(did, &pool.failed)?;
    let (place, owner_slots) = pool.place(owner)?;
    let (owner_slot, slot) = resolution_slots(owner_slots, &pool.slots).await?;
    // Another answer for this DID may have failed to resolve while this one waited for a slot.
    refuse_recent_failure(did, &pool.failed)?;
    Ok(ResolutionAdmission {
        _slot: slot,
        _owner_slot: owner_slot,
        _place: place,
        failed: &pool.failed,
    })
}

fn refuse_recent_failure(
    did: &str,
    failed: &FailedResolutions,
) -> Result<(), DidAuthVerifyError> {
    if failed.failed_recently(did, std::time::Instant::now()) {
        return Err(DidAuthVerifyError::ResolverRecentlyFailed { did: did.to_string() });
    }
    Ok(())
}

/// The DID Document `resolution` gives for `did`, or a [`DidAuthVerifyError::ResolverError`] when
/// it fails or gives nothing within `limit`. A failure is remembered in `failed`.
async fn resolve_remembering_failure(
    did: &str,
    failed: &FailedResolutions,
    limit: std::time::Duration,
    resolution: impl std::future::Future<Output = Result<Value, String>>,
) -> Result<Value, DidAuthVerifyError> {
    let outcome = tokio::time::timeout(limit, resolution)
        .await
        .unwrap_or_else(|_| Err(format!("no DID Document within {} s", limit.as_secs())));
    outcome.map_err(|reason| {
        failed.remember(did, std::time::Instant::now());
        DidAuthVerifyError::ResolverError { did: did.to_string(), reason }
    })
}

/// Remember `did` as failed to resolve in the pool of a surface with `config`, as an answer
/// whose resolution failed there does.
#[cfg(test)]
pub(crate) fn remember_failed_resolution(
    did: &str,
    config: &DidAuthAuthConfig,
) {
    answer_pool(config)
        .failed
        .remember(did, std::time::Instant::now());
}

/// Admissions of `owner` holding every slot of its share in the pool of a surface with `config`,
/// as answers for DIDs on slow hosts would until their resolutions end.
#[cfg(test)]
pub(crate) async fn hold_every_slot_of_share(
    owner: &SlotOwner,
    config: &DidAuthAuthConfig,
) -> Vec<ResolutionAdmission<'static>> {
    let mut held = Vec::new();
    for n in 0..MAX_RESOLUTIONS_PER_OWNER {
        held.push(
            ResolutionAdmission::admit(&format!("did:web:slow-{n}.example"), config, owner)
                .await
                .expect("a free slot"),
        );
    }
    held
}

/// The SHA-256 digest a failed DID is remembered by.
type FailureKey = [u8; 32];

fn failure_key(did: &str) -> FailureKey {
    use sha2::Digest as _;
    sha2::Sha256::digest(did.as_bytes()).into()
}

/// DIDs whose document failed to resolve, each refused without a fetch for a short while.
struct FailedResolutions {
    memory: std::time::Duration,
    capacity: usize,
    failed_at: std::sync::Mutex<std::collections::HashMap<FailureKey, std::time::Instant>>,
}

impl FailedResolutions {
    fn new(
        memory: std::time::Duration,
        capacity: usize,
    ) -> Self {
        Self {
            memory,
            capacity,
            failed_at: std::sync::Mutex::default(),
        }
    }

    fn failed_recently(
        &self,
        did: &str,
        now: std::time::Instant,
    ) -> bool {
        self.lock()
            .get(&failure_key(did))
            .is_some_and(|failed_at| now.duration_since(*failed_at) < self.memory)
    }

    fn remember(
        &self,
        did: &str,
        now: std::time::Instant,
    ) {
        let key = failure_key(did);
        let mut failed_at = self.lock();
        if failed_at.len() >= self.capacity {
            failed_at.retain(|_, at| now.duration_since(*at) < self.memory);
        }
        if failed_at.len() < self.capacity || failed_at.contains_key(&key) {
            failed_at.insert(key, now);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<FailureKey, std::time::Instant>> {
        self.failed_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A free slot of `owner_slots`, then one of `slots`, or [`DidAuthVerifyError::ResolverBusy`] when
/// they are not both free within [`RESOLUTION_SLOT_WAIT`]. The owner's slot comes first, so an
/// answer waiting for its owner's share holds no slot of the pool.
async fn resolution_slots(
    owner_slots: Arc<tokio::sync::Semaphore>,
    slots: &tokio::sync::Semaphore,
) -> Result<(tokio::sync::OwnedSemaphorePermit, tokio::sync::SemaphorePermit<'_>), DidAuthVerifyError> {
    let both = async {
        let owner_slot = owner_slots
            .acquire_owned()
            .await?;
        let slot = slots.acquire().await?;
        Ok::<_, tokio::sync::AcquireError>((owner_slot, slot))
    };
    tokio::time::timeout(RESOLUTION_SLOT_WAIT, both)
        .await
        .map_err(|_| DidAuthVerifyError::ResolverBusy)?
        .map_err(|_| DidAuthVerifyError::ResolverBusy)
}
async fn resolve_did_doc_as_json(
    resolver: &Arc<DIDCacheClient>,
    did: &str,
) -> Result<Value, DidAuthVerifyError> {
    let result = resolver
        .resolve(did)
        .await
        .map_err(|e| DidAuthVerifyError::ResolverError {
            did: did.to_string(),
            reason: e.to_string(),
        })?;
    serde_json::to_value(&result.doc).map_err(|e| DidAuthVerifyError::ResolverError {
        did: did.to_string(),
        reason: format!("serialize: {e}"),
    })
}

/// Find the verification method whose `id` matches `kid`. Accepts both the
/// absolute form (`did:web:...#key-1`) and the fragment-only form (`#key-1`).
fn find_verification_method(
    doc_json: &Value,
    kid: &str,
    did: &str,
) -> Result<Value, DidAuthVerifyError> {
    let methods = doc_json
        .get("verificationMethod")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DidAuthVerifyError::VerificationMethodNotFound {
            did: did.to_string(),
            kid: kid.to_string(),
        })?;

    let fragment = kid
        .split_once('#')
        .map(|(_, f)| f);

    for method in methods {
        let Some(id) = method
            .get("id")
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        if id == kid {
            return Ok(method.clone());
        }
        if let Some(frag) = fragment
            && let Some((_, id_frag)) = id.split_once('#')
            && id_frag == frag
        {
            return Ok(method.clone());
        }
    }

    Err(DidAuthVerifyError::VerificationMethodNotFound {
        did: did.to_string(),
        kid: kid.to_string(),
    })
}

fn verify_signature(
    alg: &str,
    verification_method: &Value,
    kid: &str,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), DidAuthVerifyError> {
    match alg {
        "EdDSA" => {
            let key_bytes = extract_ed25519_public_key(verification_method, kid)?;
            let key = EdVerifyingKey::from_bytes(&key_bytes).map_err(|_| DidAuthVerifyError::BadSignature)?;
            let sig = EdSignature::from_slice(signature).map_err(|_| DidAuthVerifyError::BadSignature)?;
            key.verify(signing_input, &sig)
                .map_err(|_| DidAuthVerifyError::BadSignature)
        }
        "ES256" => {
            let key = extract_p256_public_key(verification_method, kid)?;
            let sig = if signature.len() == 64 {
                P256Signature::from_slice(signature).map_err(|_| DidAuthVerifyError::BadSignature)?
            } else {
                P256Signature::from_der(signature).map_err(|_| DidAuthVerifyError::BadSignature)?
            };
            key.verify(signing_input, &sig)
                .map_err(|_| DidAuthVerifyError::BadSignature)
        }
        crate::jwt_bearer::ml_dsa::ALG => {
            let crate::identity::did_keys::DidVerificationKey::MlDsa87(key) =
                crate::identity::did_keys::verification_key_from_method(verification_method)
                    .map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() })?
            else {
                return Err(DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() });
            };
            crate::jwt_bearer::ml_dsa::verifies(&key, signing_input, signature)
                .then_some(())
                .ok_or(DidAuthVerifyError::BadSignature)
        }
        _ => Err(DidAuthVerifyError::AlgorithmRejected { alg: alg.to_string() }),
    }
}

fn extract_ed25519_public_key(
    method: &Value,
    kid: &str,
) -> Result<[u8; 32], DidAuthVerifyError> {
    if let Some(jwk) = method.get("publicKeyJwk")
        && let Some(x) = jwk
            .get("x")
            .and_then(|v| v.as_str())
    {
        let bytes =
            b64url_decode(x).map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() })?;
        return bytes
            .try_into()
            .map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() });
    }
    if let Some(multibase) = method
        .get("publicKeyMultibase")
        .and_then(|v| v.as_str())
    {
        let bytes = decode_ed25519_multibase(multibase)
            .ok_or_else(|| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() })?;
        return bytes
            .try_into()
            .map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() });
    }
    if let Some(base58) = method
        .get("publicKeyBase58")
        .and_then(|v| v.as_str())
    {
        let bytes = bs58::decode(base58)
            .into_vec()
            .map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() })?;
        return bytes
            .try_into()
            .map_err(|_| DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() });
    }
    Err(DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() })
}

fn decode_ed25519_multibase(multibase: &str) -> Option<Vec<u8>> {
    let stripped = multibase.strip_prefix('z')?;
    let decoded = bs58::decode(stripped)
        .into_vec()
        .ok()?;
    if decoded.len() >= 2 && decoded[0] == 0xed && decoded[1] == 0x01 {
        Some(decoded[2..].to_vec())
    } else if decoded.len() == 32 {
        Some(decoded)
    } else {
        None
    }
}

fn extract_p256_public_key(
    method: &Value,
    kid: &str,
) -> Result<P256VerifyingKey, DidAuthVerifyError> {
    let unsupported = || DidAuthVerifyError::UnsupportedVerificationMethod { kid: kid.to_string() };
    let jwk = method
        .get("publicKeyJwk")
        .ok_or_else(unsupported)?;
    let x_b64 = jwk
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or_else(unsupported)?;
    let y_b64 = jwk
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or_else(unsupported)?;
    let x = b64url_decode(x_b64).map_err(|_| unsupported())?;
    let y = b64url_decode(y_b64).map_err(|_| unsupported())?;
    let mut uncompressed = Vec::with_capacity(1 + x.len() + y.len());
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    P256VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn a_did_that_failed_to_resolve_is_refused_for_a_while() {
        let failed = FailedResolutions::new(std::time::Duration::from_secs(60), 10);
        let now = std::time::Instant::now();

        failed.remember("did:web:gone.example", now);

        assert!(failed.failed_recently("did:web:gone.example", now + std::time::Duration::from_secs(59)));
        assert!(!failed.failed_recently("did:web:gone.example", now + std::time::Duration::from_secs(60)));
        assert!(!failed.failed_recently("did:web:other.example", now));
    }

    #[test]
    fn failures_past_the_capacity_are_not_remembered_until_older_ones_expire() {
        let failed = FailedResolutions::new(std::time::Duration::from_secs(60), 2);
        let now = std::time::Instant::now();
        failed.remember("did:web:a.example", now);
        failed.remember("did:web:b.example", now);

        failed.remember("did:web:c.example", now);
        let later = now + std::time::Duration::from_secs(61);
        failed.remember("did:web:d.example", later);

        assert!(!failed.failed_recently("did:web:c.example", now));
        assert!(failed.failed_recently("did:web:d.example", later));
    }

    fn test_pool(
        slots: usize,
        slots_per_owner: usize,
        admitted: usize,
        admitted_per_owner: usize,
    ) -> ResolutionPool {
        ResolutionPool::new(
            PoolLimits {
                slots,
                slots_per_owner,
                admitted,
                admitted_per_owner,
            },
            FailedResolutions::new(std::time::Duration::from_secs(60), 10),
        )
    }

    fn tenant(name: &str) -> SlotOwner {
        SlotOwner::of("any-surface", Some(name))
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_refused_as_busy_while_every_resolution_slot_is_taken() {
        let pool = test_pool(1, 1, 4, 4);
        let _taken = admit("did:web:a.example", &pool, &tenant("a"))
            .await
            .unwrap();
        let started = tokio::time::Instant::now();

        let refused = admit("did:web:b.example", &pool, &tenant("b")).await;

        assert!(matches!(refused, Err(DidAuthVerifyError::ResolverBusy)));
        assert_eq!(started.elapsed(), RESOLUTION_SLOT_WAIT);
        assert_eq!(DidAuthVerifyError::ResolverBusy.code(), "resolver_busy");
    }

    #[tokio::test(start_paused = true)]
    async fn a_free_resolution_slot_is_taken_at_once() {
        let pool = test_pool(1, 1, 4, 4);
        let started = tokio::time::Instant::now();

        let admitted = admit("did:web:a.example", &pool, &tenant("a")).await;

        assert!(admitted.is_ok());
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
        assert_eq!(pool.slots.available_permits(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn one_owners_answers_hold_at_most_their_share_of_a_pools_slots() {
        use futures::FutureExt as _;
        let pool = test_pool(4, 2, 16, 8);
        let owner = tenant("a");
        let first = admit("did:web:slow-1.example", &pool, &owner)
            .await
            .unwrap();
        let _second = admit("did:web:slow-2.example", &pool, &owner)
            .await
            .unwrap();
        let third = admit("did:web:slow-3.example", &pool, &owner);
        tokio::pin!(third);

        assert!(
            (&mut third)
                .now_or_never()
                .is_none(),
            "a third answer of one owner took a slot"
        );
        assert!(
            matches!(admit("did:web:other.example", &pool, &tenant("b")).now_or_never(), Some(Ok(_))),
            "another owner's answer did not get a free slot at once"
        );
        drop(first);
        assert!(third.await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_surfaces_of_one_tenant_share_one_share_and_a_surface_without_one_has_its_own() {
        use futures::FutureExt as _;
        let pool = test_pool(4, 1, 16, 8);
        let _held = admit("did:web:a.example", &pool, &SlotOwner::of("surface-1", Some("tenant-a")))
            .await
            .unwrap();

        let other_surface_of_the_tenant = SlotOwner::of("surface-2", Some("tenant-a"));
        let same_tenant = admit("did:web:b.example", &pool, &other_surface_of_the_tenant);
        tokio::pin!(same_tenant);
        assert!(
            (&mut same_tenant)
                .now_or_never()
                .is_none()
        );
        assert!(matches!(
            admit("did:web:c.example", &pool, &SlotOwner::of("surface-1", None)).now_or_never(),
            Some(Ok(_))
        ));
        assert!(matches!(
            admit("did:web:d.example", &pool, &SlotOwner::of("surface-2", None)).now_or_never(),
            Some(Ok(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_past_its_owners_admitted_most_is_refused_as_busy_without_waiting() {
        use futures::FutureExt as _;
        let pool = test_pool(1, 1, 16, 2);
        let owner = tenant("a");
        let _resolving = admit("did:web:a.example", &pool, &owner)
            .await
            .unwrap();
        let waiting = admit("did:web:b.example", &pool, &owner);
        tokio::pin!(waiting);
        assert!(
            (&mut waiting)
                .now_or_never()
                .is_none()
        );
        let started = tokio::time::Instant::now();

        let refused = admit("did:web:c.example", &pool, &owner).await;

        assert!(matches!(refused, Err(DidAuthVerifyError::ResolverBusy)));
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_past_a_pools_admitted_most_is_refused_as_busy_without_waiting() {
        use futures::FutureExt as _;
        let pool = test_pool(1, 1, 2, 8);
        let _resolving = admit("did:web:a.example", &pool, &tenant("a"))
            .await
            .unwrap();
        let other_owner = tenant("b");
        let waiting = admit("did:web:b.example", &pool, &other_owner);
        tokio::pin!(waiting);
        assert!(
            (&mut waiting)
                .now_or_never()
                .is_none()
        );
        let started = tokio::time::Instant::now();

        let refused = admit("did:web:c.example", &pool, &tenant("c")).await;

        assert!(matches!(refused, Err(DidAuthVerifyError::ResolverBusy)));
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answers_place_and_its_owners_share_are_given_back_when_it_ends() {
        let pool = test_pool(2, 1, 4, 4);
        let admitted = admit("did:web:a.example", &pool, &tenant("a"))
            .await
            .unwrap();
        let busy = admit("did:web:b.example", &pool, &tenant("a")).await;
        assert!(matches!(busy, Err(DidAuthVerifyError::ResolverBusy)));
        assert_eq!(pool.lock_admitted().total, 1);

        drop(admitted);

        let admitted = pool.lock_admitted();
        assert_eq!(admitted.total, 0);
        assert!(admitted.shares.is_empty());
        assert_eq!(pool.slots.available_permits(), 2);
    }

    #[test]
    fn surfaces_that_accept_any_did_and_surfaces_with_allowed_dids_use_separate_pools() {
        let open = happy_path_config();
        let listed = DidAuthAuthConfig {
            allowed_dids: vec!["did:example:alice".to_string()],
            ..happy_path_config()
        };

        assert!(std::ptr::eq(answer_pool(&open), &*OPEN_SURFACE_POOL));
        assert!(std::ptr::eq(answer_pool(&listed), &*LISTED_SURFACE_POOL));
        assert!(!std::ptr::eq(&*OPEN_SURFACE_POOL, &*LISTED_SURFACE_POOL));
    }

    #[tokio::test]
    async fn a_did_that_failed_through_a_surface_accepting_any_did_is_still_admitted_on_a_listed_one() {
        let did = "did:web:failed-through-an-open-surface.example";
        let open = happy_path_config();
        let listed = DidAuthAuthConfig {
            allowed_dids: vec![did.to_string()],
            ..happy_path_config()
        };
        let owner = SlotOwner::of("separate-failure-memories", None);
        remember_failed_resolution(did, &open);

        assert!(matches!(
            ResolutionAdmission::admit(did, &open, &owner).await,
            Err(DidAuthVerifyError::ResolverRecentlyFailed { .. })
        ));
        assert!(
            ResolutionAdmission::admit(did, &listed, &owner)
                .await
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_waited_for_a_slot_is_refused_when_its_did_failed_meanwhile() {
        use futures::FutureExt as _;
        let pool = test_pool(1, 1, 4, 4);
        let taken = admit("did:web:holder.example", &pool, &tenant("a"))
            .await
            .unwrap();
        let waiter = tenant("b");
        let waiting = admit("did:web:gone.example", &pool, &waiter);
        tokio::pin!(waiting);
        assert!(
            (&mut waiting)
                .now_or_never()
                .is_none()
        );

        pool.failed
            .remember("did:web:gone.example", std::time::Instant::now());
        drop(taken);

        assert!(matches!(waiting.await, Err(DidAuthVerifyError::ResolverRecentlyFailed { .. })));
        assert_eq!(pool.slots.available_permits(), 1);
        assert_eq!(pool.lock_admitted().total, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_resolution_that_gives_nothing_in_time_fails_and_is_remembered() {
        let failed = FailedResolutions::new(std::time::Duration::from_secs(60), 10);
        let started = tokio::time::Instant::now();

        let resolved = resolve_remembering_failure(
            "did:web:stalls.example",
            &failed,
            RESOLUTION_TIMEOUT,
            std::future::pending::<Result<Value, String>>(),
        )
        .await;

        assert!(matches!(resolved, Err(DidAuthVerifyError::ResolverError { .. })));
        assert_eq!(started.elapsed(), RESOLUTION_TIMEOUT);
        assert!(failed.failed_recently("did:web:stalls.example", std::time::Instant::now()));
    }

    #[tokio::test]
    async fn a_resolution_that_fails_is_remembered_and_one_that_succeeds_is_not() {
        let failed = FailedResolutions::new(std::time::Duration::from_secs(60), 10);

        let refused = resolve_remembering_failure("did:web:gone.example", &failed, RESOLUTION_TIMEOUT, async {
            Err("not found".to_string())
        })
        .await;
        let resolved = resolve_remembering_failure("did:web:fine.example", &failed, RESOLUTION_TIMEOUT, async {
            Ok(serde_json::json!({ "id": "did:web:fine.example" }))
        })
        .await;

        assert!(refused.is_err());
        assert!(resolved.is_ok());
        assert!(failed.failed_recently("did:web:gone.example", std::time::Instant::now()));
        assert!(!failed.failed_recently("did:web:fine.example", std::time::Instant::now()));
    }

    #[test]
    fn a_refusal_from_the_failure_memory_is_answered_as_a_resolver_error_but_counted_apart() {
        let remembered = DidAuthVerifyError::ResolverRecentlyFailed {
            did: "did:web:gone.example".to_string(),
        };
        let fetched = DidAuthVerifyError::ResolverError {
            did: "did:web:gone.example".to_string(),
            reason: "not found".to_string(),
        };

        assert_eq!(remembered.code(), "resolver_error");
        assert_eq!(remembered.caller_detail(), fetched.caller_detail());
        assert_eq!(remembered.metric_label(), "resolver_recently_failed");
        assert_eq!(fetched.metric_label(), "resolver_error");
        assert_eq!(DidAuthVerifyError::ResolverBusy.metric_label(), "resolver_busy");
    }

    #[test]
    fn a_resolver_failure_is_named_to_the_caller_without_the_resolver_error_text() {
        let err = DidAuthVerifyError::ResolverError {
            did: "did:web:example.com".to_string(),
            reason: "host resolves to a private address 10.0.0.7".to_string(),
        };

        let detail = err.caller_detail();

        assert_eq!(detail, "DID Document resolution failed for did:web:example.com");
        assert!(
            err.to_string()
                .contains("10.0.0.7")
        );
    }

    fn b64u(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn make_jws(
        header: &Value,
        payload: &Value,
        signing_key: &SigningKey,
    ) -> String {
        let header_b64 = b64u(&serde_json::to_vec(header).unwrap());
        let payload_b64 = b64u(&serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature = signing_key.sign(signing_input.as_bytes());
        format!("{}.{}", signing_input, b64u(&signature.to_bytes()))
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[11u8; 32])
    }

    fn did_doc(
        did: &str,
        kid: &str,
        verifying_key: &[u8; 32],
    ) -> Value {
        serde_json::json!({
            "id": did,
            "verificationMethod": [
                { "id": kid, "type": "Ed25519VerificationKey2020", "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": b64u(verifying_key) } }
            ]
        })
    }

    fn happy_path_config() -> DidAuthAuthConfig {
        DidAuthAuthConfig {
            extraction: crate::source_auth::models::CredentialExtraction::HttpHeader {
                field: "X-DID-Auth-Session".to_string(),
            },
            allowed_dids: vec![],
            challenge_ttl_seconds: None,
            session_ttl_seconds: None,
            audience: None,
            allowed_algorithms: vec![],
        }
    }

    #[test]
    fn parse_compact_jws_rejects_two_segments() {
        let err = parse_compact_jws("aa.bb").unwrap_err();
        assert_eq!(err.code(), "malformed_jws");
    }

    #[test]
    fn parse_compact_jws_rejects_four_segments() {
        let err = parse_compact_jws("aa.bb.cc.dd").unwrap_err();
        assert_eq!(err.code(), "malformed_jws");
    }

    #[test]
    fn decode_ed25519_multibase_z_prefix_with_codec() {
        let raw = [7u8; 32];
        let mut with_codec = vec![0xed, 0x01];
        with_codec.extend_from_slice(&raw);
        let mb = format!("z{}", bs58::encode(&with_codec).into_string());
        assert_eq!(decode_ed25519_multibase(&mb), Some(raw.to_vec()));
    }

    #[test]
    fn find_verification_method_matches_by_fragment() {
        let doc = serde_json::json!({
            "verificationMethod": [
                { "id": "did:example:abc#key-1", "type": "Ed25519VerificationKey2020", "publicKeyMultibase": "z6MkExample" }
            ]
        });
        assert!(find_verification_method(&doc, "#key-1", "did:example:abc").is_ok());
        assert!(find_verification_method(&doc, "did:example:abc#key-1", "did:example:abc").is_ok());
        assert!(find_verification_method(&doc, "#key-2", "did:example:abc").is_err());
    }

    #[test]
    fn extract_ed25519_from_publickeyjwk() {
        let raw = [5u8; 32];
        let vm = serde_json::json!({
            "id": "did:example:x#k",
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": b64u(&raw) }
        });
        assert_eq!(extract_ed25519_public_key(&vm, "did:example:x#k").unwrap(), raw);
    }

    #[test]
    fn verify_signature_ed25519_happy_path() {
        let sk = signing_key();
        let vk_bytes = sk.verifying_key().to_bytes();
        let vm = serde_json::json!({
            "id": "did:example:y#k",
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": b64u(&vk_bytes) }
        });
        let header = serde_json::json!({ "alg": "EdDSA", "kid": "did:example:y#k" });
        let payload = serde_json::json!({ "challenge": "abc", "iat": Utc::now().timestamp() });
        let jws = make_jws(&header, &payload, &sk);
        let (h, _, si, sig) = parse_compact_jws(&jws).unwrap();
        assert!(verify_signature(&h.alg, &vm, "did:example:y#k", si.as_bytes(), &sig).is_ok());
    }

    #[test]
    fn verify_signature_ed25519_bad_signature() {
        let sk = signing_key();
        let vk_bytes = sk.verifying_key().to_bytes();
        let vm = serde_json::json!({
            "id": "did:example:z#k",
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": b64u(&vk_bytes) }
        });
        let header = serde_json::json!({ "alg": "EdDSA", "kid": "did:example:z#k" });
        let payload = serde_json::json!({ "challenge": "abc", "iat": Utc::now().timestamp() });
        let jws = make_jws(&header, &payload, &sk);
        let mut parts: Vec<&str> = jws.splitn(3, '.').collect();
        let mut sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .unwrap();
        *sig.last_mut().unwrap() ^= 0xff;
        let tampered = b64u(&sig);
        parts[2] = tampered.as_str();
        let jws_bad = parts.join(".");
        let (h, _, si, sig_bytes) = parse_compact_jws(&jws_bad).unwrap();
        let err = verify_signature(&h.alg, &vm, "did:example:z#k", si.as_bytes(), &sig_bytes).unwrap_err();
        assert_eq!(err.code(), "bad_signature");
    }

    // ── verify_challenge_response_with_doc pipeline coverage ─────────────

    fn did() -> &'static str {
        "did:example:alice"
    }
    fn kid() -> &'static str {
        "did:example:alice#key-1"
    }

    fn valid_jws(
        sk: &SigningKey,
        challenge: &str,
        aud: Option<&str>,
        alg_override: Option<&str>,
        kid_override: Option<&str>,
    ) -> String {
        let alg = alg_override.unwrap_or("EdDSA");
        let kid_val = kid_override.unwrap_or(kid());
        let header = serde_json::json!({ "alg": alg, "kid": kid_val });
        let now = Utc::now().timestamp();
        let mut payload = serde_json::json!({
            "challenge": challenge,
            "iat": now,
            "exp": now + 300,
        });
        if let Some(a) = aud {
            payload["aud"] = Value::String(a.to_string());
        }
        make_jws(&header, &payload, sk)
    }

    #[test]
    fn pipeline_happy_path() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, None);
        let cfg = happy_path_config();
        let verified = verify_challenge_response_with_doc(did(), &jws, "abc", &cfg, &doc).unwrap();
        assert_eq!(verified.did, did());
        assert_eq!(verified.alg, "EdDSA");
    }

    #[test]
    fn pipeline_rejects_alg_not_in_allowlist() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, Some("HS256"), None);
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "algorithm_rejected");
    }

    #[test]
    fn pipeline_rejects_kid_did_mismatch() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, Some("did:example:mallory#k"));
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "kid_mismatch");
    }

    /// Fragment-only `kid` values (e.g. `"#key-1"`) are DID-agnostic on the
    /// wire — the identity binding is enforced later by
    /// [`find_verification_method`], which resolves the method against the
    /// request DID's own Document. Must **not** be blocked by the
    /// `kid_did == request_did` check (which would compare the empty string
    /// to the DID and fail).
    #[test]
    fn pipeline_accepts_fragment_only_kid() {
        let sk = signing_key();
        // Register the key under the fragment-only form so
        // find_verification_method matches by fragment.
        let doc = did_doc(did(), "#key-1", &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, Some("#key-1"));
        let verified = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap();
        assert_eq!(verified.did, did());
        assert_eq!(verified.kid, "#key-1");
    }

    #[test]
    fn pipeline_rejects_missing_verification_method() {
        let sk = signing_key();
        let doc = did_doc(did(), "did:example:alice#other-key", &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, None);
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "verification_method_not_found");
    }

    #[test]
    fn pipeline_rejects_wrong_challenge() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, None);
        let err = verify_challenge_response_with_doc(did(), &jws, "different", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "challenge_mismatch");
    }

    #[test]
    fn pipeline_rejects_bad_signature() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let mut jws = valid_jws(&sk, "abc", None, None, None);
        // flip a sig byte
        {
            let mut parts: Vec<&str> = jws.splitn(3, '.').collect();
            let mut sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[2])
                .unwrap();
            sig[0] ^= 0xff;
            let tampered = b64u(&sig);
            parts[2] = tampered.as_str();
            jws = parts.join(".");
        }
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "bad_signature");
    }

    #[test]
    fn pipeline_rejects_expired() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        // Craft a payload with exp in the past.
        let now = Utc::now().timestamp();
        let header = serde_json::json!({ "alg": "EdDSA", "kid": kid() });
        let payload = serde_json::json!({ "challenge": "abc", "iat": now - 60, "exp": now - 10 });
        let jws = make_jws(&header, &payload, &sk);
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "expired");
    }

    #[test]
    fn pipeline_rejects_iat_in_far_future() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let header = serde_json::json!({ "alg": "EdDSA", "kid": kid() });
        let payload = serde_json::json!({ "challenge": "abc", "iat": Utc::now().timestamp() + 10_000 });
        let jws = make_jws(&header, &payload, &sk);
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "iat_out_of_range");
    }

    #[test]
    fn pipeline_rejects_missing_iat() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let header = serde_json::json!({ "alg": "EdDSA", "kid": kid() });
        let payload = serde_json::json!({ "challenge": "abc" });
        let jws = make_jws(&header, &payload, &sk);
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &happy_path_config(), &doc).unwrap_err();
        assert_eq!(err.code(), "iat_out_of_range");
    }

    #[test]
    fn pipeline_rejects_audience_mismatch() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", Some("https://example.com/other"), None, None);
        let cfg = DidAuthAuthConfig {
            audience: Some("https://gw.example.com/agent".to_string()),
            ..happy_path_config()
        };
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &cfg, &doc).unwrap_err();
        assert_eq!(err.code(), "audience_mismatch");
    }

    #[test]
    fn pipeline_accepts_audience_when_configured_and_present() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", Some("https://gw.example.com/agent"), None, None);
        let cfg = DidAuthAuthConfig {
            audience: Some("https://gw.example.com/agent".to_string()),
            ..happy_path_config()
        };
        verify_challenge_response_with_doc(did(), &jws, "abc", &cfg, &doc).unwrap();
    }

    #[test]
    fn pipeline_rejects_did_not_in_allowlist() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, None);
        let cfg = DidAuthAuthConfig {
            allowed_dids: vec!["did:example:someone-else".to_string()],
            ..happy_path_config()
        };
        let err = verify_challenge_response_with_doc(did(), &jws, "abc", &cfg, &doc).unwrap_err();
        assert_eq!(err.code(), "did_not_allowed");
    }

    #[test]
    fn pipeline_accepts_did_in_allowlist() {
        let sk = signing_key();
        let doc = did_doc(did(), kid(), &sk.verifying_key().to_bytes());
        let jws = valid_jws(&sk, "abc", None, None, None);
        let cfg = DidAuthAuthConfig {
            allowed_dids: vec![did().to_string()],
            ..happy_path_config()
        };
        verify_challenge_response_with_doc(did(), &jws, "abc", &cfg, &doc).unwrap();
    }

    fn ml_dsa_87_document(public: &[u8]) -> Value {
        let mut multicodec = crate::jwt_bearer::ml_dsa::MULTICODEC.to_vec();
        multicodec.extend_from_slice(public);
        serde_json::json!({
            "id": did(),
            "verificationMethod": [{
                "id": kid(), "type": "Multikey", "controller": did(),
                "publicKeyMultibase": format!("z{}", bs58::encode(&multicodec).into_string()),
            }]
        })
    }

    fn ml_dsa_87_jws(seed: &[u8; 32]) -> String {
        let now = Utc::now().timestamp();
        crate::jwt_bearer::ml_dsa::test_key::sign(
            seed,
            &serde_json::json!({ "alg": "ML-DSA-87", "kid": kid() }),
            &serde_json::json!({ "challenge": "abc", "iat": now, "exp": now + 300 }),
        )
    }

    fn ml_dsa_87_config() -> DidAuthAuthConfig {
        DidAuthAuthConfig {
            allowed_algorithms: vec!["ML-DSA-87".to_string()],
            ..happy_path_config()
        }
    }

    #[test]
    fn pipeline_accepts_an_ml_dsa_87_response_when_the_algorithm_is_allowed() {
        let (seed, public) = crate::jwt_bearer::ml_dsa::test_key::key(7);
        let verified = verify_challenge_response_with_doc(
            did(),
            &ml_dsa_87_jws(&seed),
            "abc",
            &ml_dsa_87_config(),
            &ml_dsa_87_document(&public),
        )
        .unwrap();
        assert_eq!(verified.did, did());
        assert_eq!(verified.alg, "ML-DSA-87");
    }

    #[test]
    fn pipeline_refuses_an_ml_dsa_87_response_by_default() {
        let (seed, public) = crate::jwt_bearer::ml_dsa::test_key::key(7);
        let err = verify_challenge_response_with_doc(
            did(),
            &ml_dsa_87_jws(&seed),
            "abc",
            &happy_path_config(),
            &ml_dsa_87_document(&public),
        )
        .unwrap_err();
        assert_eq!(err.code(), "algorithm_rejected");
    }

    #[test]
    fn pipeline_refuses_an_ml_dsa_87_response_another_key_signed() {
        let (_, public) = crate::jwt_bearer::ml_dsa::test_key::key(7);
        let (other, _) = crate::jwt_bearer::ml_dsa::test_key::key(8);
        let err = verify_challenge_response_with_doc(
            did(),
            &ml_dsa_87_jws(&other),
            "abc",
            &ml_dsa_87_config(),
            &ml_dsa_87_document(&public),
        )
        .unwrap_err();
        assert!(matches!(err, DidAuthVerifyError::BadSignature), "{err:?}");
    }

    #[test]
    fn pipeline_refuses_an_ml_dsa_87_response_against_an_ed25519_method() {
        let (seed, _) = crate::jwt_bearer::ml_dsa::test_key::key(7);
        let doc = did_doc(
            did(),
            kid(),
            &signing_key()
                .verifying_key()
                .to_bytes(),
        );
        let err = verify_challenge_response_with_doc(did(), &ml_dsa_87_jws(&seed), "abc", &ml_dsa_87_config(), &doc)
            .unwrap_err();
        assert!(matches!(err, DidAuthVerifyError::UnsupportedVerificationMethod { .. }), "{err:?}");
    }
}
