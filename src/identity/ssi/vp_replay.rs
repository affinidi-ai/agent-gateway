//! Single use of agent presentations. Each admitted presentation proof is
//! recorded in the single-use store ([`Namespace::VpProof`], held in memory)
//! for [`RECORD_SECS`] from its claim, longer than any proof verified at the
//! claim stays valid, so the same proof is refused when it is presented again.
//! Claims are bounded by a total limit and a per-holder limit, both counted on
//! this node.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use chrono::Utc;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::verifier::VP_CLOCK_SKEW_SECONDS;
use super::vp_issuer::VP_LIFETIME_MINUTES;
use crate::storage::single_use::{self, Namespace};

/// How long a holder's claim counts against its limit.
const HOLDER_WINDOW_SECS: u64 = 420;

/// How long a claim records its proofs: the VP lifetime plus the clock skew on
/// each side.
pub(crate) const RECORD_SECS: u64 = (VP_LIFETIME_MINUTES * 60 + 2 * VP_CLOCK_SKEW_SECONDS).unsigned_abs();

/// How many expired records and ended windows a claim prunes beyond its own
/// key count.
const PRUNE_PER_CLAIM: usize = 64;

/// The `flow` label of a presentation refused at an Access Point.
pub const FLOW_ACCESS_POINT: &str = "access_point";
/// The `flow` label of a presentation refused on a Fabric request.
pub const FLOW_FABRIC_REQUEST: &str = "fabric_request";
/// The `flow` label of a presentation refused on a Fabric answer.
pub const FLOW_FABRIC_ANSWER: &str = "fabric_answer";
/// The `flow` label of a presentation refused at the token exchange.
pub const FLOW_STS: &str = "sts";

/// The replay key of one presentation proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VpReplayKey {
    digest: [u8; 32],
}

/// The proofs of the presentations a verify result covers, and the holder
/// they are counted against: the first holder added.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Presented {
    holder: Option<String>,
    keys: Vec<VpReplayKey>,
}

impl Presented {
    pub fn new(
        holder: &str,
        keys: Vec<VpReplayKey>,
    ) -> Self {
        Self {
            holder: Some(holder.to_string()),
            keys,
        }
    }

    pub fn add(
        &mut self,
        other: &Self,
    ) {
        if self.holder.is_none() {
            self.holder
                .clone_from(&other.holder);
        }
        self.keys
            .extend_from_slice(&other.keys);
    }
}

/// Why a presentation refuses the request that carries it, rather than
/// leaving the request without an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PresentationRefusal {
    #[error(transparent)]
    Receiver(#[from] crate::identity::VpDomainRefusal),
    #[error("the presentation was already used at this gateway")]
    Replay,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the presentation proof has no proofValue or jws to key it by")]
pub struct NoReplayKey;

/// The most proofs one presentation may carry. The gateway signs one; each
/// proof is a record of its own, so the count is bounded before any is
/// claimed.
pub const MAX_PRESENTATION_PROOFS: usize = 4;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the presentation carries more than {} proofs", MAX_PRESENTATION_PROOFS)]
pub struct TooManyProofs;

/// Refuses a presentation that carries more than [`MAX_PRESENTATION_PROOFS`].
pub fn check_proof_count(count: usize) -> Result<(), TooManyProofs> {
    if count > MAX_PRESENTATION_PROOFS {
        Err(TooManyProofs)
    } else {
        Ok(())
    }
}

/// The replay key of a verified presentation's `proof`: SHA-256 of the
/// signature bytes its multibase `proofValue` encodes, or, when it has no
/// `proofValue`, the bytes of its `jws` signature segment. Keying the bytes
/// rather than their text gives every encoding of one signature the same key.
/// A P-256 ECDSA signature is keyed in its low-S form, since its high-S twin
/// verifies too.
pub fn replay_key(proof: &Value) -> Result<VpReplayKey, NoReplayKey> {
    let (signature, p256) = match proof.get("proofValue") {
        Some(proof_value) => (
            proof_value
                .as_str()
                .and_then(|value| multibase::decode(value).ok())
                .map(|(_, bytes)| bytes)
                .ok_or(NoReplayKey)?,
            names_p256_suite(proof),
        ),
        None => {
            let (header, signature) = proof
                .get("jws")
                .and_then(Value::as_str)
                .and_then(jws_parts)
                .ok_or(NoReplayKey)?;
            (
                signature,
                header
                    .get("alg")
                    .and_then(Value::as_str)
                    == Some("ES256"),
            )
        }
    };
    if signature.is_empty() {
        return Err(NoReplayKey);
    }
    let signature = if p256 {
        low_s_p256(&signature).unwrap_or(signature)
    } else {
        signature
    };
    Ok(VpReplayKey {
        digest: Sha256::digest(signature).into(),
    })
}

/// Whether a Data Integrity `proof` names a suite signed with P-256 ECDSA.
fn names_p256_suite(proof: &Value) -> bool {
    let text = |name: &str| {
        proof
            .get(name)
            .and_then(Value::as_str)
    };
    matches!(text("cryptosuite"), Some("ecdsa-rdfc-2019" | "ecdsa-jcs-2019"))
        || text("type") == Some("EcdsaSecp256r1Signature2019")
}

/// The JOSE header and signature bytes of a compact JWS, detached or not.
fn jws_parts(jws: &str) -> Option<(Value, Vec<u8>)> {
    let mut segments = jws.split('.');
    let (Some(header), Some(_), Some(signature), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return None;
    };
    let header = serde_json::from_slice(&base64url(header)?).ok()?;
    Some((header, base64url(signature)?))
}

fn base64url(segment: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .ok()
}

/// The low-S form of a 64-byte P-256 signature; `None` when it is not one.
fn low_s_p256(signature: &[u8]) -> Option<Vec<u8>> {
    let signature = p256::ecdsa::Signature::from_slice(signature).ok()?;
    Some(
        signature
            .normalize_s()
            .unwrap_or(signature)
            .to_bytes()
            .to_vec(),
    )
}

/// The proofs one claim recorded. [`VpReplay::release`] takes it to forget
/// them; dropping it keeps them recorded.
#[derive(Debug)]
pub struct VpAdmission {
    keys: Vec<[u8; 32]>,
}

/// Why a claim of a request's presentation proofs was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpRefusal {
    /// A proof is already recorded and has not expired.
    Duplicate,
    /// The single-use store could not record (503).
    Unavailable,
    /// This node holds as many records as the total limit allows (503).
    TotalLimit,
    /// The holder is over its own limit (429).
    HolderLimit,
}

impl VpRefusal {
    pub fn refusal_reason(self) -> VpRefusalReason {
        match self {
            Self::Duplicate => VpRefusalReason::Replay,
            Self::Unavailable => VpRefusalReason::StoreUnavailable,
            Self::TotalLimit => VpRefusalReason::LimitTotal,
            Self::HolderLimit => VpRefusalReason::LimitHolder,
        }
    }
}

/// Why an agent presentation was refused, as counted by
/// `vp_presentation_refused_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpRefusalReason {
    Replay,
    DomainMissing,
    DomainWrong,
    DomainLabel,
    Lifetime,
    StoreUnavailable,
    LimitTotal,
    LimitHolder,
}

impl VpRefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replay => "replay",
            Self::DomainMissing => "domain_missing",
            Self::DomainWrong => "domain_wrong",
            Self::DomainLabel => "domain_label",
            Self::Lifetime => "lifetime",
            Self::StoreUnavailable => "store_unavailable",
            Self::LimitTotal => "limit_total",
            Self::LimitHolder => "limit_holder",
        }
    }
}

impl From<crate::identity::VpDomainRefusal> for VpRefusalReason {
    fn from(refusal: crate::identity::VpDomainRefusal) -> Self {
        use crate::identity::VpDomainRefusal;
        match refusal {
            VpDomainRefusal::Missing => Self::DomainMissing,
            VpDomainRefusal::Label => Self::DomainLabel,
            VpDomainRefusal::Unparseable | VpDomainRefusal::Wrong => Self::DomainWrong,
        }
    }
}

impl VpRefusalReason {
    /// The reason a verification failed with `error`, when it failed for the
    /// presentation's receiver or lifetime.
    pub fn of(error: &anyhow::Error) -> Option<Self> {
        if let Some(refusal) = error.downcast_ref::<crate::identity::VpDomainRefusal>() {
            return Some((*refusal).into());
        }
        error
            .is::<super::verifier::VpLifetimeRefusal>()
            .then_some(Self::Lifetime)
    }
}

/// Counts an agent presentation refused on `flow` for `reason`.
pub fn track_refusal(
    flow: &'static str,
    reason: VpRefusalReason,
) {
    crate::metrics::backends::prometheus::track_vp_presentation_refused(flow, reason.as_str());
}

/// Counts a verification on `flow` that failed with `error`, when it failed
/// for the presentation's receiver or lifetime.
pub fn track_verify_refusal(
    flow: &'static str,
    error: &anyhow::Error,
) {
    if let Some(reason) = VpRefusalReason::of(error) {
        track_refusal(flow, reason);
    }
}

/// A request admitted with the proofs of the presentations it carries. A
/// request that carries none holds an empty admission, which releases
/// nothing. Clones share the admission, which is released at most once.
#[derive(Clone, Debug)]
pub struct Admitted(Arc<Mutex<Option<VpAdmission>>>);

impl Admitted {
    /// Forgets the proofs this admission recorded, so the caller can present
    /// them again.
    pub fn release(&self) {
        let admission = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let (Some(admission), Some(replay)) = (admission, global()) {
            replay.release(admission);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }
}

/// Claims the proofs of `presented` once for the request, counting a refusal
/// on `flow`. A request that presented nothing is admitted without a claim.
pub async fn admit(
    flow: &'static str,
    presented: &Presented,
) -> Result<Admitted, VpRefusal> {
    let Some(holder) = presented
        .holder
        .as_deref()
        .filter(|_| !presented.keys.is_empty())
    else {
        return Ok(Admitted(Arc::new(Mutex::new(None))));
    };
    let Some(replay) = global() else {
        tracing::error!("Refusing an agent presentation: the replay record is not open");
        track_refusal(flow, VpRefusalReason::StoreUnavailable);
        return Err(VpRefusal::Unavailable);
    };
    let admission = replay
        .claim(flow, &presented.keys, holder)
        .await?;
    Ok(Admitted(Arc::new(Mutex::new(Some(admission)))))
}

static REPLAY: OnceLock<VpReplay> = OnceLock::new();

/// Opens this process's replay record. It is opened once; later calls keep it.
pub fn install() {
    REPLAY.get_or_init(|| VpReplay::new(VpReplayLimits::default()));
}

#[cfg(not(test))]
fn global() -> Option<&'static VpReplay> {
    REPLAY.get()
}

/// Tests share one replay record, opened on first use.
#[cfg(test)]
fn global() -> Option<&'static VpReplay> {
    Some(REPLAY.get_or_init(|| VpReplay::new(VpReplayLimits::default())))
}

/// How many proof records this node holds at once, and how many one holder
/// may claim within [`HOLDER_WINDOW_SECS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VpReplayLimits {
    pub total: usize,
    pub per_holder: usize,
}

impl Default for VpReplayLimits {
    fn default() -> Self {
        Self {
            total: 250_000,
            per_holder: 25_000,
        }
    }
}

pub struct VpReplay {
    limits: VpReplayLimits,
    budget: Mutex<Budget>,
}

/// A claim's reserved keys, of which the first `recorded` are in the store.
/// Dropped before the claim completes, as when its future is cancelled, it
/// forgets those records and unreserves the keys.
struct PendingClaim<'a> {
    replay: &'a VpReplay,
    keys: Vec<[u8; 32]>,
    recorded: usize,
}

impl Drop for PendingClaim<'_> {
    fn drop(&mut self) {
        if !self.keys.is_empty() {
            self.replay
                .forget(&self.keys[..self.recorded], &self.keys);
        }
    }
}

impl VpReplay {
    pub fn new(limits: VpReplayLimits) -> Self {
        Self {
            limits,
            budget: Mutex::new(Budget::default()),
        }
    }

    /// Records each of `keys` once for `holder`, counting a refusal on `flow`.
    /// Admitted only when every key is a first use; otherwise nothing stays
    /// recorded.
    pub async fn claim(
        &self,
        flow: &'static str,
        keys: &[VpReplayKey],
        holder: &str,
    ) -> Result<VpAdmission, VpRefusal> {
        self.claim_at(flow, keys, holder, unix_now())
            .await
    }

    pub(crate) async fn claim_at(
        &self,
        flow: &'static str,
        keys: &[VpReplayKey],
        holder: &str,
        now: u64,
    ) -> Result<VpAdmission, VpRefusal> {
        let outcome = self
            .claim_keys(keys, holder, now)
            .await;
        if let Err(refusal) = outcome {
            track_refusal(flow, refusal.refusal_reason());
        }
        outcome
    }

    async fn claim_keys(
        &self,
        keys: &[VpReplayKey],
        holder: &str,
        now: u64,
    ) -> Result<VpAdmission, VpRefusal> {
        let keys = deduplicate(keys);
        if keys.is_empty() {
            tracing::error!("Refusing an agent presentation with no proof to record");
            return Err(VpRefusal::Unavailable);
        }
        let Some(expires_at) = now.checked_add(RECORD_SECS) else {
            tracing::error!("Refusing an agent presentation: its record expiry is out of range");
            return Err(VpRefusal::Unavailable);
        };
        let store = match single_use::global() {
            Ok(store) => store,
            Err(error) => {
                tracing::error!(%error, "Refusing an agent presentation: the single-use store is not open");
                return Err(VpRefusal::Unavailable);
            }
        };
        let holder: [u8; 32] = Sha256::digest(holder.as_bytes()).into();
        self.reserve(&keys, &holder, now, expires_at)?;
        let mut pending = PendingClaim {
            replay: self,
            keys,
            recorded: 0,
        };
        while pending.recorded < pending.keys.len() {
            let digest = pending.keys[pending.recorded];
            match store
                .record_unique(Namespace::VpProof, &digest, expires_at, now)
                .await
            {
                Ok(true) => pending.recorded += 1,
                Ok(false) => return Err(VpRefusal::Duplicate),
                Err(error) => {
                    tracing::error!(%error, "Refusing an agent presentation the single-use store could not record");
                    return Err(VpRefusal::Unavailable);
                }
            }
        }
        Ok(VpAdmission {
            keys: std::mem::take(&mut pending.keys),
        })
    }

    /// Forgets the proofs `admission` recorded, so their next use is a first
    /// use.
    pub fn release(
        &self,
        admission: VpAdmission,
    ) {
        self.forget(&admission.keys, &admission.keys);
    }

    /// Forgets `recorded` in the store, then unreserves `reserved`.
    fn forget(
        &self,
        recorded: &[[u8; 32]],
        reserved: &[[u8; 32]],
    ) {
        if let Ok(store) = single_use::global() {
            for digest in recorded {
                store.forget_in_background(Namespace::VpProof, digest);
            }
        }
        self.unreserve(reserved);
    }

    /// Counts `keys` against the limits for `holder`, or refuses them all.
    fn reserve(
        &self,
        keys: &[[u8; 32]],
        holder: &[u8; 32],
        now: u64,
        expires_at: u64,
    ) -> Result<(), VpRefusal> {
        let mut budget = self.lock();
        budget.prune(now, PRUNE_PER_CLAIM.saturating_add(keys.len()));
        let mut refused = budget.refusal(keys, holder, self.limits);
        if matches!(refused, Some(VpRefusal::TotalLimit | VpRefusal::HolderLimit)) {
            budget.prune(now, usize::MAX);
            refused = budget.refusal(keys, holder, self.limits);
        }
        if refused.is_none() {
            for digest in keys {
                budget.insert(digest, expires_at, holder, now);
            }
        }
        budget.publish();
        refused.map_or(Ok(()), Err)
    }

    fn unreserve(
        &self,
        keys: &[[u8; 32]],
    ) {
        let mut budget = self.lock();
        for digest in keys {
            budget.forget(digest);
        }
        budget.publish();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Budget> {
        self.budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Each proof digest once.
fn deduplicate(keys: &[VpReplayKey]) -> Vec<[u8; 32]> {
    let mut digests: Vec<[u8; 32]> = keys
        .iter()
        .map(|key| key.digest)
        .collect();
    digests.sort_unstable();
    digests.dedup();
    digests
}

/// This node's count of live proof records, and of each holder's claims
/// within [`HOLDER_WINDOW_SECS`]. Holders are counted by the SHA-256 of their
/// identifier.
#[derive(Default)]
struct Budget {
    expiries: HashMap<[u8; 32], u64>,
    by_expiry: BTreeSet<(u64, [u8; 32])>,
    windows: HashMap<[u8; 32], ([u8; 32], u64)>,
    by_window_end: BTreeSet<(u64, [u8; 32])>,
    per_holder: HashMap<[u8; 32], usize>,
}

impl Budget {
    /// Why claiming `keys` for `holder` is refused, if it is.
    fn refusal(
        &self,
        keys: &[[u8; 32]],
        holder: &[u8; 32],
        limits: VpReplayLimits,
    ) -> Option<VpRefusal> {
        if keys.iter().any(|digest| {
            self.expiries
                .contains_key(digest)
        }) {
            Some(VpRefusal::Duplicate)
        } else if self.expiries.len() + keys.len() > limits.total {
            Some(VpRefusal::TotalLimit)
        } else if self.claims_of(holder) + keys.len() > limits.per_holder {
            Some(VpRefusal::HolderLimit)
        } else {
            None
        }
    }

    fn claims_of(
        &self,
        holder: &[u8; 32],
    ) -> usize {
        self.per_holder
            .get(holder)
            .copied()
            .unwrap_or(0)
    }

    fn insert(
        &mut self,
        digest: &[u8; 32],
        expires_at: u64,
        holder: &[u8; 32],
        now: u64,
    ) {
        self.forget(digest);
        let window_ends = now.saturating_add(HOLDER_WINDOW_SECS);
        self.expiries
            .insert(*digest, expires_at);
        self.by_expiry
            .insert((expires_at, *digest));
        self.windows
            .insert(*digest, (*holder, window_ends));
        self.by_window_end
            .insert((window_ends, *digest));
        *self
            .per_holder
            .entry(*holder)
            .or_default() += 1;
    }

    /// Drops up to `limit` records expired at `now` and up to `limit` claims
    /// whose window ended. Any left over are dropped by later claims.
    fn prune(
        &mut self,
        now: u64,
        limit: usize,
    ) {
        for _ in 0..limit {
            match self.by_expiry.first() {
                Some(&(expires_at, digest)) if expires_at <= now => self.forget_record(&digest),
                _ => break,
            }
        }
        for _ in 0..limit {
            match self.by_window_end.first() {
                Some(&(window_ends, digest)) if window_ends <= now => self.forget_window(&digest),
                _ => break,
            }
        }
    }

    fn forget(
        &mut self,
        digest: &[u8; 32],
    ) {
        self.forget_record(digest);
        self.forget_window(digest);
    }

    fn forget_record(
        &mut self,
        digest: &[u8; 32],
    ) {
        if let Some(expires_at) = self.expiries.remove(digest) {
            self.by_expiry
                .remove(&(expires_at, *digest));
        }
    }

    fn forget_window(
        &mut self,
        digest: &[u8; 32],
    ) {
        let Some((holder, window_ends)) = self.windows.remove(digest) else {
            return;
        };
        self.by_window_end
            .remove(&(window_ends, *digest));
        if let Some(count) = self
            .per_holder
            .get_mut(&holder)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_holder
                    .remove(&holder);
            }
        }
    }

    fn publish(&self) {
        crate::metrics::backends::prometheus::set_vp_proof_records(
            i64::try_from(self.expiries.len()).unwrap_or(i64::MAX),
        );
    }
}

fn unix_now() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::single_use::{SingleUseStore, ThreadStoreGuard, use_on_this_thread};
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn key(byte: u8) -> VpReplayKey {
        VpReplayKey { digest: [byte; 32] }
    }

    fn replay(
        total: usize,
        per_holder: usize,
    ) -> VpReplay {
        VpReplay::new(VpReplayLimits { total, per_holder })
    }

    fn own_store() -> ThreadStoreGuard {
        use_on_this_thread(Some(SingleUseStore::in_memory()))
    }

    async fn claim(
        replay: &VpReplay,
        keys: &[VpReplayKey],
        holder: &str,
        now: u64,
    ) -> Result<Vec<[u8; 32]>, VpRefusal> {
        replay
            .claim_at(FLOW_ACCESS_POINT, keys, holder, now)
            .await
            .map(|admission| admission.keys)
    }

    #[tokio::test]
    async fn a_proof_is_admitted_once_and_refused_as_a_duplicate_after() {
        let _store = own_store();
        let replay = replay(10, 10);

        assert_eq!(claim(&replay, &[key(1)], "did:example:a", NOW).await, Ok(vec![[1; 32]]));
        assert_eq!(claim(&replay, &[key(1)], "did:example:b", NOW + 1).await, Err(VpRefusal::Duplicate));
    }

    #[tokio::test]
    async fn a_released_claim_is_admitted_again() {
        let _store = own_store();
        let replay = replay(10, 10);
        let admission = replay
            .claim_at(FLOW_ACCESS_POINT, &[key(2)], "did:example:a", NOW)
            .await
            .expect("first use");

        replay.release(admission);

        assert_eq!(claim(&replay, &[key(2)], "did:example:a", NOW).await, Ok(vec![[2; 32]]));
    }

    #[tokio::test]
    async fn a_holder_over_its_limit_is_refused_until_its_window_ends() {
        let _store = own_store();
        let replay = replay(10, 2);

        assert_eq!(claim(&replay, &[key(1), key(2)], "did:example:a", NOW).await, Ok(vec![[1; 32], [2; 32]]));
        assert_eq!(claim(&replay, &[key(3)], "did:example:a", NOW + 1).await, Err(VpRefusal::HolderLimit));
        assert_eq!(claim(&replay, &[key(3)], "did:example:b", NOW + 1).await, Ok(vec![[3; 32]]));
        assert_eq!(
            claim(&replay, &[key(4)], "did:example:a", NOW + HOLDER_WINDOW_SECS).await,
            Ok(vec![[4; 32]])
        );
    }

    #[tokio::test]
    async fn a_full_record_is_refused_until_its_records_expire() {
        let _store = own_store();
        let replay = replay(2, 10);

        assert_eq!(claim(&replay, &[key(1)], "did:example:a", NOW).await, Ok(vec![[1; 32]]));
        assert_eq!(claim(&replay, &[key(2)], "did:example:b", NOW).await, Ok(vec![[2; 32]]));
        assert_eq!(claim(&replay, &[key(3)], "did:example:c", NOW + 1).await, Err(VpRefusal::TotalLimit));
        assert_eq!(claim(&replay, &[key(3)], "did:example:c", NOW + RECORD_SECS).await, Ok(vec![[3; 32]]));
    }

    #[tokio::test]
    async fn a_proof_repeated_in_one_claim_is_recorded_once() {
        let _store = own_store();
        let replay = replay(10, 1);

        assert_eq!(claim(&replay, &[key(5), key(5)], "did:example:a", NOW).await, Ok(vec![[5; 32]]));
    }

    #[tokio::test]
    async fn a_claim_dropped_before_it_completes_leaves_nothing_recorded() {
        let _store = own_store();
        let replay = replay(10, 10);
        let holder: [u8; 32] = Sha256::digest(b"did:example:a").into();
        let store = single_use::global().expect("the thread's store");
        for (byte, recorded) in [(6_u8, 0_usize), (7, 1)] {
            let digest = [byte; 32];
            replay
                .reserve(&[digest], &holder, NOW, NOW + RECORD_SECS)
                .expect("reserved");
            if recorded == 1 {
                assert_eq!(
                    store
                        .record_unique(Namespace::VpProof, &digest, NOW + RECORD_SECS, NOW)
                        .await
                        .ok(),
                    Some(true)
                );
            }

            drop(PendingClaim {
                replay: &replay,
                keys: vec![digest],
                recorded,
            });

            assert_eq!(claim(&replay, &[key(byte)], "did:example:a", NOW).await, Ok(vec![digest]));
        }
    }

    #[test]
    fn a_proof_without_a_signature_has_no_replay_key() {
        for proof in [
            json!({}),
            json!({ "proofValue": "" }),
            json!({ "proofValue": "z" }),
            json!({ "proofValue": "z0OIl" }),
            json!({ "proofValue": 7 }),
            json!({ "jws": "" }),
            json!({ "jws": "e30..AAAA.extra" }),
        ] {
            assert_eq!(replay_key(&proof), Err(NoReplayKey), "{proof}");
        }
    }

    #[tokio::test]
    async fn a_proof_value_encoded_again_is_refused_as_a_duplicate() {
        let _store = own_store();
        let replay = replay(10, 10);
        let signature = [9_u8; 64];
        let base58 = json!({ "proofValue": multibase::encode(multibase::Base::Base58Btc, signature) });
        let base64url = json!({ "proofValue": multibase::encode(multibase::Base::Base64Url, signature) });
        assert_ne!(base58, base64url);

        let first = replay_key(&base58).expect("keyed");
        let second = replay_key(&base64url).expect("keyed");

        assert_eq!(first, second);
        assert_eq!(claim(&replay, &[first], "did:example:a", NOW).await, Ok(vec![first.digest]));
        assert_eq!(claim(&replay, &[second], "did:example:a", NOW).await, Err(VpRefusal::Duplicate));
    }

    #[test]
    fn a_jws_proof_is_keyed_by_its_signature_bytes() {
        use base64::Engine;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let signature = [3_u8; 64];
        let jws = format!("{}..{}", encode(br#"{"alg":"EdDSA","b64":false}"#), encode(&signature));
        let proof_value = multibase::encode(multibase::Base::Base58Btc, signature);

        assert_eq!(replay_key(&json!({ "jws": jws })), replay_key(&json!({ "proofValue": proof_value })));
    }

    #[test]
    fn a_p256_signature_and_its_high_s_twin_have_one_replay_key() {
        use p256::ecdsa::signature::Signer;
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[7_u8; 32]).expect("a P-256 key");
        let signature: p256::ecdsa::Signature = signing_key.sign(b"presentation");
        let low = signature
            .normalize_s()
            .unwrap_or(signature);
        let (r, s) = low.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r, -s).expect("a high-S signature");
        assert_ne!(low, high);
        let proof = |signature: &p256::ecdsa::Signature| {
            json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "ecdsa-rdfc-2019",
                "proofValue": multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()),
            })
        };

        assert_eq!(replay_key(&proof(&low)), replay_key(&proof(&high)));
    }

    #[test]
    fn a_presentation_with_more_proofs_than_the_limit_is_refused() {
        assert_eq!(check_proof_count(1), Ok(()));
        assert_eq!(check_proof_count(MAX_PRESENTATION_PROOFS), Ok(()));
        assert_eq!(check_proof_count(MAX_PRESENTATION_PROOFS + 1), Err(TooManyProofs));
        assert_eq!(
            TooManyProofs.to_string(),
            format!("the presentation carries more than {MAX_PRESENTATION_PROOFS} proofs")
        );
    }
}
