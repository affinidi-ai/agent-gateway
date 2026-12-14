//! Single use of agent presentations. Each admitted presentation proof is
//! recorded in the single-use store for [`RECORD_SECS`] from its claim, longer
//! than any proof verified at the claim stays valid, so the same proof is
//! refused when it is presented again. Claims are bounded by a total limit,
//! with a part of it reserved for each flow, and a per-caller limit counted
//! against a [`ClaimBucket`], all counted on this node, and are refused while
//! the single-use store does not hold its journals.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use chrono::Utc;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::verifier::VP_CLOCK_SKEW_SECONDS;
use super::vp_issuer::VP_LIFETIME_MINUTES;
use crate::storage::single_use::{self, Namespace};

/// How long a claim counts against its bucket's limit.
pub(crate) const BUCKET_WINDOW_SECS: u64 = 420;

/// How long a caller refused because the record cannot take claims is told to
/// wait: how often a node waiting for the single-use journals tries to take
/// them over.
pub(crate) const UNAVAILABLE_RETRY_SECS: u64 = 5;

/// How often expired records and ended windows are dropped and the record
/// count is published, beside the pruning each claim does.
const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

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

/// The tag that starts the key of every unauthenticated [`ClaimBucket`].
const UNAUTHENTICATED_TAG: &str = "unauthenticated\0";

/// The flow a claim counts against, with its reservation of the total limit.
/// A flow label outside the four counts as an Access Point claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowShare {
    AccessPoint,
    FabricRequest,
    FabricAnswer,
    Sts,
}

impl FlowShare {
    fn of(flow: &str) -> Self {
        match flow {
            FLOW_FABRIC_REQUEST => Self::FabricRequest,
            FLOW_FABRIC_ANSWER => Self::FabricAnswer,
            FLOW_STS => Self::Sts,
            _ => Self::AccessPoint,
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    const ALL: [Self; 4] = [Self::AccessPoint, Self::FabricRequest, Self::FabricAnswer, Self::Sts];

    /// The part of `total` reserved for this flow: a fifth for Access Points
    /// and a tenth for each Fabric flow and the token exchange. The other half
    /// is shared, so a flow can go past its reservation while the others'
    /// unused reservations stay free, and a flood on one flow cannot refuse
    /// another that is within its own.
    fn reserved(
        self,
        total: usize,
    ) -> usize {
        match self {
            Self::AccessPoint => total / 5,
            Self::FabricRequest | Self::FabricAnswer | Self::Sts => total / 10,
        }
    }
}

/// Who a claim counts against for the per-caller limit: a caller this gateway
/// authenticated, never the presentation's holder DID, which a caller mints
/// freely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimBucket {
    /// A caller source authentication identified on one surface, by the
    /// surface and its
    /// [`crate::source_auth::AuthenticatedIdentity::principal_key`], so a
    /// caller of another surface naming the same principal has its own count.
    Caller(String),
    /// The paired peer gateway a Fabric message came from or answered from,
    /// by the id of its Remote gateway record, so its requests and its
    /// answers each count against a limit of their own; by the sending
    /// Connection Point DID when no record is found for it.
    Peer(String),
    /// The token exchange client that authenticated.
    Client(String),
    /// No caller this gateway authenticated at the Access Point of one
    /// surface: one bucket per flow and surface, shared by every such caller
    /// of that surface, so another surface's callers have their own count.
    UnauthenticatedAt(String),
    /// No caller this gateway authenticated and no surface to count them
    /// under: one bucket per flow, shared by every such caller on this node.
    Unauthenticated,
}

impl ClaimBucket {
    /// The bucket of the caller source authentication identified at an Access
    /// Point of `surface_id`, whose DID Auth method lists `allowed_dids`. A DID
    /// Auth caller whose DID that list names is counted on its own; any other
    /// shares the unauthenticated bucket, since a surface with no
    /// `allowed_dids` admits any DID it controls. A token of this gateway's own
    /// Resource Server is counted against the token exchange client named in
    /// its `client_id`, since its `sub` can be a holder DID the client
    /// presented; without one it shares the unauthenticated bucket.
    pub fn of_caller(
        identity: Option<&crate::source_auth::AuthenticatedIdentity>,
        surface_id: &str,
        allowed_dids: &[String],
    ) -> Self {
        use crate::source_auth::AuthenticatedIdentity;
        match identity {
            Some(identity @ AuthenticatedIdentity::DidAuth { did })
                if allowed_dids
                    .iter()
                    .any(|allowed| allowed.trim() == did) =>
            {
                Self::Caller(format!("{surface_id}\0{}", identity.principal_key()))
            }
            None | Some(AuthenticatedIdentity::DidAuth { .. }) => Self::UnauthenticatedAt(surface_id.to_string()),
            Some(AuthenticatedIdentity::JwtBearer { strategy_id: None, claims, .. }) => claims
                .get("client_id")
                .and_then(Value::as_str)
                .filter(|client_id| !client_id.is_empty())
                .map_or_else(
                    || Self::UnauthenticatedAt(surface_id.to_string()),
                    |client_id| Self::Caller(format!("{surface_id}\0rs-client:{client_id}")),
                ),
            Some(identity) => Self::Caller(format!("{surface_id}\0{}", identity.principal_key())),
        }
    }

    /// The bucket of the peer gateway keyed `peer` (its Remote gateway record
    /// id, or its Connection Point DID when no record is found); the
    /// unauthenticated bucket when there is no peer.
    pub fn of_peer(peer: Option<&str>) -> Self {
        peer.map_or(Self::Unauthenticated, |peer| Self::Peer(peer.to_string()))
    }

    /// The key claims on `flow` are counted under, tagged by kind so no caller
    /// name can stand for a peer, a client or the unauthenticated bucket.
    fn key(
        &self,
        flow: &str,
    ) -> String {
        match self {
            Self::Caller(caller) => format!("caller\0{caller}"),
            Self::Peer(peer) => format!("peer\0{flow}\0{peer}"),
            Self::Client(client) => format!("client\0{client}"),
            Self::UnauthenticatedAt(surface) => {
                format!("{UNAUTHENTICATED_TAG}{}\0{surface}", FlowShare::of(flow).index())
            }
            Self::Unauthenticated => format!("{UNAUTHENTICATED_TAG}{}", FlowShare::of(flow).index()),
        }
    }
}

/// Whether a claim on `flow` counted against the bucket keyed `bucket` counts
/// against the unauthenticated Access Point cap
/// ([`VpReplayLimits::unauthenticated_access_point_cap`]).
fn counts_as_unauthenticated_access_point(
    flow: FlowShare,
    bucket: &str,
) -> bool {
    flow == FlowShare::AccessPoint && bucket.starts_with(UNAUTHENTICATED_TAG)
}

/// The replay key of one presentation proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VpReplayKey {
    digest: [u8; 32],
}

/// The proofs of the presentations a verify result covers, and the first
/// holder added. `not_keyable` is set when
/// any proof is in a format whose signature can be encoded again, so no key
/// identifies it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Presented {
    holder: Option<String>,
    keys: Vec<VpReplayKey>,
    not_keyable: bool,
}

impl Presented {
    /// `proofs` holds the [`replay_key`] of each holder proof, `None` for one
    /// that is not keyable.
    pub fn new(
        holder: &str,
        proofs: Vec<Option<VpReplayKey>>,
    ) -> Self {
        Self {
            holder: Some(holder.to_string()),
            not_keyable: proofs
                .iter()
                .any(Option::is_none),
            keys: proofs
                .into_iter()
                .flatten()
                .collect(),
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
        self.not_keyable |= other.not_keyable;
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
/// An ECDSA signature is keyed in its low-S form, since its high-S twin
/// verifies too. `None` when the proof's format can encode one signature more
/// than one way (a proof carrying both `proofValue` and `jws`, `ecdsa-sd-2023`,
/// P-384, RSA, EIP-712 and any format not listed in [`canonical_signature`]).
pub fn replay_key(proof: &Value) -> Result<Option<VpReplayKey>, NoReplayKey> {
    let (signature, jws_alg) = match (proof.get("proofValue"), proof.get("jws")) {
        (Some(_), Some(_)) => return Ok(None),
        (Some(_), None) if proof.get("type").is_some() && keyed_form(proof, None).is_none() => return Ok(None),
        (Some(proof_value), None) => (
            proof_value
                .as_str()
                .and_then(|value| multibase::decode(value).ok())
                .map(|(_, bytes)| bytes)
                .ok_or(NoReplayKey)?,
            None,
        ),
        (None, jws) => {
            let (header, signature) = jws
                .and_then(Value::as_str)
                .and_then(jws_parts)
                .ok_or(NoReplayKey)?;
            let alg = header
                .get("alg")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            (signature, Some(alg))
        }
    };
    if signature.is_empty() {
        return Err(NoReplayKey);
    }
    Ok(canonical_signature(proof, signature, jws_alg.as_deref()).map(|signature| VpReplayKey {
        digest: Sha256::digest(signature).into(),
    }))
}

/// The one encoding of `signature` its proof's format allows, `None` when the
/// format is not one the gateway keys. `jws_alg` is the `alg` of a `jws`
/// proof's header, `None` for a `proofValue` proof.
fn canonical_signature(
    proof: &Value,
    signature: Vec<u8>,
    jws_alg: Option<&str>,
) -> Option<Vec<u8>> {
    match keyed_form(proof, jws_alg)? {
        KeyedForm::AsIs => Some(signature),
        KeyedForm::LowSP256 => low_s_p256(&signature),
        KeyedForm::LowSSecp256k1 => low_s_secp256k1(&signature),
    }
}

/// How a keyed format's signature bytes are made canonical.
enum KeyedForm {
    AsIs,
    LowSP256,
    LowSSecp256k1,
}

/// The canonical form of the signature of a proof in a format the gateway
/// keys, `None` for any other format.
fn keyed_form(
    proof: &Value,
    jws_alg: Option<&str>,
) -> Option<KeyedForm> {
    let text = |name: &str| {
        proof
            .get(name)
            .and_then(Value::as_str)
    };
    match (text("type")?, text("cryptosuite"), jws_alg) {
        ("DataIntegrityProof", Some("eddsa-rdfc-2022" | "eddsa-jcs-2022" | "mldsa87-jcs-2024"), None)
        | ("Ed25519Signature2020", None, None)
        | ("Ed25519Signature2018" | "JsonWebSignature2020", None, Some("EdDSA")) => Some(KeyedForm::AsIs),
        ("DataIntegrityProof", Some("ecdsa-rdfc-2019" | "ecdsa-jcs-2019"), None)
        | ("EcdsaSecp256r1Signature2019", None, None | Some("ES256"))
        | ("Ed25519Signature2018" | "JsonWebSignature2020", None, Some("ES256")) => Some(KeyedForm::LowSP256),
        ("EcdsaSecp256k1Signature2019", None, None | Some("ES256K"))
        | ("JsonWebSignature2020", None, Some("ES256K")) => Some(KeyedForm::LowSSecp256k1),
        _ => None,
    }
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

/// The low-S form of a 64-byte secp256k1 signature; `None` when it is not one.
fn low_s_secp256k1(signature: &[u8]) -> Option<Vec<u8>> {
    let signature = k256::ecdsa::Signature::from_slice(signature).ok()?;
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
    /// The claim's flow is past its reservation and the total limit has no
    /// room left beside the other flows' unused reservations, or an
    /// unauthenticated Access Point claim finds the cap those claims share on
    /// this node full (503).
    TotalLimit,
    /// The claim's [`ClaimBucket`] is over its own limit (429).
    CallerLimit,
    /// A proof is in a format whose signature can be encoded again, so no
    /// replay key identifies it.
    Unsupported,
}

impl VpRefusal {
    pub fn refusal_reason(self) -> VpRefusalReason {
        match self {
            Self::Duplicate => VpRefusalReason::Replay,
            Self::Unavailable => VpRefusalReason::StoreUnavailable,
            Self::TotalLimit => VpRefusalReason::LimitTotal,
            Self::CallerLimit => VpRefusalReason::LimitCaller,
            Self::Unsupported => VpRefusalReason::Suite,
        }
    }

    /// The seconds after which a request refused for this reason may be
    /// tried again: the bucket window for a bucket over its limit, the life
    /// of a record for a full record, and [`UNAVAILABLE_RETRY_SECS`] for a
    /// record that cannot take claims. `None` for a refusal a retry does not
    /// clear.
    pub fn retry_after(self) -> Option<u64> {
        match self {
            Self::CallerLimit => Some(BUCKET_WINDOW_SECS),
            Self::TotalLimit => Some(RECORD_SECS),
            Self::Unavailable => Some(UNAVAILABLE_RETRY_SECS),
            Self::Duplicate | Self::Unsupported => None,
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
    LimitCaller,
    Suite,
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
            Self::LimitCaller => "limit_caller",
            Self::Suite => "suite",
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

/// Claims the proofs of `presented` once for the request, counted against
/// `bucket`, counting a refusal on `flow`. A request that presented nothing is
/// admitted without a claim; one that presented a proof no replay key
/// identifies is refused.
pub async fn admit(
    flow: &'static str,
    presented: &Presented,
    bucket: &ClaimBucket,
) -> Result<Admitted, VpRefusal> {
    if presented.not_keyable {
        track_refusal(flow, VpRefusalReason::Suite);
        return Err(VpRefusal::Unsupported);
    }
    if presented.holder.is_none() || presented.keys.is_empty() {
        return Ok(Admitted(Arc::new(Mutex::new(None))));
    }
    let Some(replay) = global() else {
        tracing::error!("Refusing an agent presentation: the replay record is not open");
        track_refusal(flow, VpRefusalReason::StoreUnavailable);
        return Err(VpRefusal::Unavailable);
    };
    let admission = replay
        .claim(flow, &presented.keys, &bucket.key(flow))
        .await?;
    Ok(Admitted(Arc::new(Mutex::new(Some(admission)))))
}

static REPLAY: OnceLock<VpReplay> = OnceLock::new();

/// Opens this process's replay record and, inside a runtime, starts dropping
/// its expired records every [`PRUNE_INTERVAL`], so the published record count
/// follows them without waiting for a claim. It is opened once, with `limits`;
/// later calls keep it.
pub fn install(
    limits: VpReplayLimits,
    store: Option<single_use::SingleUseStore>,
) {
    let mut opened = false;
    let replay = REPLAY.get_or_init(|| {
        opened = true;
        match store {
            Some(store) => VpReplay::with_store(limits, store),
            None => VpReplay::new(limits),
        }
    });
    if let (true, Ok(runtime)) = (opened, tokio::runtime::Handle::try_current()) {
        runtime.spawn(async move {
            let mut interval = tokio::time::interval(PRUNE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                replay.prune_expired(unix_now());
            }
        });
    }
}

#[cfg(not(test))]
fn global() -> Option<&'static VpReplay> {
    REPLAY.get()
}

#[cfg(test)]
thread_local! {
    static THREAD_REPLAY: std::cell::RefCell<Option<Option<&'static VpReplay>>> =
        const { std::cell::RefCell::new(None) };
}

/// The record [`use_limits_on_this_thread`] set on this thread, none after
/// [`use_no_record_on_this_thread`], or else the one every test shares, opened
/// on first use.
#[cfg(test)]
fn global() -> Option<&'static VpReplay> {
    THREAD_REPLAY
        .with(|replay| *replay.borrow())
        .unwrap_or_else(|| Some(REPLAY.get_or_init(|| VpReplay::new(VpReplayLimits::default()))))
}

/// Makes admissions on this thread use an empty record with `limits`, and an
/// empty single-use store the record keeps its proofs in, until the guard
/// drops. A current-thread runtime, the `#[tokio::test]` default, runs its
/// spawned tasks on the same thread, so they see it too. A release made after
/// the guard drops, or on another thread, goes to the shared record.
#[cfg(test)]
pub(crate) fn use_limits_on_this_thread(limits: VpReplayLimits) -> ThreadReplayGuard {
    let store = single_use::use_on_this_thread(Some(single_use::SingleUseStore::in_memory()));
    let replay: &'static VpReplay = Box::leak(Box::new(VpReplay::new(limits)));
    let mut guard = use_on_this_thread(Some(replay));
    guard.store = Some(store);
    guard
}

/// Makes admissions on this thread find no record open until the guard drops.
#[cfg(test)]
pub(crate) fn use_no_record_on_this_thread() -> ThreadReplayGuard {
    use_on_this_thread(None)
}

#[cfg(test)]
fn use_on_this_thread(replay: Option<&'static VpReplay>) -> ThreadReplayGuard {
    let previous = THREAD_REPLAY.with(|current| current.replace(Some(replay)));
    ThreadReplayGuard { previous, store: None }
}

#[cfg(test)]
pub(crate) struct ThreadReplayGuard {
    previous: Option<Option<&'static VpReplay>>,
    store: Option<single_use::ThreadStoreGuard>,
}

#[cfg(test)]
impl Drop for ThreadReplayGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        THREAD_REPLAY.with(|current| current.replace(previous));
    }
}

/// The proofs of a presentation `holder` signed that no other presentation of
/// any test shares.
#[cfg(test)]
pub(crate) fn fresh_presented(holder: &str) -> Presented {
    let signature: Vec<u8> = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()]
        .iter()
        .flat_map(|id| id.as_bytes().to_vec())
        .collect();
    let proof = serde_json::json!({
        "type": "Ed25519Signature2020",
        "proofValue": multibase::encode(multibase::Base::Base58Btc, signature),
    });
    Presented::new(holder, vec![replay_key(&proof).expect("a proof with a signature")])
}

/// How many proof records this node holds at once, part of them reserved for
/// each flow, and how many one [`ClaimBucket`] may claim within
/// [`BUCKET_WINDOW_SECS`]: `presentation_replay` in `gateway.json`, read at
/// startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VpReplayLimits {
    #[serde(rename = "max_records")]
    pub total: usize,
    #[serde(rename = "max_per_caller")]
    pub per_caller: usize,
}

impl Default for VpReplayLimits {
    fn default() -> Self {
        Self {
            total: 250_000,
            per_caller: 25_000,
        }
    }
}

impl VpReplayLimits {
    const MIN_TOTAL: usize = 10_000;
    const MAX_TOTAL: usize = 5_000_000;
    /// The unauthenticated Access Point cap is the Access Point reservation
    /// divided by this.
    const UNAUTHENTICATED_CAP_SHARE: usize = 2;
    /// An unauthenticated Access Point bucket may claim at most the cap
    /// divided by this within one window.
    const UNAUTHENTICATED_BUCKET_SHARE: usize = 10;

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// How many live records the Access Point claims of every unauthenticated
    /// bucket may hold at once on this node: half the Access Point
    /// reservation. These claims never take room from the shared half.
    fn unauthenticated_access_point_cap(&self) -> usize {
        FlowShare::AccessPoint.reserved(self.total) / Self::UNAUTHENTICATED_CAP_SHARE
    }

    /// How many claims one bucket may make within [`BUCKET_WINDOW_SECS`]: the
    /// per-caller limit, and for an unauthenticated Access Point bucket no
    /// more than a tenth of the unauthenticated Access Point cap, so one
    /// surface's anonymous callers cannot fill that cap alone.
    fn bucket_limit(
        &self,
        unauthenticated: bool,
    ) -> usize {
        if unauthenticated {
            self.per_caller
                .min(self.unauthenticated_access_point_cap() / Self::UNAUTHENTICATED_BUCKET_SHARE)
        } else {
            self.per_caller
        }
    }

    /// Refuses a total outside [`Self::MIN_TOTAL`] to [`Self::MAX_TOTAL`], and
    /// a per-caller limit of zero or one whose records alive at once exceed
    /// the Access Point reservation. An unauthenticated Access Point bucket
    /// has the lower limit of [`Self::bucket_limit`].
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(Self::MIN_TOTAL..=Self::MAX_TOTAL).contains(&self.total) {
            anyhow::bail!(
                "presentation_replay.max_records must be from {} to {}, not {}",
                Self::MIN_TOTAL,
                Self::MAX_TOTAL,
                self.total
            );
        }
        let windows_per_record = usize::try_from(RECORD_SECS.div_ceil(BUCKET_WINDOW_SECS))?;
        let most = FlowShare::AccessPoint.reserved(self.total) / windows_per_record;
        if self.per_caller == 0 || self.per_caller > most {
            anyhow::bail!(
                "presentation_replay.max_per_caller must be from 1 to {most} (a tenth of max_records), not {}",
                self.per_caller
            );
        }
        Ok(())
    }
}

/// `presentation_replay_store` in `gateway.json`: where the proofs of admitted
/// presentations are recorded. `SingleUse` follows the single-use store
/// (`single_use_store`, on disk unless it names DynamoDB), `Dynamodb` a table of its own, as `sts.mcp_replay` does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum PresentationReplayStore {
    SingleUse {},
    Dynamodb { table: String },
}

impl Default for PresentationReplayStore {
    fn default() -> Self {
        Self::SingleUse {}
    }
}

impl PresentationReplayStore {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::Dynamodb { table } if !single_use::is_valid_table_name(table) => anyhow::bail!(
                "presentation_replay_store.table must be a DynamoDB table name of 3 to 255 letters, digits, '_', '-' or '.'"
            ),
            _ => Ok(()),
        }
    }
}

pub struct VpReplay {
    limits: VpReplayLimits,
    budget: Mutex<Budget>,
    own_store: Option<Arc<single_use::SingleUseStore>>,
}

impl VpReplay {
    pub fn new(limits: VpReplayLimits) -> Self {
        Self {
            limits,
            budget: Mutex::new(Budget::default()),
            own_store: None,
        }
    }

    /// The record that keeps its proofs in `store` instead of the process's
    /// single-use store.
    pub fn with_store(
        limits: VpReplayLimits,
        store: single_use::SingleUseStore,
    ) -> Self {
        Self {
            own_store: Some(Arc::new(store)),
            ..Self::new(limits)
        }
    }

    fn store(&self) -> Result<Arc<single_use::SingleUseStore>, single_use::SingleUseError> {
        match &self.own_store {
            Some(store) => Ok(Arc::clone(store)),
            None => single_use::global(),
        }
    }

    /// Records each of `keys` once, counted against the bucket keyed `bucket`
    /// ([`ClaimBucket::key`]), counting a refusal on `flow`. Admitted only when
    /// every key is a first use; otherwise nothing stays recorded.
    pub async fn claim(
        &self,
        flow: &'static str,
        keys: &[VpReplayKey],
        bucket: &str,
    ) -> Result<VpAdmission, VpRefusal> {
        self.claim_at(flow, keys, bucket, unix_now())
            .await
    }

    pub(crate) async fn claim_at(
        &self,
        flow: &'static str,
        keys: &[VpReplayKey],
        bucket: &str,
        now: u64,
    ) -> Result<VpAdmission, VpRefusal> {
        let outcome = self
            .claim_keys(FlowShare::of(flow), keys, bucket, now)
            .await;
        if let Err(refusal) = outcome {
            track_refusal(flow, refusal.refusal_reason());
        }
        outcome
    }

    async fn claim_keys(
        &self,
        flow: FlowShare,
        keys: &[VpReplayKey],
        bucket: &str,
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
        let store = match self.store() {
            Ok(store) if store.holds_journals().await => store,
            Ok(_) => {
                tracing::error!("Refusing an agent presentation: the single-use store does not hold its journals");
                return Err(VpRefusal::Unavailable);
            }
            Err(error) => {
                tracing::error!(%error, "Refusing an agent presentation: the single-use store is not open");
                return Err(VpRefusal::Unavailable);
            }
        };
        let unauthenticated = counts_as_unauthenticated_access_point(flow, bucket);
        let bucket: [u8; 32] = Sha256::digest(bucket.as_bytes()).into();
        self.reserve(flow, unauthenticated, &keys, &bucket, now, expires_at)?;
        for (recorded, digest) in keys.iter().enumerate() {
            let refusal = match store
                .record_unique(Namespace::AgentPresentation, digest, expires_at, now)
                .await
            {
                Ok(true) => continue,
                Ok(false) => VpRefusal::Duplicate,
                Err(error) => {
                    tracing::error!(%error, "Refusing an agent presentation: its proof could not be recorded");
                    VpRefusal::Unavailable
                }
            };
            for digest in &keys[..recorded] {
                store.forget_in_background(Namespace::AgentPresentation, digest);
            }
            self.unreserve(&keys);
            return Err(refusal);
        }
        Ok(VpAdmission { keys })
    }

    /// Forgets the proofs `admission` recorded, so their next use is a first
    /// use.
    pub fn release(
        &self,
        admission: VpAdmission,
    ) {
        if let Ok(store) = self.store() {
            for digest in &admission.keys {
                store.forget_in_background(Namespace::AgentPresentation, digest);
            }
        }
        self.unreserve(&admission.keys);
    }

    /// Drops every record expired at `now` and every claim whose window ended,
    /// and publishes the record count.
    fn prune_expired(
        &self,
        now: u64,
    ) {
        let mut budget = self.lock();
        budget.prune(now, usize::MAX);
        budget.publish();
    }

    /// Records `keys` for `holder` on `flow` within the limits, or refuses
    /// them all. `unauthenticated` claims also count against the
    /// unauthenticated Access Point cap.
    fn reserve(
        &self,
        flow: FlowShare,
        unauthenticated: bool,
        keys: &[[u8; 32]],
        holder: &[u8; 32],
        now: u64,
        expires_at: u64,
    ) -> Result<(), VpRefusal> {
        let mut budget = self.lock();
        budget.prune(now, PRUNE_PER_CLAIM.saturating_add(keys.len()));
        let mut refused = budget.refusal(flow, unauthenticated, keys, holder, self.limits);
        if matches!(refused, Some(VpRefusal::TotalLimit | VpRefusal::CallerLimit)) {
            budget.prune(now, usize::MAX);
            refused = budget.refusal(flow, unauthenticated, keys, holder, self.limits);
        }
        if refused.is_none() {
            for digest in keys {
                budget.insert(flow, unauthenticated, digest, expires_at, holder, now);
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

/// This node's live proof records, each until its expiry with the flow it
/// counts against and whether it is an unauthenticated Access Point claim, the
/// count of each flow's records and of the unauthenticated Access Point
/// records, and the count of each [`ClaimBucket`]'s claims within
/// [`BUCKET_WINDOW_SECS`]. Buckets are counted by the SHA-256 of their key.
#[derive(Default)]
struct Budget {
    expiries: HashMap<[u8; 32], (u64, FlowShare, bool)>,
    by_expiry: BTreeSet<(u64, [u8; 32])>,
    per_flow: [usize; 4],
    unauthenticated_access_point: usize,
    windows: HashMap<[u8; 32], ([u8; 32], u64)>,
    by_window_end: BTreeSet<(u64, [u8; 32])>,
    per_caller: HashMap<[u8; 32], usize>,
}

impl Budget {
    /// Why claiming `keys` for `holder` on `flow` is refused, if it is. An
    /// `unauthenticated` claim past its bucket's limit is refused before the
    /// node-wide limits are checked, so one flooded bucket is refused on its
    /// own before it reaches the cap it shares.
    fn refusal(
        &self,
        flow: FlowShare,
        unauthenticated: bool,
        keys: &[[u8; 32]],
        holder: &[u8; 32],
        limits: VpReplayLimits,
    ) -> Option<VpRefusal> {
        let over_bucket_limit = self.claims_of(holder) + keys.len() > limits.bucket_limit(unauthenticated);
        if keys.iter().any(|digest| {
            self.expiries
                .contains_key(digest)
        }) {
            Some(VpRefusal::Duplicate)
        } else if unauthenticated && over_bucket_limit {
            Some(VpRefusal::CallerLimit)
        } else if self.over_unauthenticated_cap(unauthenticated, keys.len(), limits)
            || !self.has_room(flow, keys.len(), limits.total)
        {
            Some(VpRefusal::TotalLimit)
        } else if over_bucket_limit {
            Some(VpRefusal::CallerLimit)
        } else {
            None
        }
    }

    /// Whether `count` more `unauthenticated` Access Point records would go
    /// past the cap those records share.
    fn over_unauthenticated_cap(
        &self,
        unauthenticated: bool,
        count: usize,
        limits: VpReplayLimits,
    ) -> bool {
        unauthenticated
            && self
                .unauthenticated_access_point
                .saturating_add(count)
                > limits.unauthenticated_access_point_cap()
    }

    /// Whether `count` more records fit on `flow`: within its own reservation,
    /// or within `total` once every other flow's unused reservation is kept
    /// free.
    fn has_room(
        &self,
        flow: FlowShare,
        count: usize,
        total: usize,
    ) -> bool {
        let used = self.per_flow[flow.index()];
        if used.saturating_add(count) <= flow.reserved(total) {
            return true;
        }
        let held_for_others: usize = FlowShare::ALL
            .iter()
            .filter(|other| **other != flow)
            .map(|other| {
                other
                    .reserved(total)
                    .saturating_sub(self.per_flow[other.index()])
            })
            .sum();
        self.expiries
            .len()
            .saturating_add(count)
            .saturating_add(held_for_others)
            <= total
    }

    fn claims_of(
        &self,
        holder: &[u8; 32],
    ) -> usize {
        self.per_caller
            .get(holder)
            .copied()
            .unwrap_or(0)
    }

    fn insert(
        &mut self,
        flow: FlowShare,
        unauthenticated: bool,
        digest: &[u8; 32],
        expires_at: u64,
        holder: &[u8; 32],
        now: u64,
    ) {
        self.forget(digest);
        let window_ends = now.saturating_add(BUCKET_WINDOW_SECS);
        self.expiries
            .insert(*digest, (expires_at, flow, unauthenticated));
        self.by_expiry
            .insert((expires_at, *digest));
        self.per_flow[flow.index()] += 1;
        if unauthenticated {
            self.unauthenticated_access_point += 1;
        }
        self.windows
            .insert(*digest, (*holder, window_ends));
        self.by_window_end
            .insert((window_ends, *digest));
        *self
            .per_caller
            .entry(*holder)
            .or_default() += 1;
    }

    /// Drops up to `limit` records expired at `now` and up to `limit` claims
    /// whose window ended. Any left over are dropped by later claims or the
    /// next [`VpReplay::prune_expired`].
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
        if let Some((expires_at, flow, unauthenticated)) = self.expiries.remove(digest) {
            self.by_expiry
                .remove(&(expires_at, *digest));
            self.per_flow[flow.index()] = self.per_flow[flow.index()].saturating_sub(1);
            if unauthenticated {
                self.unauthenticated_access_point = self
                    .unauthenticated_access_point
                    .saturating_sub(1);
            }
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
            .per_caller
            .get_mut(&holder)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_caller
                    .remove(&holder);
            }
        }
    }

    /// The record count published as `agent_gateway_vp_proof_records`.
    fn published_count(&self) -> i64 {
        i64::try_from(self.expiries.len()).unwrap_or(i64::MAX)
    }

    fn publish(&self) {
        crate::metrics::backends::prometheus::set_vp_proof_records(self.published_count());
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
        per_caller: usize,
    ) -> VpReplay {
        VpReplay::new(VpReplayLimits { total, per_caller })
    }

    fn own_store() -> ThreadStoreGuard {
        use_on_this_thread(Some(SingleUseStore::in_memory()))
    }

    fn data_integrity(
        cryptosuite: &str,
        base: multibase::Base,
        signature: &[u8],
    ) -> Value {
        json!({
            "type": "DataIntegrityProof",
            "cryptosuite": cryptosuite,
            "proofValue": multibase::encode(base, signature),
        })
    }

    fn jws_proof(
        proof_type: &str,
        alg: &str,
        signature: &[u8],
    ) -> Value {
        use base64::Engine;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let header = json!({ "alg": alg, "b64": false }).to_string();
        json!({ "type": proof_type, "jws": format!("{}..{}", encode(header.as_bytes()), encode(signature)) })
    }

    fn keyed(proof: &Value) -> VpReplayKey {
        replay_key(proof)
            .expect("a proof with a signature")
            .expect("a keyable proof")
    }

    fn not_keyable(proof: &Value) -> bool {
        replay_key(proof) == Ok(None)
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
    async fn a_proof_recorded_by_another_node_sharing_the_store_is_refused() {
        let _store = own_store();
        let this_node = replay(10, 10);
        let other_node = replay(10, 10);

        assert_eq!(claim(&this_node, &[key(30)], "did:example:a", NOW).await, Ok(vec![[30; 32]]));

        assert_eq!(claim(&other_node, &[key(30)], "did:example:a", NOW + 1).await, Err(VpRefusal::Duplicate));
    }

    async fn disk_record(
        dir: &std::path::Path,
        now: u64,
    ) -> VpReplay {
        let store = SingleUseStore::open(&single_use::SingleUseStoreConfig::Disk {}, dir, None, now)
            .await
            .expect("a disk store");
        VpReplay::with_store(VpReplayLimits::default(), store)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_nodes_claiming_one_proof_at_once_admit_exactly_one() {
        let store = Arc::new(single_use::SingleUseStore::in_memory());
        let node = || {
            Arc::new(VpReplay {
                limits: VpReplayLimits::default(),
                budget: Mutex::new(Budget::default()),
                own_store: Some(Arc::clone(&store)),
            })
        };
        let (first_node, second_node) = (node(), node());

        for round in 0..50u8 {
            let keys = [key(100 + round)];
            let (first, second) = (Arc::clone(&first_node), Arc::clone(&second_node));
            let first = tokio::spawn(async move {
                first
                    .claim_at(FLOW_ACCESS_POINT, &keys, "did:example:a", NOW)
                    .await
                    .map(|admission| admission.keys)
            });
            let second = tokio::spawn(async move {
                second
                    .claim_at(FLOW_ACCESS_POINT, &keys, "did:example:b", NOW)
                    .await
                    .map(|admission| admission.keys)
            });

            let mut outcomes = [first.await.unwrap(), second.await.unwrap()];
            outcomes.sort_by_key(Result::is_err);
            assert_eq!(outcomes, [Ok(vec![[100 + round; 32]]), Err(VpRefusal::Duplicate)], "round {round}");
        }
    }

    #[tokio::test]
    async fn two_simultaneous_claims_of_one_proof_admit_exactly_one() {
        let _store = own_store();
        let replay = replay(10, 10);

        let keys = [key(60)];
        let (first, second) =
            tokio::join!(claim(&replay, &keys, "did:example:a", NOW), claim(&replay, &keys, "did:example:b", NOW),);

        let mut outcomes = [first, second];
        outcomes.sort_by_key(Result::is_err);
        assert_eq!(outcomes, [Ok(vec![[60; 32]]), Err(VpRefusal::Duplicate)]);
    }

    #[tokio::test]
    async fn a_proof_recorded_on_disk_is_refused_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let before = disk_record(dir.path(), NOW).await;
        assert_eq!(claim(&before, &[key(50)], "did:example:a", NOW).await, Ok(vec![[50; 32]]));
        drop(before);

        let after = disk_record(dir.path(), NOW + 10).await;

        assert_eq!(claim(&after, &[key(50)], "did:example:a", NOW + 10).await, Err(VpRefusal::Duplicate));
        assert_eq!(
            claim(&after, &[key(51)], "did:example:a", NOW + 10).await,
            Ok(vec![[51; 32]]),
            "a proof the first run never saw is admitted"
        );
    }

    #[tokio::test]
    async fn a_standby_node_that_becomes_active_refuses_the_proofs_the_previous_active_node_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let active = disk_record(dir.path(), NOW).await;
        assert_eq!(claim(&active, &[key(52)], "did:example:a", NOW).await, Ok(vec![[52; 32]]));
        let standby = disk_record(dir.path(), NOW + 1).await;
        assert_eq!(
            claim(&standby, &[key(52)], "did:example:a", NOW + 1).await,
            Err(VpRefusal::Unavailable),
            "a node that does not hold the journals refuses every claim"
        );

        active
            .store()
            .expect("a store")
            .step_down()
            .await;
        assert!(
            standby
                .store()
                .expect("a store")
                .take_over(NOW + 2)
                .await
                .expect("the journals are free")
        );

        assert_eq!(claim(&standby, &[key(52)], "did:example:a", NOW + 2).await, Err(VpRefusal::Duplicate));
    }

    #[tokio::test]
    async fn a_released_claim_is_admitted_again_by_another_node_sharing_the_store() {
        let _store = own_store();
        let this_node = replay(10, 10);
        let other_node = replay(10, 10);
        let admission = this_node
            .claim_at(FLOW_ACCESS_POINT, &[key(31)], "did:example:a", NOW)
            .await
            .expect("first use");

        this_node.release(admission);

        assert_eq!(claim(&other_node, &[key(31)], "did:example:a", NOW + 1).await, Ok(vec![[31; 32]]));
    }

    #[tokio::test]
    async fn a_claim_the_store_cannot_record_is_refused_and_leaves_nothing_reserved() {
        let replay = replay(10, 10);
        {
            let _store = use_on_this_thread(Some(SingleUseStore::failing()));
            assert_eq!(claim(&replay, &[key(32)], "did:example:a", NOW).await, Err(VpRefusal::Unavailable));
        }
        let _store = own_store();

        assert_eq!(claim(&replay, &[key(32)], "did:example:a", NOW).await, Ok(vec![[32; 32]]));
    }

    #[tokio::test]
    async fn a_claim_of_several_proofs_with_one_already_recorded_leaves_none_recorded() {
        let _store = own_store();
        let this_node = replay(10, 10);
        let other_node = replay(10, 10);
        assert_eq!(claim(&this_node, &[key(34)], "did:example:a", NOW).await, Ok(vec![[34; 32]]));

        assert_eq!(claim(&other_node, &[key(33), key(34)], "did:example:a", NOW + 1).await, Err(VpRefusal::Duplicate));

        assert_eq!(claim(&other_node, &[key(33)], "did:example:a", NOW + 2).await, Ok(vec![[33; 32]]));
    }

    #[tokio::test]
    async fn a_failed_claim_of_several_proofs_is_followed_at_once_by_a_claim_of_its_first_proof_on_any_node() {
        let _store = own_store();
        let holder = replay(10, 10);
        let failing_node = replay(10, 10);
        let third_node = replay(10, 10);
        assert_eq!(claim(&holder, &[key(36)], "did:example:a", NOW).await, Ok(vec![[36; 32]]));

        assert_eq!(
            claim(&failing_node, &[key(35), key(36)], "did:example:a", NOW + 1).await,
            Err(VpRefusal::Duplicate)
        );

        assert_eq!(claim(&failing_node, &[key(35)], "did:example:a", NOW + 1).await, Ok(vec![[35; 32]]));
        failing_node.release(
            failing_node
                .claim_at(FLOW_ACCESS_POINT, &[key(37)], "did:example:a", NOW + 1)
                .await
                .expect("first use"),
        );
        assert_eq!(claim(&third_node, &[key(37)], "did:example:a", NOW + 1).await, Ok(vec![[37; 32]]));
        assert_eq!(claim(&third_node, &[key(35)], "did:example:a", NOW + 2).await, Err(VpRefusal::Duplicate));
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
        assert_eq!(claim(&replay, &[key(3)], "did:example:a", NOW + 1).await, Err(VpRefusal::CallerLimit));
        assert_eq!(claim(&replay, &[key(3)], "did:example:b", NOW + 1).await, Ok(vec![[3; 32]]));
        assert_eq!(claim(&replay, &[key(4)], "did:example:a", NOW + BUCKET_WINDOW_SECS).await, Ok(vec![[4; 32]]));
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

    /// Claims one Access Point key at a time, from `first`, each for a holder
    /// of its own, until the record refuses one for its total; how many were
    /// admitted.
    async fn flood_access_points(
        replay: &VpReplay,
        first: u8,
        now: u64,
    ) -> u8 {
        let mut admitted = 0u8;
        loop {
            let byte = first + admitted;
            match claim(replay, &[key(byte)], &format!("did:example:flood{byte}"), now).await {
                Ok(_) => admitted += 1,
                Err(refusal) => {
                    assert_eq!(refusal, VpRefusal::TotalLimit, "the flood ends at the total");
                    return admitted;
                }
            }
        }
    }

    fn records_of(
        replay: &VpReplay,
        flow: &str,
    ) -> usize {
        replay.lock().per_flow[FlowShare::of(flow).index()]
    }

    #[tokio::test]
    async fn an_access_point_flood_does_not_refuse_the_token_exchange_or_fabric() {
        let _store = own_store();
        let replay = replay(20, 20);
        let flooded = flood_access_points(&replay, 1, NOW).await;

        assert_eq!(flooded, 14, "the Access Point takes its reservation and the shared half");
        assert_eq!(
            replay
                .claim_at("an_unknown_flow", &[key(50)], "did:example:other", NOW)
                .await
                .map(|admission| admission.keys),
            Err(VpRefusal::TotalLimit),
            "a flow outside the four counts as an Access Point claim"
        );
        for (flow, first) in [(FLOW_STS, 60u8), (FLOW_FABRIC_REQUEST, 70), (FLOW_FABRIC_ANSWER, 80)] {
            for byte in [first, first + 1] {
                assert_eq!(
                    replay
                        .claim_at(flow, &[key(byte)], "did:example:agent", NOW)
                        .await
                        .map(|admission| admission.keys),
                    Ok(vec![[byte; 32]]),
                    "{flow} keeps its reservation"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_flow_goes_past_its_reservation_while_the_others_are_idle() {
        let _store = own_store();
        let replay = replay(20, 100);

        for byte in 1..=12 {
            assert!(
                replay
                    .claim_at(FLOW_STS, &[key(byte)], "did:example:a", NOW)
                    .await
                    .is_ok(),
                "token exchange claim {byte}, past its reservation of 2"
            );
        }
    }

    #[tokio::test]
    async fn a_flow_past_its_reservation_is_refused_once_only_the_others_reservations_remain() {
        let _store = own_store();
        let replay = replay(20, 100);
        for byte in 1..=12 {
            assert!(
                replay
                    .claim_at(FLOW_STS, &[key(byte)], "did:example:a", NOW)
                    .await
                    .is_ok()
            );
        }

        assert!(matches!(
            replay
                .claim_at(FLOW_STS, &[key(13)], "did:example:a", NOW)
                .await,
            Err(VpRefusal::TotalLimit)
        ));
        for (flow, keys) in [
            (FLOW_ACCESS_POINT, [20u8, 21, 22, 23].as_slice()),
            (FLOW_FABRIC_REQUEST, [30, 31].as_slice()),
            (FLOW_FABRIC_ANSWER, [40, 41].as_slice()),
        ] {
            for byte in keys {
                assert!(
                    replay
                        .claim_at(flow, &[key(*byte)], "did:example:a", NOW)
                        .await
                        .is_ok(),
                    "{flow} still has its reservation"
                );
            }
            assert!(
                matches!(
                    replay
                        .claim_at(flow, &[key(99)], "did:example:a", NOW)
                        .await,
                    Err(VpRefusal::TotalLimit)
                ),
                "{flow} past its reservation finds no room"
            );
        }
    }

    #[tokio::test]
    async fn a_released_record_frees_room_for_its_own_flow_only() {
        let _store = own_store();
        let replay = replay(10, 100);
        let token_exchange = replay
            .claim_at(FLOW_STS, &[key(1)], "did:example:a", NOW)
            .await
            .expect("within its reservation");
        assert_eq!(flood_access_points(&replay, 10, NOW).await, 7);

        replay.release(token_exchange);

        assert_eq!((records_of(&replay, FLOW_STS), records_of(&replay, FLOW_ACCESS_POINT)), (0, 7));
        assert_eq!(
            claim(&replay, &[key(30)], "did:example:other", NOW).await,
            Err(VpRefusal::TotalLimit),
            "the token exchange's freed reservation is not the Access Points' room"
        );
        assert!(
            replay
                .claim_at(FLOW_STS, &[key(31)], "did:example:a", NOW)
                .await
                .is_ok(),
            "the token exchange has its reservation back"
        );
    }

    #[tokio::test]
    async fn an_expired_record_frees_room_for_its_own_flow_only() {
        let _store = own_store();
        let replay = replay(10, 100);
        assert!(
            replay
                .claim_at(FLOW_STS, &[key(1)], "did:example:a", NOW)
                .await
                .is_ok()
        );
        assert_eq!(flood_access_points(&replay, 10, NOW + 1).await, 7);

        assert_eq!(
            claim(&replay, &[key(30)], "did:example:other", NOW + RECORD_SECS).await,
            Err(VpRefusal::TotalLimit),
            "the token exchange's expired record frees its reservation, not the Access Points' room"
        );
        assert_eq!((records_of(&replay, FLOW_STS), records_of(&replay, FLOW_ACCESS_POINT)), (0, 7));
        assert!(
            replay
                .claim_at(FLOW_STS, &[key(31)], "did:example:a", NOW + RECORD_SECS)
                .await
                .is_ok(),
            "the token exchange has its reservation back"
        );
    }

    #[tokio::test]
    async fn a_claim_of_several_proofs_needs_room_for_all_of_them() {
        let _store = own_store();
        let replay = replay(20, 100);
        assert!(
            replay
                .claim_at(FLOW_STS, &[key(1)], "did:example:a", NOW)
                .await
                .is_ok()
        );
        assert_eq!(flood_access_points(&replay, 10, NOW).await, 14);

        assert_eq!(
            replay
                .claim_at(FLOW_STS, &[key(40), key(41)], "did:example:a", NOW)
                .await
                .map(|admission| admission.keys),
            Err(VpRefusal::TotalLimit),
            "two proofs would leave the Fabric reservations short"
        );
        assert_eq!(
            replay
                .lock()
                .published_count(),
            15,
            "a refused claim records none of its proofs"
        );
        assert_eq!(
            replay
                .claim_at(FLOW_STS, &[key(43)], "did:example:a", NOW)
                .await
                .map(|admission| admission.keys),
            Ok(vec![[43; 32]]),
            "one proof fills the total exactly"
        );
    }

    #[tokio::test]
    async fn the_published_record_count_follows_claims_releases_and_prunes() {
        let _store = own_store();
        let replay = replay(10, 10);
        let count = |replay: &VpReplay| {
            replay
                .lock()
                .published_count()
        };

        let admission = replay
            .claim_at(FLOW_ACCESS_POINT, &[key(1), key(2)], "did:example:a", NOW)
            .await
            .expect("first use");
        assert_eq!(count(&replay), 2);
        replay.release(admission);
        assert_eq!(count(&replay), 0);
        assert_eq!(claim(&replay, &[key(3)], "did:example:a", NOW).await, Ok(vec![[3; 32]]));
        assert_eq!(count(&replay), 1);
        replay.prune_expired(NOW + RECORD_SECS);
        assert_eq!(count(&replay), 0);

        assert!(
            crate::metrics::backends::prometheus::get_metrics()
                .contains(crate::metrics::backends::metric_names::prom::VP_PROOF_RECORDS),
            "the count is exported"
        );
    }

    #[tokio::test]
    async fn a_proof_repeated_in_one_claim_is_recorded_once() {
        let _store = own_store();
        let replay = replay(10, 1);

        assert_eq!(claim(&replay, &[key(5), key(5)], "did:example:a", NOW).await, Ok(vec![[5; 32]]));
    }

    #[tokio::test]
    async fn a_claim_is_refused_while_the_single_use_store_does_not_hold_its_journals() {
        let dir = tempfile::tempdir().unwrap();
        let store = SingleUseStore::open(&single_use::SingleUseStoreConfig::Disk {}, dir.path(), None, NOW)
            .await
            .expect("a disk store");
        store.step_down().await;
        let _store = use_on_this_thread(Some(store));
        let replay = replay(10, 10);

        assert_eq!(claim(&replay, &[key(6)], "did:example:a", NOW).await, Err(VpRefusal::Unavailable));

        assert!(
            single_use::global()
                .expect("the thread's store")
                .take_over(NOW)
                .await
                .expect("the journals are free")
        );
        assert_eq!(claim(&replay, &[key(6)], "did:example:a", NOW).await, Ok(vec![[6; 32]]));
    }

    #[tokio::test]
    async fn a_presentation_is_refused_when_no_replay_record_is_open() {
        const FLOW: &str = "test_no_replay_record";
        let _store = own_store();
        let _record = use_no_record_on_this_thread();
        let refused = || {
            crate::metrics::backends::prometheus::VP_PRESENTATION_REFUSED
                .with_label_values(&[FLOW, VpRefusalReason::StoreUnavailable.as_str()])
                .get()
        };
        let before = refused();

        assert!(matches!(
            admit(FLOW, &fresh_presented("did:example:a"), &ClaimBucket::Unauthenticated).await,
            Err(VpRefusal::Unavailable)
        ));
        assert_eq!(refused(), before + 1);
    }

    #[tokio::test]
    async fn the_periodic_prune_drops_expired_records_and_ended_windows_only() {
        let _store = own_store();
        let replay = replay(10, 10);
        assert_eq!(claim(&replay, &[key(1)], "did:example:a", NOW).await, Ok(vec![[1; 32]]));
        assert_eq!(claim(&replay, &[key(2)], "did:example:a", NOW + 100).await, Ok(vec![[2; 32]]));

        replay.prune_expired(NOW + RECORD_SECS);

        let budget = replay.lock();
        assert_eq!(
            budget
                .expiries
                .keys()
                .collect::<Vec<_>>(),
            vec![&[2; 32]]
        );
        assert_eq!(budget.windows.len(), 0, "both holder windows ended");
        assert!(budget.per_caller.is_empty());
    }

    #[test]
    fn a_refusal_a_retry_can_clear_says_when_to_retry() {
        assert_eq!(VpRefusal::CallerLimit.retry_after(), Some(BUCKET_WINDOW_SECS));
        assert_eq!(VpRefusal::TotalLimit.retry_after(), Some(RECORD_SECS));
        assert_eq!(VpRefusal::Unavailable.retry_after(), Some(UNAVAILABLE_RETRY_SECS));
        assert_eq!(VpRefusal::Duplicate.retry_after(), None);
        assert_eq!(VpRefusal::Unsupported.retry_after(), None);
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
        let base58 = data_integrity("eddsa-rdfc-2022", multibase::Base::Base58Btc, &signature);
        let base64url = data_integrity("eddsa-rdfc-2022", multibase::Base::Base64Url, &signature);
        assert_ne!(base58, base64url);

        let first = keyed(&base58);
        let second = keyed(&base64url);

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

        assert_eq!(
            replay_key(&json!({ "type": "Ed25519Signature2018", "jws": jws })),
            replay_key(&data_integrity("eddsa-rdfc-2022", multibase::Base::Base58Btc, &signature))
        );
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
            data_integrity("ecdsa-rdfc-2019", multibase::Base::Base58Btc, &signature.to_bytes())
        };

        assert_eq!(replay_key(&proof(&low)), replay_key(&proof(&high)));
        assert!(matches!(replay_key(&proof(&high)), Ok(Some(_))));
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

    #[test]
    fn every_keyable_format_has_a_replay_key() {
        let signature = [3_u8; 64];
        let base58 = multibase::Base::Base58Btc;
        let p256_signature = p256::ecdsa::SigningKey::from_slice(&[7_u8; 32])
            .map(|key| {
                let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&key, b"presentation");
                signature.to_bytes()
            })
            .expect("a P-256 key");
        let k256_signature = k256::ecdsa::SigningKey::from_slice(&[7_u8; 32])
            .map(|key| {
                let signature: k256::ecdsa::Signature = k256::ecdsa::signature::Signer::sign(&key, b"presentation");
                signature.to_bytes()
            })
            .expect("a secp256k1 key");
        let proofs = [
            data_integrity("eddsa-rdfc-2022", base58, &signature),
            data_integrity("eddsa-jcs-2022", base58, &signature),
            data_integrity("mldsa87-jcs-2024", base58, &[3_u8; 4627]),
            json!({ "type": "Ed25519Signature2020", "proofValue": multibase::encode(base58, signature) }),
            jws_proof("Ed25519Signature2018", "EdDSA", &signature),
            jws_proof("JsonWebSignature2020", "EdDSA", &signature),
            jws_proof("JsonWebSignature2020", "ES256", &p256_signature),
            jws_proof("Ed25519Signature2018", "ES256", &p256_signature),
            data_integrity("ecdsa-rdfc-2019", base58, &p256_signature),
            data_integrity("ecdsa-jcs-2019", base58, &p256_signature),
            json!({ "type": "EcdsaSecp256r1Signature2019", "proofValue": multibase::encode(base58, p256_signature) }),
            jws_proof("EcdsaSecp256r1Signature2019", "ES256", &p256_signature),
            jws_proof("EcdsaSecp256k1Signature2019", "ES256K", &k256_signature),
            jws_proof("JsonWebSignature2020", "ES256K", &k256_signature),
        ];

        for proof in proofs {
            assert!(matches!(replay_key(&proof), Ok(Some(_))), "{proof}");
        }
    }

    #[test]
    fn a_format_whose_signature_can_be_encoded_again_has_no_replay_key() {
        let base58 = multibase::Base::Base58Btc;
        let cases = [
            ("ecdsa-sd-2023", data_integrity("ecdsa-sd-2023", base58, &[1_u8; 64])),
            ("P-384", data_integrity("ecdsa-rdfc-2019", base58, &[1_u8; 96])),
            ("P-384 ecdsa-jcs-2019", data_integrity("ecdsa-jcs-2019", base58, &[1_u8; 96])),
            ("RSA", jws_proof("JsonWebSignature2020", "RS256", &[1_u8; 256])),
            ("PS256", jws_proof("JsonWebSignature2020", "PS256", &[1_u8; 256])),
            ("ES384", jws_proof("JsonWebSignature2020", "ES384", &[1_u8; 96])),
            ("EIP-712", json!({ "type": "EthereumEip712Signature2021", "proofValue": "0xdeadbeef" })),
            ("unknown cryptosuite", data_integrity("unheard-of-2030", base58, &[1_u8; 64])),
            (
                "unknown type",
                json!({ "type": "UnheardOfSignature", "proofValue": multibase::encode(base58, [1_u8; 64]) }),
            ),
            ("no type", json!({ "proofValue": multibase::encode(base58, [1_u8; 64]) })),
            ("unknown alg", jws_proof("Ed25519Signature2018", "HS256", &[1_u8; 32])),
            ("a P-256 signature that is not 64 bytes", data_integrity("ecdsa-rdfc-2019", base58, &[1_u8; 63])),
            (
                "a legacy type with a proofValue",
                json!({ "type": "Ed25519Signature2018", "proofValue": multibase::encode(base58, [1_u8; 64]) }),
            ),
        ];

        for (name, proof) in cases {
            assert!(not_keyable(&proof), "{name}: {proof}");
        }
    }

    #[test]
    fn a_proof_with_both_a_proof_value_and_a_jws_has_no_replay_key() {
        let mut proof = data_integrity("eddsa-rdfc-2022", multibase::Base::Base58Btc, &[5_u8; 64]);
        proof["jws"] = jws_proof("Ed25519Signature2018", "EdDSA", &[5_u8; 64])["jws"].clone();

        assert!(not_keyable(&proof));
    }

    #[test]
    fn a_secp256k1_signature_and_its_high_s_twin_have_one_replay_key() {
        use k256::ecdsa::signature::Signer;
        let signing_key = k256::ecdsa::SigningKey::from_slice(&[7_u8; 32]).expect("a secp256k1 key");
        let signature: k256::ecdsa::Signature = signing_key.sign(b"presentation");
        let low = signature
            .normalize_s()
            .unwrap_or(signature);
        let (r, s) = low.split_scalars();
        let high = k256::ecdsa::Signature::from_scalars(r, -s).expect("a high-S signature");
        assert_ne!(low, high);
        for proof_type in ["EcdsaSecp256k1Signature2019", "JsonWebSignature2020"] {
            let proof = |signature: &k256::ecdsa::Signature| jws_proof(proof_type, "ES256K", &signature.to_bytes());

            assert_eq!(keyed(&proof(&low)), keyed(&proof(&high)), "{proof_type}");
        }
    }

    #[test]
    fn a_p256_detached_jws_signature_and_its_high_s_twin_have_one_replay_key() {
        use p256::ecdsa::signature::Signer;
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[7_u8; 32]).expect("a P-256 key");
        let signature: p256::ecdsa::Signature = signing_key.sign(b"presentation");
        let low = signature
            .normalize_s()
            .unwrap_or(signature);
        let (r, s) = low.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r, -s).expect("a high-S signature");
        assert_ne!(low, high);
        let proof =
            |signature: &p256::ecdsa::Signature| jws_proof("JsonWebSignature2020", "ES256", &signature.to_bytes());

        assert_eq!(keyed(&proof(&low)), keyed(&proof(&high)));
    }

    #[test]
    fn an_ecdsa_secp256r1_signature_2019_and_its_high_s_twin_have_one_replay_key() {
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
                "type": "EcdsaSecp256r1Signature2019",
                "proofValue": multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()),
            })
        };

        assert_eq!(keyed(&proof(&low)), keyed(&proof(&high)));
    }

    #[test]
    fn presented_add_keeps_a_proof_that_is_not_keyable() {
        let keyable = Presented::new("did:example:a", vec![Some(key(1))]);
        let unkeyable = Presented::new("did:example:b", vec![None]);
        assert!(!keyable.not_keyable);
        assert!(unkeyable.not_keyable);

        let mut first = keyable.clone();
        first.add(&unkeyable);
        assert!(first.not_keyable);
        assert_eq!(first.keys, vec![key(1)]);
        assert_eq!(first.holder.as_deref(), Some("did:example:a"));

        let mut second = Presented::default();
        second.add(&unkeyable);
        second.add(&keyable);
        assert!(second.not_keyable);
        assert_eq!(second.keys, vec![key(1)]);

        let mut third = keyable.clone();
        third.add(&keyable);
        assert!(!third.not_keyable);
    }

    #[tokio::test]
    async fn a_presentation_that_is_not_keyable_is_refused_even_with_no_keys() {
        let _store = own_store();
        let alone = Presented::new("did:example:a", vec![None]);
        let beside_a_key = Presented::new("did:example:a", vec![Some(key(8)), None]);
        assert!(alone.keys.is_empty());

        for presented in [alone, beside_a_key] {
            assert!(matches!(
                admit(FLOW_ACCESS_POINT, &presented, &ClaimBucket::Unauthenticated).await,
                Err(VpRefusal::Unsupported)
            ));
        }
        assert_eq!(
            VpRefusal::Unsupported
                .refusal_reason()
                .as_str(),
            "suite"
        );
        assert!(
            admit(FLOW_ACCESS_POINT, &Presented::default(), &ClaimBucket::Unauthenticated)
                .await
                .expect("a request that presented nothing")
                .is_empty()
        );
    }

    #[test]
    fn a_record_outlives_every_proof_the_verifier_accepts() {
        let longest_validity = (VP_LIFETIME_MINUTES * 60 + VP_CLOCK_SKEW_SECONDS).unsigned_abs();

        assert_eq!(
            (VP_LIFETIME_MINUTES, VP_CLOCK_SKEW_SECONDS, RECORD_SECS),
            (5, 120, 540),
            "a changed lifetime or skew is checked against the record life and the bucket window"
        );
        assert!(
            RECORD_SECS >= longest_validity,
            "a record of {RECORD_SECS}s must outlive a proof valid for {longest_validity}s after its claim"
        );
    }

    #[test]
    fn one_unauthenticated_access_point_bucket_cannot_fill_the_unauthenticated_cap() {
        let limits = VpReplayLimits::default();
        let windows_per_record = usize::try_from(RECORD_SECS.div_ceil(BUCKET_WINDOW_SECS)).expect("a small count");

        assert!(
            limits.per_caller * windows_per_record <= FlowShare::AccessPoint.reserved(limits.total),
            "the records one bucket can hold live at once stay within the Access Point reservation"
        );
        assert!(
            limits.bucket_limit(true) * windows_per_record < limits.unauthenticated_access_point_cap(),
            "the records one unauthenticated bucket can hold live at once stay below the cap"
        );
        limits
            .validate()
            .expect("the default limits are valid");
    }

    #[test]
    fn presentation_replay_limits_read_from_gateway_json_and_default_when_unset() {
        let set: VpReplayLimits =
            serde_json::from_value(json!({"max_records": 1_000_000, "max_per_caller": 100_000})).unwrap();
        let unset: VpReplayLimits = serde_json::from_value(json!({})).unwrap();
        let total_only: VpReplayLimits = serde_json::from_value(json!({"max_records": 500_000})).unwrap();

        assert_eq!(
            set,
            VpReplayLimits {
                total: 1_000_000,
                per_caller: 100_000
            }
        );
        assert_eq!(unset, VpReplayLimits::default());
        assert_eq!(
            total_only,
            VpReplayLimits {
                total: 500_000,
                per_caller: 25_000
            }
        );
        assert!(serde_json::from_value::<VpReplayLimits>(json!({"total": 1})).is_err(), "a misspelt key is refused");
    }

    #[test]
    fn the_presentation_replay_store_reads_from_gateway_json_and_defaults_to_single_use() {
        let unset: PresentationReplayStore = serde_json::from_value(json!({"backend": "single_use"})).unwrap();
        let table: PresentationReplayStore =
            serde_json::from_value(json!({"backend": "dynamodb", "table": "agent-replay"})).unwrap();

        assert_eq!(unset, PresentationReplayStore::default());
        assert!(unset.validate().is_ok());
        assert_eq!(table, PresentationReplayStore::Dynamodb { table: "agent-replay".into() });
        assert!(table.validate().is_ok());
        assert!(serde_json::from_value::<PresentationReplayStore>(json!({"backend": "redis"})).is_err());
        assert!(serde_json::from_value::<PresentationReplayStore>(json!({"backend": "embedded"})).is_err());
        assert!(serde_json::from_value::<PresentationReplayStore>(json!({"backend": "disk"})).is_err());
        assert!(
            serde_json::from_value::<PresentationReplayStore>(json!({"backend": "dynamodb"})).is_err(),
            "a DynamoDB backend needs its table"
        );
        assert!(
            PresentationReplayStore::Dynamodb { table: "no".into() }
                .validate()
                .is_err(),
            "a table name under 3 characters is refused"
        );
    }

    #[tokio::test]
    async fn a_record_with_a_store_of_its_own_keeps_its_proofs_there_and_not_in_the_process_store() {
        let process_store = own_store();
        let replay = VpReplay::with_store(VpReplayLimits::default(), SingleUseStore::in_memory());

        assert_eq!(claim(&replay, &[key(40)], "did:example:a", NOW).await, Ok(vec![[40; 32]]));

        assert_eq!(claim(&replay, &[key(40)], "did:example:a", NOW + 1).await, Err(VpRefusal::Duplicate));
        assert!(
            !single_use::global()
                .expect("the thread's store")
                .holds(Namespace::AgentPresentation, &[40; 32], NOW + 1),
            "the process's single-use store never saw the proof"
        );
        drop(process_store);
    }

    #[test]
    fn presentation_replay_limits_outside_their_range_are_refused() {
        for (total, per_caller) in [(10_000, 1_000), (5_000_000, 500_000), (250_000, 1)] {
            assert!(
                VpReplayLimits { total, per_caller }
                    .validate()
                    .is_ok(),
                "{total}/{per_caller}"
            );
        }
        for (total, per_caller, field) in [
            (9_999, 1_000, "max_records"),
            (5_000_001, 1_000, "max_records"),
            (250_000, 0, "max_per_caller"),
            (250_000, 25_001, "max_per_caller"),
            (250_000, 50_001, "max_per_caller"),
        ] {
            let error = VpReplayLimits { total, per_caller }
                .validate()
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{total}/{per_caller}: {error}");
        }
    }

    #[tokio::test]
    async fn presentations_from_minted_holders_share_one_unauthenticated_bucket() {
        let _store = own_store();
        let _record = use_limits_on_this_thread(VpReplayLimits { total: 1_000, per_caller: 3 });
        let admit_from = |holder: String, flow: &'static str, bucket: ClaimBucket| async move {
            admit(flow, &fresh_presented(&holder), &bucket).await
        };

        for n in 0..3 {
            assert!(
                admit_from(format!("did:key:minted{n}"), FLOW_ACCESS_POINT, ClaimBucket::Unauthenticated)
                    .await
                    .is_ok(),
                "minted holder {n} within the bucket"
            );
        }
        assert!(matches!(
            admit_from("did:key:minted3".to_string(), FLOW_ACCESS_POINT, ClaimBucket::Unauthenticated).await,
            Err(VpRefusal::CallerLimit)
        ));
        assert!(
            admit_from(
                "did:key:minted4".to_string(),
                FLOW_ACCESS_POINT,
                ClaimBucket::Caller("api-key:agent".to_string())
            )
            .await
            .is_ok(),
            "an authenticated caller counts against its own bucket"
        );
        assert!(
            admit_from("did:key:minted5".to_string(), FLOW_STS, ClaimBucket::Unauthenticated)
                .await
                .is_ok(),
            "each flow has its own unauthenticated bucket"
        );
        assert_eq!(ClaimBucket::of_caller(None, "surface-a", &[]), ClaimBucket::UnauthenticatedAt("surface-a".into()));
        assert_ne!(
            ClaimBucket::of_caller(None, "surface-a", &[]).key(FLOW_ACCESS_POINT),
            ClaimBucket::of_caller(None, "surface-b", &[]).key(FLOW_ACCESS_POINT),
            "the callers of one surface do not share a count with another surface's"
        );
        let did_auth = |did: &str| crate::source_auth::AuthenticatedIdentity::DidAuth { did: did.to_string() };
        assert_eq!(
            ClaimBucket::of_caller(Some(&did_auth("did:key:minted6")), "surface-a", &[]),
            ClaimBucket::UnauthenticatedAt("surface-a".into()),
            "a DID Auth caller may mint its DID"
        );
        let allowed = vec!["did:example:other".to_string(), " did:example:listed ".to_string()];
        assert_eq!(
            ClaimBucket::of_caller(Some(&did_auth("did:key:minted6")), "surface-a", &allowed),
            ClaimBucket::UnauthenticatedAt("surface-a".into()),
            "a DID the surface does not list shares the unauthenticated bucket"
        );
        assert_eq!(
            ClaimBucket::of_caller(Some(&did_auth("did:example:listed")), "surface-a", &allowed),
            ClaimBucket::Caller("surface-a\0did-auth:did:example:listed".to_string()),
            "a DID the surface lists in allowed_dids has a count of its own"
        );
        assert_ne!(
            ClaimBucket::of_caller(Some(&did_auth("did:example:listed")), "surface-a", &allowed),
            ClaimBucket::of_caller(Some(&did_auth("did:example:listed")), "surface-b", &allowed),
            "a listed DID has a count of its own on each surface"
        );
        let resource_server_token = |claims: Value| crate::source_auth::AuthenticatedIdentity::JwtBearer {
            subject: claims["sub"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            principal_claim: "sub".to_string(),
            claims,
            verification: Default::default(),
            strategy_id: None,
        };
        assert_eq!(
            ClaimBucket::of_caller(
                Some(&resource_server_token(json!({ "sub": "did:key:minted7", "client_id": "agent-client" }))),
                "surface-a",
                &[]
            ),
            ClaimBucket::of_caller(
                Some(&resource_server_token(json!({ "sub": "did:key:minted8", "client_id": "agent-client" }))),
                "surface-a",
                &[]
            ),
            "the gateway's own tokens count against their client, whatever subject they name"
        );
        assert_eq!(
            ClaimBucket::of_caller(Some(&resource_server_token(json!({ "sub": "did:key:minted9" }))), "surface-a", &[]),
            ClaimBucket::UnauthenticatedAt("surface-a".into()),
            "a gateway token naming no client shares the unauthenticated bucket"
        );
        let api_key = crate::source_auth::AuthenticatedIdentity::ApiKey {
            key_name: "agent".to_string(),
            provider_agent_id: None,
        };
        assert_ne!(
            ClaimBucket::of_caller(Some(&api_key), "surface-a", &[]),
            ClaimBucket::of_caller(Some(&api_key), "surface-b", &[]),
            "one principal has a count of its own on each surface"
        );
        assert_eq!(ClaimBucket::of_peer(None), ClaimBucket::Unauthenticated);
    }

    async fn claim_as(
        replay: &VpReplay,
        flow: &'static str,
        keys: &[VpReplayKey],
        bucket: &ClaimBucket,
        now: u64,
    ) -> Result<Vec<[u8; 32]>, VpRefusal> {
        replay
            .claim_at(flow, keys, &bucket.key(flow), now)
            .await
            .map(|admission| admission.keys)
    }

    /// Claims one Access Point key at a time, from `first`, each on a surface
    /// of its own with no authenticated caller, until one is refused; how many
    /// were admitted.
    async fn fill_unauthenticated_cap(
        replay: &VpReplay,
        first: u8,
        now: u64,
    ) -> u8 {
        let mut admitted = 0u8;
        loop {
            let byte = first + admitted;
            let bucket = ClaimBucket::UnauthenticatedAt(format!("surface-{byte}"));
            match claim_as(replay, FLOW_ACCESS_POINT, &[key(byte)], &bucket, now).await {
                Ok(_) => admitted += 1,
                Err(refusal) => {
                    assert_eq!(refusal, VpRefusal::TotalLimit, "the unauthenticated claims end at their cap");
                    return admitted;
                }
            }
        }
    }

    fn unauthenticated_records(replay: &VpReplay) -> usize {
        replay
            .lock()
            .unauthenticated_access_point
    }

    #[tokio::test]
    async fn unauthenticated_access_point_claims_on_every_surface_stop_at_one_node_wide_cap() {
        let _store = own_store();
        let replay = replay(100, 1_000);

        for byte in 1..=9u8 {
            let bucket = ClaimBucket::UnauthenticatedAt(format!("surface-{byte}"));
            assert_eq!(
                claim_as(&replay, FLOW_ACCESS_POINT, &[key(byte)], &bucket, NOW).await,
                Ok(vec![[byte; 32]]),
                "surface {byte} within the cap"
            );
        }
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(10)], &ClaimBucket::Unauthenticated, NOW).await,
            Ok(vec![[10; 32]]),
            "a claim with no surface fills the same cap"
        );

        assert_eq!(
            claim_as(
                &replay,
                FLOW_ACCESS_POINT,
                &[key(11)],
                &ClaimBucket::UnauthenticatedAt("surface-new".into()),
                NOW
            )
            .await,
            Err(VpRefusal::TotalLimit),
            "half the Access Point reservation of 20, not its share of the total"
        );
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(12)], &ClaimBucket::Unauthenticated, NOW).await,
            Err(VpRefusal::CallerLimit),
            "a bucket at its own limit of a tenth of the cap is refused before the cap"
        );
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(13)], &ClaimBucket::UnauthenticatedAt("surface-1".into()), NOW)
                .await,
            Err(VpRefusal::CallerLimit)
        );
        assert_eq!((records_of(&replay, FLOW_ACCESS_POINT), unauthenticated_records(&replay)), (10, 10));
    }

    #[tokio::test]
    async fn one_flooded_surface_stops_at_its_own_unauthenticated_limit_and_leaves_the_cap_room() {
        let _store = own_store();
        let replay = replay(1_000, 1_000);
        let flooded = ClaimBucket::UnauthenticatedAt("surface-a".into());

        for byte in 1..=10u8 {
            assert_eq!(
                claim_as(&replay, FLOW_ACCESS_POINT, &[key(byte)], &flooded, NOW).await,
                Ok(vec![[byte; 32]]),
                "claim {byte} within a tenth of the cap of 100"
            );
        }
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(11)], &flooded, NOW).await,
            Err(VpRefusal::CallerLimit),
            "the flooded surface is refused on its own"
        );
        assert_eq!(VpRefusal::CallerLimit.retry_after(), Some(BUCKET_WINDOW_SECS));
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(12)], &ClaimBucket::UnauthenticatedAt("surface-b".into()), NOW)
                .await,
            Ok(vec![[12; 32]]),
            "another surface's anonymous caller is admitted"
        );
        let many: Vec<VpReplayKey> = (20..32u8).map(key).collect();
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &many, &ClaimBucket::Caller("surface-a\0api-key:agent".into()), NOW)
                .await
                .map(|keys| keys.len()),
            Ok(12),
            "an authenticated caller keeps the per-caller limit"
        );
        assert_eq!(unauthenticated_records(&replay), 11);
        assert_eq!(VpReplayLimits::default().bucket_limit(true), 2_500);
        assert_eq!(VpReplayLimits::default().bucket_limit(false), 25_000);
    }

    #[tokio::test]
    async fn a_caller_is_admitted_while_the_unauthenticated_access_point_cap_is_full() {
        let _store = own_store();
        let replay = replay(100, 1_000);
        assert_eq!(fill_unauthenticated_cap(&replay, 1, NOW).await, 10);

        assert_eq!(
            claim_as(
                &replay,
                FLOW_ACCESS_POINT,
                &[key(50)],
                &ClaimBucket::Caller("surface-1\0api-key:agent".into()),
                NOW
            )
            .await,
            Ok(vec![[50; 32]])
        );
        assert_eq!((records_of(&replay, FLOW_ACCESS_POINT), unauthenticated_records(&replay)), (11, 10));
    }

    #[tokio::test]
    async fn authenticated_access_point_claims_still_go_past_the_reservation_into_the_shared_half() {
        let _store = own_store();
        let replay = replay(100, 1_000);
        assert_eq!(fill_unauthenticated_cap(&replay, 1, NOW).await, 10);

        let mut admitted = 0u8;
        let refusal = loop {
            let byte = 20 + admitted;
            let bucket = ClaimBucket::Caller(format!("surface-1\0api-key:agent{byte}"));
            match claim_as(&replay, FLOW_ACCESS_POINT, &[key(byte)], &bucket, NOW).await {
                Ok(_) => admitted += 1,
                Err(refusal) => break refusal,
            }
        };

        assert_eq!(
            (admitted, refusal),
            (60, VpRefusal::TotalLimit),
            "authenticated callers take the rest of the reservation of 20 and the shared 50"
        );
        assert_eq!((records_of(&replay, FLOW_ACCESS_POINT), unauthenticated_records(&replay)), (70, 10));
    }

    #[tokio::test]
    async fn fabric_and_token_exchange_claims_are_not_held_to_the_unauthenticated_access_point_cap() {
        let _store = own_store();
        let replay = replay(100, 1_000);
        assert_eq!(fill_unauthenticated_cap(&replay, 1, NOW).await, 10);

        for (flow, first) in [(FLOW_STS, 100u8), (FLOW_FABRIC_REQUEST, 130), (FLOW_FABRIC_ANSWER, 160)] {
            for byte in first..first + 15 {
                assert_eq!(
                    claim_as(&replay, flow, &[key(byte)], &ClaimBucket::Unauthenticated, NOW).await,
                    Ok(vec![[byte; 32]]),
                    "{flow} claim {byte}, past the cap of 10 and its own reservation of 10"
                );
            }
            assert_eq!(records_of(&replay, flow), 15);
        }
        assert_eq!(unauthenticated_records(&replay), 10);
    }

    #[tokio::test]
    async fn a_released_or_expired_unauthenticated_claim_frees_room_under_the_cap() {
        let _store = own_store();
        let replay = replay(100, 1_000);
        let surface = ClaimBucket::UnauthenticatedAt("surface-a".into());
        let first = replay
            .claim_at(FLOW_ACCESS_POINT, &[key(1)], &surface.key(FLOW_ACCESS_POINT), NOW)
            .await
            .expect("within the cap");
        assert_eq!(fill_unauthenticated_cap(&replay, 2, NOW).await, 9);

        replay.release(first);

        assert_eq!(unauthenticated_records(&replay), 9);
        assert_eq!(claim_as(&replay, FLOW_ACCESS_POINT, &[key(21)], &surface, NOW).await, Ok(vec![[21; 32]]));
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(22)], &surface, NOW + BUCKET_WINDOW_SECS).await,
            Err(VpRefusal::TotalLimit),
            "the cap counts live records, not bucket windows"
        );
        assert_eq!(
            claim_as(&replay, FLOW_ACCESS_POINT, &[key(23)], &surface, NOW + RECORD_SECS).await,
            Ok(vec![[23; 32]]),
            "expired records free the cap"
        );
        assert_eq!(unauthenticated_records(&replay), 1);
    }
}
