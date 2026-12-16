//! Transit Token — carries caller context from the inbound pipeline to the transit pipeline.
//!
//! When an agent makes an outbound call through a transit point, it includes a transit token.
//! This token proves the request originated from an authenticated inbound session and carries
//! the caller's identity context forward.
//!
//! All context is carried in the token itself, signed but not encrypted, so the managed agent can
//! read every claim. `transit_token_mode: reference` is deprecated: no server-side store exists, a
//! stored surface that sets it loads with a warning and gets these embedded tokens, and the admin
//! API refuses it.
//!
//! Tokens are HS256 JWTs signed with a random key the gateway creates on its first start and keeps
//! with its own keys, so every instance sharing that storage signs and accepts the same tokens.

use anyhow::{Context, Result};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Clock difference tolerated on a token's `iat` and `exp`.
const CLOCK_LEEWAY_SECS: u64 = 5;

/// File, in the VC key directory, holding the transit token signing key.
const KEY_FILE_NAME: &str = "transit_token_key.json";

/// What the key is called in errors and logs.
const KEY_NAME: &str = "transit token signing key";

/// How long after a reload that read a key another reload triggered by an unknown `kid` waits.
const RELOAD_INTERVAL_AFTER_READ: Duration = Duration::from_secs(30);

/// How long after a reload that found no readable key ended, or after one was given up, another
/// reload triggered by an unknown `kid` waits.
const RELOAD_INTERVAL_AFTER_FAILURE: Duration = Duration::from_secs(5);

/// How long a reload of the key file may run before it is given up and the current key kept.
pub(crate) const TRANSIT_KEY_RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// What a reload of the transit token signing key did.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyReload {
    /// The key on disk differs from the current one in its `kid` or its secret and is in use from
    /// now on.
    Replaced,
    /// The key on disk has the current `kid` and secret, a reload started by a token found a key on
    /// disk without the `kid` that token named, or the issuer has no key directory.
    Unchanged,
    /// No key could be read, the read was given up, or an earlier read has not ended; the current
    /// key stays in use.
    NotReloaded,
}

/// The HS256 key transit tokens are signed with, and the `kid` that names it in every token.
#[derive(Clone)]
pub struct TransitTokenKey {
    kid: String,
    secret: Zeroizing<[u8; 32]>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredTransitTokenKey {
    kid: String,
    key: String,
}

impl TransitTokenKey {
    /// A new random key and key ID from the operating system's generator.
    pub fn generate() -> Result<Self> {
        use rand::TryRngCore;

        let unavailable = "the operating system random number generator is unavailable";
        let mut secret = Zeroizing::new([0u8; 32]);
        let mut kid = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(secret.as_mut())
            .context(unavailable)?;
        rand::rngs::OsRng
            .try_fill_bytes(&mut kid)
            .context(unavailable)?;
        Ok(Self { kid: hex::encode(kid), secret })
    }

    /// The key kept in `directory`, created there on first use; see
    /// [`load_or_create_key`](crate::encryption::secret_file::load_or_create_key).
    pub async fn load_or_create(directory: &Path) -> Result<Self> {
        crate::encryption::secret_file::load_or_create_key(
            &directory.join(KEY_FILE_NAME),
            KEY_NAME,
            Self::generate,
            Self::to_stored,
            Self::parse,
        )
        .await
    }

    /// The key kept in `directory` as it is on disk now, or `None` when there is none; see
    /// [`read_key`](crate::encryption::secret_file::read_key).
    pub async fn load(directory: &Path) -> Result<Option<Self>> {
        crate::encryption::secret_file::read_key(&directory.join(KEY_FILE_NAME), KEY_NAME, Self::parse).await
    }

    fn parse(stored: &str) -> Result<Self> {
        let stored: StoredTransitTokenKey =
            serde_json::from_str(stored).map_err(|_| anyhow::anyhow!("the file is not a transit token key record"))?;
        if !is_storable_kid(&stored.kid) {
            anyhow::bail!("the key ID must be 1 to 64 letters, digits, '-' or '_'");
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        if stored.key.len() != 64 || hex::decode_to_slice(&stored.key, secret.as_mut()).is_err() {
            anyhow::bail!("the key must be 64 hexadecimal characters");
        }
        Ok(Self {
            kid: stored.kid.clone(),
            secret,
        })
    }

    fn to_stored(&self) -> Result<Zeroizing<String>> {
        let stored = StoredTransitTokenKey {
            kid: self.kid.clone(),
            key: hex::encode(self.secret.as_ref()),
        };
        Ok(Zeroizing::new(serde_json::to_string_pretty(&stored)?))
    }

    fn same_key(
        &self,
        other: &Self,
    ) -> bool {
        self.kid == other.kid && bool::from(subtle::ConstantTimeEq::ct_eq(&self.secret[..], &other.secret[..]))
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        kid: &str,
        secret: [u8; 32],
    ) -> Self {
        Self {
            kid: kid.to_string(),
            secret: Zeroizing::new(secret),
        }
    }
}

/// Claims embedded in the transit token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitTokenClaims {
    /// Token issuer (always the gateway ID).
    pub iss: String,

    /// Subject: the caller DID (who initiated the inbound request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,

    /// The surface_id this token was issued for.
    pub surface_id: String,

    /// Issued-at timestamp (Unix seconds).
    pub iat: u64,

    /// Expiry timestamp (Unix seconds).
    pub exp: u64,

    /// Unique token ID, logged so a token can be traced to its requests. The gateway does not
    /// record it: a token is reusable until `exp`.
    pub jti: String,

    /// Caller identity source (e.g., "gateway_computed", "verified_presentation").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<String>,

    /// Caller's DNA UAI (if resolved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_dna_uai: Option<String>,

    /// SHA-256 hash of the caller identity the Access Point authenticated (for
    /// credential vault lookups). Never set on a token issued for a Fabric
    /// request, whose principal is `fabric.principal_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_identity_hash: Option<String>,

    /// Allowlisted caller-context fields captured on the Access Point path, or
    /// for a Fabric request from the JWT the receiving surface verified, and
    /// carried forward for Transit Point Workload Binding. Only the operator-
    /// configured `caller_context_fields` are copied here, verbatim; a value may
    /// be any JSON value. Empty when Workload Binding is not sourcing caller
    /// context from the transit token.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub caller_context_fields: serde_json::Map<String, serde_json::Value>,

    /// Allowed transit point names (empty = all allowed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_transit_points: Vec<String>,

    /// Originating inbound request's trace id. Carried so the outbound (transit)
    /// leg — which the managed agent triggers by echoing this token — continues
    /// the same end-to-end `trace_id` instead of minting a fresh one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,

    /// Present only on a token issued for a request that arrived over Fabric. A
    /// release that predates it ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric: Option<FabricTransitClaims>,
}

/// The `fabric` claim: the peer gateway that sent the request, as the Fabric
/// handshake verified it, how many Fabric crossings the request had made when
/// it arrived, and the caller the receiving surface verified on it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricTransitClaims {
    /// The id of the sender's Remote gateway record on the issuing gateway.
    pub peer_gateway_id: String,
    /// The sender's issuer DID, once pairing established it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_issuer_did: Option<String>,
    /// Fabric crossings, the one that delivered the request included.
    pub hops: u8,
    /// The caller DID a presentation from one of the peer's connection issuers
    /// carried. Kept out of `sub`, which a release that predates this claim
    /// would read as the caller this gateway verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_did: Option<String>,
    /// The identity hash of the caller the receiving surface's own
    /// `source_auth` or resource token verified on the request, never one the
    /// peer asserted. Nested here, not in `user_identity_hash`, so a release
    /// that does not read it sees no principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_hash: Option<String>,
}

/// What a token issued on Fabric receive carries about the caller beyond the
/// `fabric` claim. It never carries a `sub`, and its only principal is
/// `fabric.principal_hash`, the caller the receiving surface verified itself.
pub struct FabricTransitTokenRequest<'request> {
    pub surface_id: &'request str,
    pub identity_source: &'request str,
    pub trace_id: Option<&'request str>,
    pub allowed_transit_points: Vec<String>,
    /// The claims the surface's Transit Points allowlist, taken from the JWT
    /// the receiving surface verified on the request.
    pub caller_context_fields: serde_json::Map<String, serde_json::Value>,
    pub fabric: FabricTransitClaims,
}

/// Issues and validates transit tokens.
#[derive(Clone)]
pub struct TransitTokenIssuer {
    /// The key tokens are signed with, shared by every clone of the issuer.
    shared: Arc<IssuerKey>,
    /// Directory the key is re-read from on reload; `None` disables reloading.
    key_directory: Option<PathBuf>,
    /// Gateway ID used as the `iss` claim.
    gateway_id: String,
}

/// The current signing key, the lock that serialises its reloads, holding the earliest time a
/// reload triggered by an unknown `kid` may start, whether a read of the key file is still
/// running, including one a reload gave up on, and the `kid` the last read found on disk.
struct IssuerKey {
    current: parking_lot::RwLock<Arc<TransitTokenKey>>,
    reload: Arc<tokio::sync::Mutex<Option<Instant>>>,
    read_running: Arc<AtomicBool>,
    kid_on_disk: parking_lot::Mutex<Option<String>>,
}

/// Clears the read-running flag when the read of the key file ends, however it ends.
struct ReadRunning(Arc<AtomicBool>);

impl Drop for ReadRunning {
    fn drop(&mut self) {
        self.0
            .store(false, Ordering::Release);
    }
}

/// Whether a key file may name its key `kid`: 1 to 64 ASCII letters, digits, `-` or `_`.
fn is_storable_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 64
        && kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn warn_reload_given_up(timeout: Duration) {
    tracing::warn!(
        target: "transit_token",
        "Transit token key reload was given up after {}s; keeping the current key",
        timeout.as_secs()
    );
}

impl TransitTokenIssuer {
    /// Create a new issuer with the given signing key and gateway ID.
    pub fn new(
        key: TransitTokenKey,
        gateway_id: String,
    ) -> Self {
        Self {
            shared: Arc::new(IssuerKey {
                current: parking_lot::RwLock::new(Arc::new(key)),
                reload: Arc::new(tokio::sync::Mutex::new(None)),
                read_running: Arc::new(AtomicBool::new(false)),
                kid_on_disk: parking_lot::Mutex::new(None),
            }),
            key_directory: None,
            gateway_id,
        }
    }

    /// Re-read the key from `directory` on reload.
    pub fn with_key_directory(
        mut self,
        directory: PathBuf,
    ) -> Self {
        self.key_directory = Some(directory);
        self
    }

    /// One snapshot of the current key. A caller that needs the `kid` and the
    /// secret takes one snapshot and reads both from it.
    fn key(&self) -> Arc<TransitTokenKey> {
        Arc::clone(&self.shared.current.read())
    }

    fn set_key(
        &self,
        key: TransitTokenKey,
    ) {
        *self.shared.current.write() = Arc::new(key);
    }

    /// [`Self::reload_key_within`] with no time limit, returning whether the key was replaced.
    #[cfg(test)]
    async fn reload_key(&self) -> bool {
        let mut guard = Arc::clone(&self.shared.reload)
            .lock_owned()
            .await;
        self.reload_locked(&mut guard, None)
            .await
            == KeyReload::Replaced
    }

    /// Re-read the key from the key directory and sign and accept tokens with it from now on,
    /// giving up after `timeout` so a stalled key directory or a reload already running cannot hold
    /// the caller. A key file that is missing, empty or unreadable keeps the current key and is
    /// logged. Waits for a reload already running, then reads the disk again. The current key stays
    /// in use when it gives up, which counts as [`KeyReload::NotReloaded`].
    pub(crate) async fn reload_key_within(
        &self,
        timeout: Duration,
    ) -> KeyReload {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = tokio::time::timeout_at(deadline, Arc::clone(&self.shared.reload).lock_owned()).await
        else {
            warn_reload_given_up(timeout);
            return KeyReload::NotReloaded;
        };
        self.reload_locked_until(&mut guard, deadline, timeout, None)
            .await
    }

    /// Start a reload in the background after a token named `kid`, a key this issuer does not
    /// hold. The reload replaces the current key only with a key on disk named `kid`. Does nothing
    /// without a key directory or a Tokio runtime, while a reload runs, or before the wait set by
    /// the last reload has passed, unless `kid` is the one the last read found on disk and no read
    /// is still running. The reload is given up after [`TRANSIT_KEY_RELOAD_TIMEOUT`]. Returns the
    /// reload task when one was started.
    fn reload_on_miss(
        &self,
        kid: &str,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.key_directory.as_ref()?;
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let mut guard = Arc::clone(&self.shared.reload)
            .try_lock_owned()
            .ok()?;
        if matches!(*guard, Some(next_allowed) if Instant::now() < next_allowed) && !self.names_kid_on_disk(kid) {
            return None;
        }
        let issuer = self.clone();
        let kid = kid.to_string();
        Some(runtime.spawn(async move {
            let _ = issuer
                .reload_locked_until(
                    &mut guard,
                    Instant::now() + TRANSIT_KEY_RELOAD_TIMEOUT,
                    TRANSIT_KEY_RELOAD_TIMEOUT,
                    Some(&kid),
                )
                .await;
        }))
    }

    /// Whether `kid` is the one the last read found on disk and not the current key's, while no
    /// read of the key file runs.
    fn names_kid_on_disk(
        &self,
        kid: &str,
    ) -> bool {
        self.key().kid != kid
            && !self
                .shared
                .read_running
                .load(Ordering::Acquire)
            && self
                .shared
                .kid_on_disk
                .lock()
                .as_deref()
                == Some(kid)
    }

    /// [`Self::reload_locked`], given up at `deadline`. A reload given up waits
    /// [`RELOAD_INTERVAL_AFTER_FAILURE`] from that moment before a miss may start another.
    async fn reload_locked_until(
        &self,
        next_allowed: &mut OwnedMutexGuard<Option<Instant>>,
        deadline: Instant,
        timeout: Duration,
        named_kid: Option<&str>,
    ) -> KeyReload {
        let reloaded = tokio::time::timeout_at(deadline, self.reload_locked(next_allowed, named_kid)).await;
        match reloaded {
            Ok(outcome) => outcome,
            Err(_) => {
                **next_allowed = Some(Instant::now() + RELOAD_INTERVAL_AFTER_FAILURE);
                warn_reload_given_up(timeout);
                KeyReload::NotReloaded
            }
        }
    }

    /// Reads the key file in a task of its own, so a read a reload gives up on keeps running to its
    /// end rather than being dropped while a blocking thread still waits on the file. `None`, with
    /// nothing started, while an earlier read is still running.
    fn start_key_read(
        &self,
        directory: PathBuf,
    ) -> Option<tokio::task::JoinHandle<Result<Option<TransitTokenKey>>>> {
        if self
            .shared
            .read_running
            .swap(true, Ordering::AcqRel)
        {
            return None;
        }
        let running = ReadRunning(Arc::clone(&self.shared.read_running));
        Some(tokio::spawn(async move {
            let _running = running;
            TransitTokenKey::load(&directory).await
        }))
    }

    /// Re-reads the key file and replaces the current key with the one on disk when it differs.
    /// With `named_kid`, the `kid` a token named, only a key on disk with that `kid` replaces it.
    async fn reload_locked(
        &self,
        next_allowed: &mut OwnedMutexGuard<Option<Instant>>,
        named_kid: Option<&str>,
    ) -> KeyReload {
        let Some(directory) = self.key_directory.as_deref() else {
            return KeyReload::Unchanged;
        };
        **next_allowed = Some(Instant::now() + RELOAD_INTERVAL_AFTER_FAILURE);
        *self.shared.kid_on_disk.lock() = None;
        let Some(read) = self.start_key_read(directory.to_path_buf()) else {
            tracing::warn!(
                directory = %directory.display(),
                "An earlier read of the transit token signing key has not ended; keeping the current key"
            );
            return KeyReload::NotReloaded;
        };
        let loaded = read
            .await
            .unwrap_or_else(|error| Err(anyhow::anyhow!("the key read task ended without a result: {error}")));
        let interval = match &loaded {
            Ok(Some(_)) => RELOAD_INTERVAL_AFTER_READ,
            _ => RELOAD_INTERVAL_AFTER_FAILURE,
        };
        **next_allowed = Some(Instant::now() + interval);
        *self.shared.kid_on_disk.lock() = loaded
            .as_ref()
            .ok()
            .and_then(|key| key.as_ref())
            .map(|key| key.kid.clone());
        match loaded {
            Ok(Some(key)) => {
                let current = self.key();
                if key.same_key(&current) && named_kid.is_none_or(|named| named == key.kid) {
                    return KeyReload::Unchanged;
                }
                if named_kid.is_some_and(|named| named != key.kid) {
                    tracing::info!(
                        directory = %directory.display(),
                        current_kid = %current.kid,
                        on_disk_kid = %key.kid,
                        "The transit token signing key on disk is not the one the refused token named; keeping \
                         the current key until a configuration reload or a promotion"
                    );
                    return KeyReload::Unchanged;
                }
                tracing::warn!(
                    directory = %directory.display(),
                    old_kid = %current.kid,
                    new_kid = %key.kid,
                    kid_changed = key.kid != current.kid,
                    "Transit token signing key replaced on disk; tokens signed with the previous key are refused"
                );
                self.set_key(key);
                KeyReload::Replaced
            }
            Ok(None) => {
                tracing::warn!(
                    directory = %directory.display(),
                    "No transit token signing key on disk to reload; keeping the current key"
                );
                KeyReload::NotReloaded
            }
            Err(error) => {
                tracing::warn!(
                    directory = %directory.display(),
                    error = %format!("{error:#}"),
                    "Could not reload the transit token signing key; keeping the current key"
                );
                KeyReload::NotReloaded
            }
        }
    }

    /// Issue a transit token for the given surface and caller context, living the
    /// default transit token lifetime.
    #[cfg(test)]
    pub fn issue(
        &self,
        surface_id: &str,
        caller_did: Option<&str>,
        identity_source: Option<&str>,
        caller_dna_uai: Option<&str>,
        user_identity_hash: Option<&str>,
        trace_id: Option<&str>,
        allowed_transit_points: Vec<String>,
    ) -> Result<String> {
        self.issue_with_caller_context(
            surface_id,
            caller_did,
            identity_source,
            caller_dna_uai,
            user_identity_hash,
            trace_id,
            allowed_transit_points,
            serde_json::Map::new(),
            crate::config::agent_surface::DEFAULT_TRANSIT_TOKEN_LIFETIME_SECS,
        )
    }

    /// Issue a transit token that lives `lifetime_secs`, which must be from 30
    /// to 900 seconds, and also carries an
    /// allowlisted set of caller-context fields for Transit Point Workload
    /// Binding. The caller is responsible for having already filtered
    /// `caller_context_fields` down to the operator-configured allowlist; the
    /// issuer copies them verbatim.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_caller_context(
        &self,
        surface_id: &str,
        caller_did: Option<&str>,
        identity_source: Option<&str>,
        caller_dna_uai: Option<&str>,
        user_identity_hash: Option<&str>,
        trace_id: Option<&str>,
        allowed_transit_points: Vec<String>,
        caller_context_fields: serde_json::Map<String, serde_json::Value>,
        lifetime_secs: u64,
    ) -> Result<String> {
        let (iat, exp) = Self::validity(lifetime_secs)?;
        let claims = TransitTokenClaims {
            iss: self.gateway_id.clone(),
            sub: caller_did.map(|s| s.to_string()),
            surface_id: surface_id.to_string(),
            iat,
            exp,
            jti: uuid::Uuid::new_v4().to_string(),
            identity_source: identity_source.map(|s| s.to_string()),
            caller_dna_uai: caller_dna_uai.map(|s| s.to_string()),
            user_identity_hash: user_identity_hash.map(|s| s.to_string()),
            caller_context_fields,
            trace_id: trace_id.map(|s| s.to_string()),
            allowed_transit_points,
            fabric: None,
        };

        self.sign(&claims)
    }

    /// Issue a token for a request that arrived over Fabric, living
    /// `lifetime_secs` as [`Self::issue_with_caller_context`] does. It carries no
    /// `user_identity_hash` or DNA UAI. Returns the token and its `jti`.
    pub fn issue_for_fabric_request(
        &self,
        request: FabricTransitTokenRequest<'_>,
        lifetime_secs: u64,
    ) -> Result<(String, String)> {
        let (iat, exp) = Self::validity(lifetime_secs)?;
        let jti = uuid::Uuid::new_v4().to_string();
        let claims = TransitTokenClaims {
            iss: self.gateway_id.clone(),
            sub: None,
            surface_id: request.surface_id.to_string(),
            iat,
            exp,
            jti: jti.clone(),
            identity_source: Some(
                request
                    .identity_source
                    .to_string(),
            ),
            caller_dna_uai: None,
            user_identity_hash: None,
            caller_context_fields: request.caller_context_fields,
            allowed_transit_points: request.allowed_transit_points,
            trace_id: request
                .trace_id
                .map(str::to_string),
            fabric: Some(request.fabric),
        };
        Ok((self.sign(&claims)?, jti))
    }

    /// The `iat` and `exp` of a token issued now that lives `lifetime_secs`,
    /// which must be from 30 to 900 seconds.
    fn validity(lifetime_secs: u64) -> Result<(u64, u64)> {
        use crate::config::agent_surface::{MAX_TRANSIT_TOKEN_LIFETIME_SECS, MIN_TRANSIT_TOKEN_LIFETIME_SECS};
        if !(MIN_TRANSIT_TOKEN_LIFETIME_SECS..=MAX_TRANSIT_TOKEN_LIFETIME_SECS).contains(&lifetime_secs) {
            anyhow::bail!(
                "transit token lifetime must be from {MIN_TRANSIT_TOKEN_LIFETIME_SECS} to \
                 {MAX_TRANSIT_TOKEN_LIFETIME_SECS} seconds, not {lifetime_secs}"
            );
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock error")?
            .as_secs();
        Ok((now, now + lifetime_secs))
    }

    /// Sign `claims` with this issuer's key, naming it in the `kid` header.
    pub(crate) fn sign(
        &self,
        claims: &TransitTokenClaims,
    ) -> Result<String> {
        let current = self.key();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(current.kid.clone());
        let key = EncodingKey::from_secret(current.secret.as_ref());

        encode(&header, claims, &key).context("failed to encode transit token")
    }

    /// [`Self::validate_for_transit_point`] without the surface and Transit Point checks. A token
    /// naming another `kid` also starts a rate-limited background re-read of the key file.
    #[cfg(test)]
    pub fn validate(
        &self,
        token: &str,
        allowed_lifetime_secs: u64,
    ) -> Result<TransitTokenClaims> {
        let claims = self.decode_claims(token)?;
        check_lifetime(&claims, allowed_lifetime_secs)?;
        Ok(claims)
    }

    /// Every check of [`Self::validate_for_transit_point`] that needs only the token.
    fn decode_claims(
        &self,
        token: &str,
    ) -> Result<TransitTokenClaims> {
        let header = decode_header(token).context("transit token validation failed")?;
        let current = self.key();
        if header.kid.as_deref() != Some(current.kid.as_str()) {
            if let Some(kid) = header
                .kid
                .as_deref()
                .filter(|kid| is_storable_kid(kid))
            {
                self.reload_on_miss(kid);
            }
            anyhow::bail!("transit token is not signed with this gateway's transit token key");
        }
        let key = DecodingKey::from_secret(current.secret.as_ref());
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[&self.gateway_id]);
        validation.validate_exp = true;
        validation.leeway = CLOCK_LEEWAY_SECS;

        let claims = decode::<TransitTokenClaims>(token, &key, &validation)
            .context("transit token validation failed")?
            .claims;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock error")?
            .as_secs();
        if claims.iat > now.saturating_add(CLOCK_LEEWAY_SECS) {
            anyhow::bail!("transit token is issued in the future");
        }
        if claims.exp <= claims.iat {
            anyhow::bail!("transit token lifetime is not one this gateway issues");
        }
        if claims.jti.is_empty() {
            anyhow::bail!("transit token has no token ID");
        }

        Ok(claims)
    }

    /// Validate a transit token and return the claims. A token whose `kid` does not name this
    /// issuer's key, or that has none, is refused before its signature is checked; one naming
    /// another `kid` also starts a rate-limited background re-read of the key file. A token is
    /// accepted any number of times until it expires; one issued in the future, without a token
    /// ID, issued for another surface than `surface_id`, not opening the Transit Point named
    /// `transit_point_name`, or living longer than `allowed_lifetime_secs` is refused, in that
    /// order, so a token for another surface is refused as such whatever its lifetime.
    ///
    /// `allowed_lifetime_secs` is the lifetime `surface_id` sets when the token is presented, so
    /// shortening it refuses the tokens already issued for longer, and lengthening it keeps the
    /// shorter ones only until their own expiry.
    pub fn validate_for_transit_point(
        &self,
        token: &str,
        surface_id: &str,
        transit_point_name: &str,
        allowed_lifetime_secs: u64,
    ) -> Result<TransitTokenClaims> {
        let claims = self.decode_claims(token)?;

        if claims.surface_id.is_empty() || claims.surface_id != surface_id {
            anyhow::bail!("transit token was issued for another surface");
        }

        // If allowed_transit_points is empty, all are allowed
        if !claims
            .allowed_transit_points
            .is_empty()
            && !claims
                .allowed_transit_points
                .contains(&transit_point_name.to_string())
        {
            anyhow::bail!("transit token not authorized for transit point '{}'", transit_point_name);
        }
        check_lifetime(&claims, allowed_lifetime_secs)?;

        Ok(claims)
    }
}

fn check_lifetime(
    claims: &TransitTokenClaims,
    allowed_lifetime_secs: u64,
) -> Result<()> {
    if claims.exp - claims.iat > allowed_lifetime_secs {
        anyhow::bail!("transit token lives longer than its surface allows");
    }
    Ok(())
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const LIFETIME: u64 = crate::config::agent_surface::DEFAULT_TRANSIT_TOKEN_LIFETIME_SECS;

    fn test_issuer() -> TransitTokenIssuer {
        TransitTokenIssuer::new(TransitTokenKey::from_parts("test-kid", [7; 32]), "gw-test-001".to_string())
    }

    fn claims_for(
        surface_id: &str,
        iat: u64,
        exp: u64,
    ) -> TransitTokenClaims {
        TransitTokenClaims {
            iss: "gw-test-001".to_string(),
            sub: None,
            surface_id: surface_id.to_string(),
            iat,
            exp,
            jti: uuid::Uuid::new_v4().to_string(),
            identity_source: None,
            caller_dna_uai: None,
            user_identity_hash: Some("victim-hash".to_string()),
            caller_context_fields: serde_json::Map::new(),
            allowed_transit_points: vec![],
            trace_id: None,
            fabric: None,
        }
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sign_with(
        header: Header,
        secret: &[u8],
        claims: &TransitTokenClaims,
    ) -> String {
        encode(&header, claims, &EncodingKey::from_secret(secret)).unwrap()
    }

    #[test]
    fn a_clone_sees_a_key_swapped_through_another_clone() {
        let issuer = test_issuer();
        let clone = issuer.clone();
        let old_token = issuer
            .issue("s1", None, None, None, None, None, vec![])
            .unwrap();

        clone.set_key(TransitTokenKey::from_parts("swapped-kid", [8; 32]));

        let new_token = issuer
            .issue("s1", None, None, None, None, None, vec![])
            .unwrap();
        assert_eq!(
            decode_header(&old_token)
                .unwrap()
                .kid
                .as_deref(),
            Some("test-kid")
        );
        assert_eq!(
            decode_header(&new_token)
                .unwrap()
                .kid
                .as_deref(),
            Some("swapped-kid")
        );
        assert!(
            clone
                .validate(&new_token, LIFETIME)
                .is_ok()
        );
        assert!(
            issuer
                .validate(&new_token, LIFETIME)
                .is_ok()
        );
        assert!(
            issuer
                .validate(&old_token, LIFETIME)
                .is_err()
        );
        assert!(
            clone
                .validate(&old_token, LIFETIME)
                .is_err()
        );
    }

    #[test]
    fn refuses_a_token_signed_with_the_key_derived_from_the_gateway_domain() {
        use sha2::{Digest, Sha256};

        let issuer = test_issuer();
        let derived = Sha256::new()
            .chain_update(b"transit-token-signing-key:")
            .chain_update(b"gw-test-001")
            .finalize();
        let now = now();
        let claims = claims_for("surf-001", now, now + 300);

        let without_kid = sign_with(Header::new(Algorithm::HS256), &derived, &claims);
        let mut with_kid = Header::new(Algorithm::HS256);
        with_kid.kid = Some("test-kid".to_string());
        let with_our_kid = sign_with(with_kid, &derived, &claims);

        for (token, reason) in [
            (without_kid, "transit token is not signed with this gateway's transit token key"),
            (with_our_kid, "transit token validation failed: InvalidSignature"),
        ] {
            assert_eq!(
                refusal(issuer.validate(&token, LIFETIME)),
                reason,
                "a token signed with the domain-derived key"
            );
        }
    }

    #[test]
    fn refuses_a_token_signed_by_another_gateway() {
        let ours = TransitTokenIssuer::new(TransitTokenKey::generate().unwrap(), "gw-test-001".to_string());
        let theirs = TransitTokenIssuer::new(TransitTokenKey::generate().unwrap(), "gw-test-001".to_string());
        let token = theirs
            .issue("surf-001", None, None, None, Some("victim-hash"), None, vec![])
            .unwrap();

        assert_eq!(
            refusal(ours.validate(&token, LIFETIME)),
            "transit token is not signed with this gateway's transit token key"
        );
        assert_eq!(
            theirs
                .validate(&token, LIFETIME)
                .unwrap()
                .user_identity_hash
                .as_deref(),
            Some("victim-hash")
        );
    }

    #[test]
    fn refuses_a_token_whose_kid_names_another_key() {
        let issuer = test_issuer();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("previous-kid".to_string());
        let now = now();
        let token = sign_with(header, &[7; 32], &claims_for("surf-001", now, now + 300));

        assert_eq!(
            refusal(issuer.validate(&token, LIFETIME)),
            "transit token is not signed with this gateway's transit token key"
        );
    }

    #[test]
    fn refuses_a_token_carrying_our_kid_but_another_secret() {
        let issuer = test_issuer();
        let forger =
            TransitTokenIssuer::new(TransitTokenKey::from_parts("test-kid", [8; 32]), "gw-test-001".to_string());
        let token = forger
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        assert_eq!(refusal(issuer.validate(&token, LIFETIME)), "transit token validation failed: InvalidSignature");
    }

    #[test]
    fn refuses_an_unsigned_token_and_one_signed_with_another_algorithm() {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let issuer = test_issuer();
        let now = now();
        let claims = claims_for("surf-001", now, now + 300);
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT","kid":"test-kid"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let mut hs384 = Header::new(Algorithm::HS384);
        hs384.kid = Some("test-kid".to_string());
        let other_algorithm = sign_with(hs384, &[7; 32], &claims);

        assert!(
            issuer
                .validate(&unsigned, LIFETIME)
                .is_err(),
            "alg:none must be refused"
        );
        assert_eq!(
            refusal(issuer.validate(&other_algorithm, LIFETIME)),
            "transit token validation failed: InvalidAlgorithm"
        );
    }

    #[test]
    fn refuses_a_genuine_token_whose_claims_were_altered() {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let issuer = test_issuer();
        let token = issuer
            .issue("surf-001", None, None, None, Some("caller-hash"), None, vec!["partner".to_string()])
            .unwrap();
        let [header, payload, signature]: [&str; 3] = token
            .split('.')
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        claims["user_identity_hash"] = "victim-hash".into();
        claims["allowed_transit_points"] = serde_json::json!([]);
        let altered = format!("{header}.{}.{signature}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()));

        assert!(
            issuer
                .validate(&token, LIFETIME)
                .is_ok()
        );
        assert_eq!(refusal(issuer.validate(&altered, LIFETIME)), "transit token validation failed: InvalidSignature");
    }

    /// Expiry and issue time allow 5 seconds of clock difference, and no more.
    /// Each case is retried when the clock ticks between signing and validating,
    /// which would move the boundary under it.
    #[test]
    fn allows_five_seconds_of_clock_difference_on_expiry_and_issue_time() {
        let issuer = test_issuer();
        for (case, iat_offset, exp_offset, accepted) in [
            ("expired within the leeway", -290, -3, true),
            ("expired beyond the leeway", -290, -7, false),
            ("issued at the edge of the leeway", 5, 300, true),
            ("issued just beyond the leeway", 6, 300, false),
        ] {
            let validated = loop {
                let now = now();
                let at = |offset: i64| now.saturating_add_signed(offset);
                let token = issuer
                    .sign(&claims_for("surf-001", at(iat_offset), at(exp_offset)))
                    .unwrap();
                let validated = issuer.validate(&token, LIFETIME);
                if self::now() == now {
                    break validated;
                }
            };
            assert_eq!(validated.is_ok(), accepted, "{case}: {:?}", validated.err());
        }
    }

    #[test]
    fn issued_tokens_name_the_signing_key() {
        let issuer = test_issuer();
        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        let header = decode_header(&token).unwrap();
        assert_eq!(header.kid.as_deref(), Some("test-kid"));
        assert_eq!(header.alg, Algorithm::HS256);
    }

    #[tokio::test]
    async fn a_new_key_is_created_once_and_reloaded_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();

        let first = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();
        let token = TransitTokenIssuer::new(first, "gw-test-001".to_string())
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        let restarted = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        let claims = TransitTokenIssuer::new(restarted, "gw-test-001".to_string())
            .validate(&token, LIFETIME)
            .unwrap();
        assert_eq!(claims.surface_id, "surf-001");
        let stored: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(KEY_FILE_NAME)).unwrap()).unwrap();
        assert_eq!(
            stored["kid"]
                .as_str()
                .map(str::len),
            Some(32)
        );
        assert_eq!(
            stored["key"]
                .as_str()
                .map(str::len),
            Some(64)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_restored_key_file_is_restricted_to_its_owner_when_loaded() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join(KEY_FILE_NAME);
        let created = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let loaded = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        assert_eq!(loaded.kid, created.kid);
        assert_eq!(
            std::fs::metadata(&key_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn instances_starting_together_on_one_storage_directory_share_one_key() {
        let dir = tempfile::tempdir().unwrap();

        let (active, standby) =
            tokio::join!(TransitTokenKey::load_or_create(dir.path()), TransitTokenKey::load_or_create(dir.path()));
        let active = TransitTokenIssuer::new(active.unwrap(), "gw-test-001".to_string());
        let standby = TransitTokenIssuer::new(standby.unwrap(), "gw-test-001".to_string());

        let token = active
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        assert_eq!(
            standby
                .validate(&token, LIFETIME)
                .unwrap()
                .surface_id,
            "surf-001"
        );
    }

    /// An SMB share (Azure Files), the usual persistent storage for Azure
    /// Container Apps, has no hard links. The key is still created once there and
    /// shared by the instances starting together on it.
    #[tokio::test]
    async fn instances_starting_together_share_one_key_where_there_are_no_hard_links() {
        crate::encryption::secret_file::simulate_link_failure(true);
        let dir = tempfile::tempdir().unwrap();

        let (active, standby) =
            tokio::join!(TransitTokenKey::load_or_create(dir.path()), TransitTokenKey::load_or_create(dir.path()));
        let active = TransitTokenIssuer::new(active.unwrap(), "gw-test-001".to_string());
        let standby = TransitTokenIssuer::new(standby.unwrap(), "gw-test-001".to_string());
        let restarted = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        let token = active
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        for issuer in [&standby, &TransitTokenIssuer::new(restarted, "gw-test-001".to_string())] {
            assert_eq!(
                issuer
                    .validate(&token, LIFETIME)
                    .unwrap()
                    .surface_id,
                "surf-001"
            );
        }
    }

    /// Created in place, a key file is briefly empty: the instance reading it
    /// waits for the creator to finish instead of refusing it as damaged.
    #[tokio::test]
    async fn a_key_file_another_instance_is_still_filling_is_read_once_it_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, "").unwrap();
        let being_filled = path.clone();
        let creator = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            std::fs::write(&being_filled, format!(r#"{{"kid":"filled-in-place","key":"{}"}}"#, hex::encode([3u8; 32])))
                .unwrap();
        });

        let loaded = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        creator.await.unwrap();
        assert_eq!(loaded.kid, "filled-in-place");
        assert_eq!(loaded.secret.as_ref(), &[3u8; 32][..]);
    }

    /// Under encryption at rest the file created in place is the `.enc` sibling,
    /// and a ciphertext caught half written fails to decrypt rather than to
    /// parse. That read failure is waited out the same way.
    #[tokio::test]
    async fn a_half_written_encrypted_key_file_is_read_once_it_is_complete() {
        crate::encryption::global::set_test_encryption(
            crate::config::EncryptionConfig {
                enabled: true,
                key_source: crate::config::KeySourceConfig::Environment,
                ..crate::config::EncryptionConfig::default()
            },
            crate::encryption::EncryptionService::new(crate::encryption::KeySource::Raw { key: [9u8; 32] }).unwrap(),
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        let enc_path = crate::encryption::secret_file::secret_enc_path(&path);
        crate::encryption::secret_file::write_secret_file(
            &path,
            &format!(r#"{{"kid":"filled-in-place","key":"{}"}}"#, hex::encode([3u8; 32])),
        )
        .await
        .unwrap();
        let complete = std::fs::read_to_string(&enc_path).unwrap();
        std::fs::write(&enc_path, &complete[..complete.len() - 4]).unwrap();
        let creator = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            std::fs::write(&enc_path, complete).unwrap();
        });

        let loaded = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        creator.await.unwrap();
        assert_eq!(loaded.kid, "filled-in-place");
        assert_eq!(loaded.secret.as_ref(), &[3u8; 32][..]);
    }

    /// A first start killed between creating the key file and filling it leaves
    /// it empty. The next start waits out the window for a creator that may still
    /// be filling it, then creates the key again instead of refusing the empty
    /// file for good. The clock is paused so the wait passes instantly.
    #[tokio::test(start_paused = true)]
    async fn an_empty_key_file_left_by_an_interrupted_first_start_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, "").unwrap();

        let created = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(stored["kid"].as_str(), Some(created.kid.as_str()));
        assert_eq!(
            stored["key"].as_str(),
            Some(hex::encode(created.secret.as_ref()).as_str()),
            "the new key is the one written to the empty file"
        );
        let reloaded = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();
        assert_eq!(reloaded.kid, created.kid);
        assert_eq!(reloaded.secret.as_ref(), created.secret.as_ref());
    }

    /// Two instances recovering the same empty leftover must end on one key. The
    /// one that loses the re-creation reads the winner's key instead of stopping,
    /// which it can only do because the read-then-create retry has a window of
    /// its own: waiting the leftover out spends a whole window first.
    #[tokio::test(start_paused = true)]
    async fn instances_recovering_the_same_empty_key_file_share_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, "").unwrap();

        let (first, second) =
            tokio::join!(TransitTokenKey::load_or_create(dir.path()), TransitTokenKey::load_or_create(dir.path()));
        let (first, second) = (first.unwrap(), second.unwrap());

        assert_eq!(first.kid, second.kid, "both instances must end on one key");
        assert_eq!(first.secret.as_ref(), second.secret.as_ref());
        let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(stored["kid"].as_str(), Some(first.kid.as_str()), "the shared key is the one on disk");
    }

    /// The clock is paused so the retries of each damaged file pass instantly
    /// instead of waiting out the unreadable key file wait six times over.
    #[tokio::test(start_paused = true)]
    async fn a_damaged_key_file_stops_the_load_rather_than_being_replaced() {
        for damaged in [
            "not json",
            r#"{"kid":"k1","key":"abcd"}"#,
            r#"{"kid":"k1","key":"zz00000000000000000000000000000000000000000000000000000000000000"}"#,
            r#"{"kid":"","key":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            r#"{"kid":"k 1","key":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            r#"{"kid":"k1","key":"0000000000000000000000000000000000000000000000000000000000000000","extra":1}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(KEY_FILE_NAME), damaged).unwrap();

            let error = TransitTokenKey::load_or_create(dir.path())
                .await
                .err()
                .unwrap_or_else(|| panic!("{damaged} must not load"));

            assert!(
                error
                    .to_string()
                    .contains("Invalid transit token signing key"),
                "{damaged}: {error}"
            );
            assert_eq!(std::fs::read_to_string(dir.path().join(KEY_FILE_NAME)).unwrap(), damaged);
        }
    }

    #[tokio::test]
    async fn the_key_is_stored_encrypted_when_encryption_at_rest_is_enabled() {
        crate::encryption::global::set_test_encryption(
            crate::config::EncryptionConfig {
                enabled: true,
                key_source: crate::config::KeySourceConfig::Environment,
                ..crate::config::EncryptionConfig::default()
            },
            crate::encryption::EncryptionService::new(crate::encryption::KeySource::Raw { key: [9u8; 32] }).unwrap(),
        );
        let dir = tempfile::tempdir().unwrap();

        let created = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        let path = dir.path().join(KEY_FILE_NAME);
        assert!(!path.exists(), "the key must not be written in plaintext");
        let on_disk = std::fs::read_to_string(crate::encryption::secret_file::secret_enc_path(&path)).unwrap();
        assert!(!on_disk.contains(&hex::encode(created.secret.as_ref())));
        let reloaded = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();
        assert_eq!(reloaded.kid, created.kid);
        assert_eq!(reloaded.secret.as_ref(), created.secret.as_ref());
    }

    #[tokio::test]
    async fn load_reads_the_key_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let created = TransitTokenKey::load_or_create(dir.path())
            .await
            .unwrap();

        let loaded = TransitTokenKey::load(dir.path())
            .await
            .unwrap()
            .expect("the stored key");

        assert_eq!(loaded.kid, created.kid);
        assert_eq!(loaded.secret.as_ref(), created.secret.as_ref());
    }

    #[tokio::test]
    async fn load_finds_no_key_and_creates_none_when_the_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();

        assert!(
            TransitTokenKey::load(dir.path())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !dir.path()
                .join(KEY_FILE_NAME)
                .exists()
        );
    }

    #[tokio::test]
    async fn load_refuses_a_damaged_key_file_and_leaves_it_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE_NAME);
        std::fs::write(&path, r#"{"kid":"k1","key":"abcd"}"#).unwrap();

        let error = TransitTokenKey::load(dir.path())
            .await
            .err()
            .expect("a damaged key file must not load");

        assert!(
            error
                .to_string()
                .contains("Invalid transit token signing key"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"kid":"k1","key":"abcd"}"#);
    }

    fn write_key_file(
        directory: &Path,
        kid: &str,
        secret: [u8; 32],
    ) {
        std::fs::write(directory.join(KEY_FILE_NAME), format!(r#"{{"kid":"{kid}","key":"{}"}}"#, hex::encode(secret)))
            .unwrap();
    }

    /// An issuer reloading from `directory`, whose current key is the one written there as `kid`.
    fn reloading_issuer(
        directory: &Path,
        kid: &str,
        secret: [u8; 32],
    ) -> TransitTokenIssuer {
        write_key_file(directory, kid, secret);
        TransitTokenIssuer::new(TransitTokenKey::from_parts(kid, secret), "gw-test-001".to_string())
            .with_key_directory(directory.to_path_buf())
    }

    fn current_kid(issuer: &TransitTokenIssuer) -> String {
        issuer.key().kid.clone()
    }

    #[tokio::test]
    async fn a_reload_accepts_tokens_of_the_replaced_key_file_and_refuses_the_old_keys() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let old_token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let other_instance =
            TransitTokenIssuer::new(TransitTokenKey::from_parts("new-kid", [2; 32]), "gw-test-001".to_string());
        let new_token = other_instance
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        assert!(issuer.reload_key().await);

        assert_eq!(
            issuer
                .validate(&new_token, LIFETIME)
                .unwrap()
                .surface_id,
            "surf-001"
        );
        assert_eq!(
            refusal(issuer.validate(&old_token, LIFETIME)),
            "transit token is not signed with this gateway's transit token key"
        );
        let reissued = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        assert_eq!(
            decode_header(&reissued)
                .unwrap()
                .kid
                .as_deref(),
            Some("new-kid")
        );
    }

    #[tokio::test]
    async fn a_reload_keeps_the_current_key_when_the_key_file_is_missing_empty_or_damaged() {
        for (case, content) in [("missing", None), ("empty", Some("")), ("damaged", Some("not json"))] {
            let dir = tempfile::tempdir().unwrap();
            let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
            let token = issuer
                .issue("surf-001", None, None, None, None, None, vec![])
                .unwrap();
            let path = dir.path().join(KEY_FILE_NAME);
            match content {
                None => std::fs::remove_file(&path).unwrap(),
                Some(content) => std::fs::write(&path, content).unwrap(),
            }

            assert!(!issuer.reload_key().await, "{case}");

            assert!(
                issuer
                    .validate(&token, LIFETIME)
                    .is_ok(),
                "{case}: the current key must still validate"
            );
            assert_eq!(current_kid(&issuer), "old-kid", "{case}");
            match content {
                None => assert!(!path.exists(), "{case}: no key file may be created"),
                Some(content) => assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "{case}"),
            }
        }
    }

    #[tokio::test]
    async fn a_reload_of_the_same_key_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "same-kid", [1; 32]);
        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        assert!(!issuer.reload_key().await);

        assert!(
            issuer
                .validate(&token, LIFETIME)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_reload_of_the_same_kid_and_secret_reports_it_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "same-kid", [1; 32]);

        assert_eq!(
            issuer
                .reload_key_within(Duration::from_secs(10))
                .await,
            KeyReload::Unchanged
        );
    }

    #[tokio::test]
    async fn a_reload_replaces_a_key_file_that_keeps_the_kid_with_another_secret() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "same-kid", [1; 32]);
        let old_token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        write_key_file(dir.path(), "same-kid", [2; 32]);
        let other_instance =
            TransitTokenIssuer::new(TransitTokenKey::from_parts("same-kid", [2; 32]), "gw-test-001".to_string());
        let new_token = other_instance
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        assert_eq!(
            issuer
                .reload_key_within(Duration::from_secs(10))
                .await,
            KeyReload::Replaced
        );

        assert_eq!(
            issuer
                .validate(&new_token, LIFETIME)
                .unwrap()
                .surface_id,
            "surf-001"
        );
        assert_eq!(refusal(issuer.validate(&old_token, LIFETIME)), "transit token validation failed: InvalidSignature");
        assert_eq!(current_kid(&issuer), "same-kid");
    }

    #[tokio::test]
    async fn a_reload_without_a_key_directory_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        write_key_file(dir.path(), "on-disk-kid", [2; 32]);
        let issuer = test_issuer();

        assert!(!issuer.reload_key().await);

        assert_eq!(current_kid(&issuer), "test-kid");
    }

    /// A manual reload waits for one already running and then reads the disk itself, so it ends
    /// on the key written while the first was in flight.
    #[tokio::test]
    async fn a_reload_waiting_behind_another_ends_on_the_key_on_disk_now() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "first-kid", [1; 32]);
        write_key_file(dir.path(), "second-kid", [2; 32]);
        let mut in_flight = Arc::clone(&issuer.shared.reload)
            .lock_owned()
            .await;
        assert_eq!(
            issuer
                .reload_locked(&mut in_flight, None)
                .await,
            KeyReload::Replaced
        );

        let manual = tokio::spawn({
            let issuer = issuer.clone();
            async move { issuer.reload_key().await }
        });
        tokio::task::yield_now().await;
        assert!(!manual.is_finished(), "the manual reload must wait for the one in flight");
        write_key_file(dir.path(), "third-kid", [3; 32]);
        drop(in_flight);

        assert!(manual.await.unwrap());
        assert_eq!(current_kid(&issuer), "third-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_reload_sets_when_the_next_reload_on_an_unknown_kid_may_start() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let wait_set_by_a_reload = || async {
            let started = Instant::now();
            issuer.reload_key().await;
            let next_allowed = issuer
                .shared
                .reload
                .lock()
                .await
                .expect("a reload records when the next may start");
            next_allowed - started
        };

        let after_read = wait_set_by_a_reload().await;
        assert!(after_read >= RELOAD_INTERVAL_AFTER_READ, "{after_read:?}");

        std::fs::write(dir.path().join(KEY_FILE_NAME), "not json").unwrap();
        let after_failure = wait_set_by_a_reload().await;
        assert!(
            (RELOAD_INTERVAL_AFTER_FAILURE..RELOAD_INTERVAL_AFTER_READ).contains(&after_failure),
            "{after_failure:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_manual_reload_ignores_the_wait_before_the_next_reload() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        *issuer
            .shared
            .reload
            .lock()
            .await = Some(Instant::now() + Duration::from_secs(3600));
        write_key_file(dir.path(), "new-kid", [2; 32]);

        assert!(issuer.reload_key().await);

        assert_eq!(current_kid(&issuer), "new-kid");
    }

    const NOT_OUR_KEY: &str = "transit token is not signed with this gateway's transit token key";

    fn token_named(
        kid: &str,
        secret: [u8; 32],
    ) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        let now = now();
        sign_with(header, &secret, &claims_for("surf-001", now, now + 300))
    }

    /// Waits for a reload in flight to finish.
    async fn settle(issuer: &TransitTokenIssuer) {
        drop(
            issuer
                .shared
                .reload
                .lock()
                .await,
        );
    }

    fn no_reload_ran(issuer: &TransitTokenIssuer) -> bool {
        issuer
            .shared
            .reload
            .try_lock()
            .is_ok_and(|next_allowed| next_allowed.is_none())
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_naming_another_key_is_refused_and_reloads_the_key_once_per_wait() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let new_token = token_named("new-kid", [2; 32]);

        assert_eq!(refusal(issuer.validate(&new_token, LIFETIME)), NOT_OUR_KEY, "the token that starts the reload");
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "new-kid");
        assert!(
            issuer
                .validate(&new_token, LIFETIME)
                .is_ok()
        );

        write_key_file(dir.path(), "third-kid", [3; 32]);
        let third_token = token_named("third-kid", [3; 32]);
        for _ in 0..100 {
            assert_eq!(refusal(issuer.validate(&third_token, LIFETIME)), NOT_OUR_KEY);
            tokio::task::yield_now().await;
        }
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "new-kid", "no reload may start before the wait has passed");

        tokio::time::advance(RELOAD_INTERVAL_AFTER_READ).await;
        assert_eq!(refusal(issuer.validate(&third_token, LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "third-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_hundred_misses_start_one_reload() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);

        let mut started = 0;
        for _ in 0..100 {
            if issuer
                .reload_on_miss("new-kid")
                .is_some()
            {
                started += 1;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(started, 1);
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "new-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_without_a_kid_or_with_an_undecodable_header_starts_no_reload() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let now = now();
        let without_kid = sign_with(Header::new(Algorithm::HS256), &[2; 32], &claims_for("surf-001", now, now + 300));

        assert_eq!(refusal(issuer.validate(&without_kid, LIFETIME)), NOT_OUR_KEY);
        assert!(refusal(issuer.validate("not.a.token", LIFETIME)).starts_with("transit token validation failed"));

        settle(&issuer).await;
        assert!(no_reload_ran(&issuer));
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_miss_keeps_the_current_key_when_the_key_on_disk_has_another_kid() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let current_token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        write_key_file(dir.path(), "new-kid", [2; 32]);

        assert_eq!(refusal(issuer.validate(&token_named("stale-kid", [3; 32]), LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;

        assert!(!no_reload_ran(&issuer), "the miss reads the key file");
        assert_eq!(current_kid(&issuer), "old-kid");
        assert!(
            issuer
                .validate(&current_token, LIFETIME)
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_naming_the_kid_on_disk_reloads_within_the_wait_a_made_up_kid_started() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);

        assert_eq!(refusal(issuer.validate(&token_named("made-up-kid", [3; 32]), LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "old-kid");

        assert!(
            issuer
                .reload_on_miss("other-made-up-kid")
                .is_none(),
            "a kid the last read did not find waits"
        );

        let new_token = token_named("new-kid", [2; 32]);
        assert_eq!(refusal(issuer.validate(&new_token, LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;
        assert_eq!(current_kid(&issuer), "new-kid");
        assert!(
            issuer
                .validate(&new_token, LIFETIME)
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_naming_the_kid_on_disk_waits_while_a_read_still_runs() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        assert!(
            issuer
                .reload_on_miss("made-up-kid")
                .expect("a reload starts")
                .await
                .is_ok()
        );
        issuer
            .shared
            .read_running
            .store(true, Ordering::Release);

        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none()
        );
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_miss_keeps_the_current_key_when_the_key_on_disk_keeps_its_kid_with_another_secret() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let current_token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        write_key_file(dir.path(), "old-kid", [2; 32]);

        assert_eq!(refusal(issuer.validate(&token_named("stale-kid", [3; 32]), LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;

        assert!(!no_reload_ran(&issuer), "the miss reads the key file");
        assert!(
            issuer
                .validate(&current_token, LIFETIME)
                .is_ok(),
            "the secret is replaced only by a configuration reload or a promotion"
        );
        assert!(issuer.reload_key().await, "a configuration reload applies it");
        assert_eq!(
            refusal(issuer.validate(&current_token, LIFETIME)),
            "transit token validation failed: InvalidSignature"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_naming_a_kid_no_key_file_can_hold_starts_no_reload() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);

        for kid in ["", "new kid", "new-kid/../x", &"k".repeat(65)] {
            assert_eq!(refusal(issuer.validate(&token_named(kid, [2; 32]), LIFETIME)), NOT_OUR_KEY, "{kid:?}");
        }

        settle(&issuer).await;
        assert!(no_reload_ran(&issuer));
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[test]
    fn a_storable_kid_is_1_to_64_letters_digits_dashes_or_underscores() {
        for kid in ["k", "new-kid", "new_kid_2", &"k".repeat(64)] {
            assert!(is_storable_kid(kid), "{kid:?}");
        }
        for kid in ["", "new kid", "kid.1", "kïd", &"k".repeat(65)] {
            assert!(!is_storable_kid(kid), "{kid:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_miss_without_a_key_directory_starts_no_reload() {
        let issuer = test_issuer();

        assert_eq!(refusal(issuer.validate(&token_named("other-kid", [2; 32]), LIFETIME)), NOT_OUR_KEY);

        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none()
        );
        assert!(no_reload_ran(&issuer));
    }

    #[test]
    fn a_miss_outside_a_tokio_runtime_starts_no_reload() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);

        assert_eq!(refusal(issuer.validate(&token_named("new-kid", [2; 32]), LIFETIME)), NOT_OUR_KEY);

        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none()
        );
        assert!(no_reload_ran(&issuer));
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_miss_after_an_aborted_reload_reloads_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let aborted = issuer
            .reload_on_miss("new-kid")
            .expect("a reload starts");
        aborted.abort();
        assert!(
            aborted
                .await
                .unwrap_err()
                .is_cancelled()
        );
        assert!(no_reload_ran(&issuer));

        assert_eq!(refusal(issuer.validate(&token_named("new-kid", [2; 32]), LIFETIME)), NOT_OUR_KEY);
        settle(&issuer).await;

        assert_eq!(current_kid(&issuer), "new-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_manual_reload_after_a_reload_started_by_a_miss_completes() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let deadline = Duration::from_secs(5);

        assert_eq!(refusal(issuer.validate(&token_named("new-kid", [2; 32]), LIFETIME)), NOT_OUR_KEY);
        tokio::time::timeout(deadline, settle(&issuer))
            .await
            .expect("the reload started by the miss completes");
        assert_eq!(current_kid(&issuer), "new-kid");

        write_key_file(dir.path(), "third-kid", [3; 32]);
        assert!(
            tokio::time::timeout(deadline, issuer.reload_key())
                .await
                .expect("the manual reload completes")
        );
        assert_eq!(current_kid(&issuer), "third-kid");
    }

    #[tokio::test]
    async fn a_reload_within_a_time_limit_ends_on_the_replaced_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);

        assert_eq!(
            issuer
                .reload_key_within(Duration::from_secs(10))
                .await,
            KeyReload::Replaced
        );

        assert_eq!(current_kid(&issuer), "new-kid");
    }

    #[tokio::test]
    async fn a_reload_within_a_time_limit_reports_whether_it_read_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let limit = Duration::from_secs(10);

        assert_eq!(
            issuer
                .reload_key_within(limit)
                .await,
            KeyReload::Unchanged,
            "same kid"
        );

        std::fs::write(dir.path().join(KEY_FILE_NAME), "not json").unwrap();
        assert_eq!(
            issuer
                .reload_key_within(limit)
                .await,
            KeyReload::NotReloaded,
            "damaged"
        );

        std::fs::remove_file(dir.path().join(KEY_FILE_NAME)).unwrap();
        assert_eq!(
            issuer
                .reload_key_within(limit)
                .await,
            KeyReload::NotReloaded,
            "missing"
        );

        assert_eq!(
            test_issuer()
                .reload_key_within(limit)
                .await,
            KeyReload::Unchanged,
            "no key directory"
        );
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[tokio::test(start_paused = true)]
    async fn a_reload_within_a_time_limit_gives_up_behind_a_running_reload_and_keeps_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        write_key_file(dir.path(), "new-kid", [2; 32]);
        let limit = Duration::from_secs(10);
        let _running = Arc::clone(&issuer.shared.reload)
            .lock_owned()
            .await;
        let started = Instant::now();

        assert_eq!(
            issuer
                .reload_key_within(limit)
                .await,
            KeyReload::NotReloaded
        );

        assert!(started.elapsed() >= limit, "{:?}", started.elapsed());
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    /// A key directory whose key file is a FIFO nobody writes to, so a read of it blocks until this
    /// is dropped. Dropping it hands the FIFO and the directory to a detached thread, which opens the
    /// FIFO for writing, meeting the read whenever it reaches the file and ending it so the runtime
    /// can shut down, and only then removes the directory; a read that never started leaves only
    /// that thread and the directory behind.
    #[cfg(unix)]
    struct StalledKeyFile {
        fifo: PathBuf,
        dir: Option<tempfile::TempDir>,
    }

    #[cfg(unix)]
    impl Drop for StalledKeyFile {
        fn drop(&mut self) {
            let fifo = self.fifo.clone();
            let dir = self.dir.take();
            std::thread::spawn(move || {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&fifo);
                drop(dir);
            });
        }
    }

    /// An issuer reloading from a key directory whose key file is stalled; see [`StalledKeyFile`].
    #[cfg(unix)]
    fn stalled_issuer() -> (TransitTokenIssuer, StalledKeyFile) {
        let dir = tempfile::tempdir().unwrap();
        let issuer = reloading_issuer(dir.path(), "old-kid", [1; 32]);
        let fifo = dir.path().join(KEY_FILE_NAME);
        std::fs::remove_file(&fifo).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed: {made}");
        (issuer, StalledKeyFile { fifo, dir: Some(dir) })
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_reload_given_up_on_a_stalled_key_file_forgets_the_kid_on_disk() {
        let (issuer, _stalled) = stalled_issuer();
        *issuer
            .shared
            .kid_on_disk
            .lock() = Some("new-kid".to_string());
        let reload = tokio::spawn({
            let issuer = issuer.clone();
            async move {
                issuer
                    .reload_key_within(TRANSIT_KEY_RELOAD_TIMEOUT)
                    .await
            }
        });
        tokio::task::yield_now().await;

        tokio::time::advance(TRANSIT_KEY_RELOAD_TIMEOUT).await;

        assert_eq!(reload.await.unwrap(), KeyReload::NotReloaded);
        assert_eq!(
            *issuer
                .shared
                .kid_on_disk
                .lock(),
            None
        );
        issuer
            .shared
            .read_running
            .store(false, Ordering::Release);
        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none(),
            "a token naming the kid an earlier read found waits after a reload is given up"
        );
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_reload_given_up_on_a_stalled_key_file_leaves_the_wait_after_a_failed_read() {
        let (issuer, _stalled) = stalled_issuer();
        let reload = tokio::spawn({
            let issuer = issuer.clone();
            async move {
                issuer
                    .reload_key_within(TRANSIT_KEY_RELOAD_TIMEOUT)
                    .await
            }
        });
        tokio::task::yield_now().await;

        tokio::time::advance(TRANSIT_KEY_RELOAD_TIMEOUT).await;

        assert_eq!(reload.await.unwrap(), KeyReload::NotReloaded);
        let next_allowed = issuer
            .shared
            .reload
            .try_lock()
            .expect("a reload given up releases the lock")
            .expect("a reload given up records when the next may start");
        assert!(next_allowed > Instant::now(), "the wait runs from the moment the reload was given up");
        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none(),
            "no reload may start before the wait has passed"
        );
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_reload_while_a_given_up_read_is_still_stuck_starts_no_other_read() {
        use futures::FutureExt as _;

        let (issuer, _stalled) = stalled_issuer();
        let first = tokio::spawn({
            let issuer = issuer.clone();
            async move {
                issuer
                    .reload_key_within(TRANSIT_KEY_RELOAD_TIMEOUT)
                    .await
            }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(TRANSIT_KEY_RELOAD_TIMEOUT).await;
        assert_eq!(first.await.unwrap(), KeyReload::NotReloaded);

        assert_eq!(
            issuer
                .reload_key_within(TRANSIT_KEY_RELOAD_TIMEOUT)
                .now_or_never(),
            Some(KeyReload::NotReloaded),
            "a reload behind a stuck read answers at once, without reading"
        );
        assert!(
            issuer
                .shared
                .read_running
                .load(Ordering::Acquire),
            "the first read is still the one running"
        );
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_reload_started_by_a_miss_on_a_stalled_key_file_releases_the_lock_after_the_limit() {
        let (issuer, _stalled) = stalled_issuer();
        let reload = issuer
            .reload_on_miss("new-kid")
            .expect("a reload starts");
        tokio::task::yield_now().await;
        assert!(
            issuer
                .shared
                .reload
                .try_lock()
                .is_err(),
            "the reload holds the lock while the read stalls"
        );

        tokio::time::advance(TRANSIT_KEY_RELOAD_TIMEOUT).await;

        reload
            .await
            .expect("the reload task ends");
        assert!(
            issuer
                .shared
                .reload
                .try_lock()
                .is_ok_and(|next_allowed| next_allowed.is_some_and(|next_allowed| next_allowed > Instant::now())),
            "a reload given up releases the lock and waits from that moment before the next"
        );
        assert!(
            issuer
                .reload_on_miss("new-kid")
                .is_none(),
            "no reload may start before the wait has passed"
        );
        assert_eq!(current_kid(&issuer), "old-kid");
    }

    #[test]
    fn test_issue_and_validate() {
        let issuer = test_issuer();

        let token = issuer
            .issue(
                "surf-001",
                Some("did:example:caller"),
                Some("gateway_computed"),
                Some("uai:123"),
                Some("abc123hash"),
                Some("trace-abc-123"),
                vec![],
            )
            .unwrap();

        let claims = issuer
            .validate(&token, LIFETIME)
            .unwrap();
        assert_eq!(claims.iss, "gw-test-001");
        assert_eq!(claims.sub, Some("did:example:caller".to_string()));
        assert_eq!(claims.surface_id, "surf-001");
        assert_eq!(claims.identity_source, Some("gateway_computed".to_string()));
        assert_eq!(claims.caller_dna_uai, Some("uai:123".to_string()));
        assert_eq!(claims.user_identity_hash, Some("abc123hash".to_string()));
        assert_eq!(claims.trace_id, Some("trace-abc-123".to_string()));
        assert!(
            claims
                .allowed_transit_points
                .is_empty()
        );
    }

    #[test]
    fn test_validate_expired_token() {
        let issuer = test_issuer();

        // Manually create a token with exp in the past
        let past = 1000u64; // Unix timestamp 1000 (1970)
        let claims = TransitTokenClaims {
            iss: "gw-test-001".to_string(),
            sub: None,
            surface_id: "surf-001".to_string(),
            iat: past,
            exp: past + 1,
            jti: "expired-jti".to_string(),
            identity_source: None,
            caller_dna_uai: None,
            user_identity_hash: None,
            caller_context_fields: serde_json::Map::new(),
            trace_id: None,
            allowed_transit_points: vec![],
            fabric: None,
        };

        let token = issuer.sign(&claims).unwrap();

        let result = issuer.validate(&token, LIFETIME);
        assert!(result.is_err(), "expired token should be rejected");
    }

    #[test]
    fn test_validate_for_transit_point_allowed() {
        let issuer = test_issuer();

        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec!["github-api".to_string(), "partner".to_string()])
            .unwrap();

        // Allowed
        let claims = issuer
            .validate_for_transit_point(&token, "surf-001", "github-api", LIFETIME)
            .unwrap();
        assert_eq!(claims.surface_id, "surf-001");

        // Also allowed
        assert!(
            issuer
                .validate_for_transit_point(&token, "surf-001", "partner", LIFETIME)
                .is_ok()
        );

        // Not allowed
        let result = issuer.validate_for_transit_point(&token, "surf-001", "unauthorized-point", LIFETIME);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_for_transit_point_empty_means_all() {
        let issuer = test_issuer();

        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        // Empty allowed_transit_points means all are permitted
        assert!(
            issuer
                .validate_for_transit_point(&token, "surf-001", "any-point", LIFETIME)
                .is_ok()
        );
    }

    #[test]
    fn refuses_a_token_issued_for_another_surface_on_a_transit_point_of_the_same_alias() {
        let issuer = test_issuer();
        let token = issuer
            .issue("surface-a", None, None, None, Some("victim-hash"), None, vec!["partner".to_string()])
            .unwrap();

        let error = issuer
            .validate_for_transit_point(&token, "surface-b", "partner", LIFETIME)
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("another surface"),
            "{error}"
        );
        assert!(
            issuer
                .validate_for_transit_point(&token, "surface-a", "partner", LIFETIME)
                .is_ok()
        );
    }

    #[test]
    fn refuses_a_longer_lived_token_for_another_surface_as_issued_for_another_surface() {
        let issuer = test_issuer();
        let now = now();
        let token = issuer
            .sign(&claims_for("surface-b", now, now + 900))
            .unwrap();

        assert_eq!(
            refusal(issuer.validate_for_transit_point(&token, "surface-a", "partner", LIFETIME)),
            "transit token was issued for another surface"
        );
        assert_eq!(
            refusal(issuer.validate_for_transit_point(&token, "surface-b", "partner", LIFETIME)),
            "transit token lives longer than its surface allows"
        );
    }

    /// Why `validated` was refused, with every cause.
    fn refusal(validated: Result<TransitTokenClaims>) -> String {
        format!("{:#}", validated.unwrap_err())
    }

    #[test]
    fn refuses_a_token_without_a_surface() {
        let issuer = test_issuer();
        let now = now();
        let token = issuer
            .sign(&claims_for("", now, now + 300))
            .unwrap();

        assert_eq!(
            refusal(issuer.validate_for_transit_point(&token, "", "partner", LIFETIME)),
            "transit token was issued for another surface"
        );
    }

    #[test]
    fn refuses_tokens_living_longer_than_their_surface_allows_or_issued_in_the_future() {
        let issuer = test_issuer();
        let now = now();
        for (case, iat, exp, reason) in [
            ("thirty days", now, now + 30 * 24 * 3600, "transit token lives longer than its surface allows"),
            ("one second too long", now - 10, now + 291, "transit token lives longer than its surface allows"),
            ("issued in the future", now + 60, now + 300, "transit token is issued in the future"),
            ("expires when issued", now, now, "transit token lifetime is not one this gateway issues"),
            ("expires before it is issued", now, now - 1, "transit token lifetime is not one this gateway issues"),
            ("expired beyond the leeway", now - 300, now - 30, "transit token validation failed: ExpiredSignature"),
        ] {
            let token = issuer
                .sign(&claims_for("surf-001", iat, exp))
                .unwrap();
            assert_eq!(
                refusal(issuer.validate_for_transit_point(&token, "surf-001", "partner", LIFETIME)),
                reason,
                "{case} must be refused for its lifetime"
            );
        }
    }

    #[test]
    fn refuses_a_token_without_a_token_id() {
        let issuer = test_issuer();
        let now = now();
        let mut claims = claims_for("surf-001", now, now + 300);
        claims.jti = String::new();
        let token = issuer.sign(&claims).unwrap();

        assert_eq!(refusal(issuer.validate(&token, LIFETIME)), "transit token has no token ID");
    }

    #[test]
    fn accepts_the_same_token_again_and_again_within_its_lifetime() {
        let issuer = test_issuer();
        let token = issuer
            .issue("surf-001", None, None, None, Some("caller-hash"), None, vec![])
            .unwrap();
        let now = now();
        let near_expiry = issuer
            .sign(&claims_for("surf-001", now - 298, now + 2))
            .unwrap();

        for _ in 0..5 {
            for token in [&token, &near_expiry] {
                assert_eq!(
                    issuer
                        .validate_for_transit_point(token, "surf-001", "partner", LIFETIME)
                        .unwrap()
                        .surface_id,
                    "surf-001"
                );
            }
        }
    }

    fn issue_living(
        issuer: &TransitTokenIssuer,
        lifetime_secs: u64,
    ) -> String {
        issuer
            .issue_with_caller_context(
                "surf-001",
                None,
                None,
                None,
                Some("caller-hash"),
                None,
                vec![],
                serde_json::Map::new(),
                lifetime_secs,
            )
            .unwrap()
    }

    #[test]
    fn issues_tokens_living_the_lifetime_asked_for() {
        let issuer = test_issuer();

        for lifetime in [30, LIFETIME, 600, 900] {
            let claims = issuer
                .validate(&issue_living(&issuer, lifetime), lifetime)
                .unwrap();

            assert_eq!(claims.exp - claims.iat, lifetime);
        }
    }

    #[test]
    fn checks_a_token_against_the_lifetime_its_surface_allows() {
        let issuer = test_issuer();
        let now = now();
        let sign = |iat, exp| {
            issuer
                .sign(&claims_for("surf-001", iat, exp))
                .unwrap()
        };

        let issued_400_seconds_ago = issuer
            .validate_for_transit_point(&sign(now - 400, now + 200), "surf-001", "partner", 600)
            .unwrap();
        assert_eq!((issued_400_seconds_ago.iat, issued_400_seconds_ago.exp), (now - 400, now + 200));
        for (case, iat, exp, reason) in [
            ("past its lifetime", now - 610, now - 10, "transit token validation failed: ExpiredSignature"),
            ("one second longer", now, now + 601, "transit token lives longer than its surface allows"),
        ] {
            assert_eq!(
                refusal(issuer.validate_for_transit_point(&sign(iat, exp), "surf-001", "partner", 600)),
                reason,
                "{case}"
            );
        }
    }

    /// Shortening a surface's lifetime refuses the tokens already issued for longer, and
    /// lengthening it keeps the shorter ones only until their own expiry.
    #[test]
    fn a_changed_lifetime_refuses_longer_tokens_and_never_extends_shorter_ones() {
        let issuer = test_issuer();
        let now = now();

        assert_eq!(
            refusal(issuer.validate(&issue_living(&issuer, 600), 300)),
            "transit token lives longer than its surface allows"
        );
        let kept = issuer
            .validate(&issue_living(&issuer, 300), 600)
            .unwrap();
        assert_eq!(kept.exp - kept.iat, 300);
        let expired = issuer
            .sign(&claims_for("surf-001", now - 310, now - 10))
            .unwrap();
        assert_eq!(refusal(issuer.validate(&expired, 900)), "transit token validation failed: ExpiredSignature");
    }

    #[test]
    fn test_anonymous_caller() {
        let issuer = test_issuer();

        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();

        let claims = issuer
            .validate(&token, LIFETIME)
            .unwrap();
        assert_eq!(claims.sub, None);
        assert_eq!(claims.identity_source, None);
        assert_eq!(claims.caller_dna_uai, None);
        assert_eq!(claims.user_identity_hash, None);
    }

    // ── Workload Binding: caller-context fields in the transit token ─────────

    #[test]
    fn workload_binding_token_carries_only_configured_caller_context_plus_userhash() {
        let issuer = test_issuer();
        // The caller supplies an already-allowlisted map (scalar + object/array
        // values) plus a stable user hash.
        let mut fields = serde_json::Map::new();
        fields.insert("sub".to_string(), serde_json::json!("alice-subject"));
        fields.insert("email".to_string(), serde_json::json!("alice@example.test"));
        fields.insert("roles".to_string(), serde_json::json!(["admin", "ops"]));
        fields.insert("org".to_string(), serde_json::json!({ "id": "acme", "tier": 3 }));

        let token = issuer
            .issue_with_caller_context(
                "surf-001",
                Some("did:example:alice"),
                Some("jwt_bearer"),
                None,
                Some("sha256-user-hash"),
                None,
                vec!["delta".to_string()],
                fields.clone(),
                LIFETIME,
            )
            .unwrap();

        let claims = issuer
            .validate(&token, LIFETIME)
            .unwrap();
        assert_eq!(claims.caller_context_fields, fields, "fields must be carried verbatim");
        assert_eq!(claims.user_identity_hash, Some("sha256-user-hash".to_string()));
        // No fields beyond what was configured leak in.
        assert_eq!(
            claims
                .caller_context_fields
                .len(),
            4
        );
    }

    #[test]
    fn the_issuer_refuses_a_lifetime_outside_the_bounds() {
        use crate::config::agent_surface::{MAX_TRANSIT_TOKEN_LIFETIME_SECS, MIN_TRANSIT_TOKEN_LIFETIME_SECS};
        let issuer = test_issuer();
        for lifetime in [0, MIN_TRANSIT_TOKEN_LIFETIME_SECS - 1, MAX_TRANSIT_TOKEN_LIFETIME_SECS + 1, u64::MAX] {
            let result = issuer.issue_with_caller_context(
                "surf-001",
                None,
                None,
                None,
                None,
                None,
                vec![],
                serde_json::Map::new(),
                lifetime,
            );
            assert!(result.is_err(), "{lifetime}");
        }
        for lifetime in [MIN_TRANSIT_TOKEN_LIFETIME_SECS, MAX_TRANSIT_TOKEN_LIFETIME_SECS] {
            let token = issuer
                .issue_with_caller_context(
                    "surf-001",
                    None,
                    None,
                    None,
                    None,
                    None,
                    vec![],
                    serde_json::Map::new(),
                    lifetime,
                )
                .unwrap();
            assert!(
                issuer
                    .validate(&token, lifetime)
                    .is_ok(),
                "{lifetime}"
            );
        }
    }

    #[test]
    fn workload_binding_token_preserves_arbitrary_json_values_as_is() {
        let issuer = test_issuer();
        let mut fields = serde_json::Map::new();
        fields.insert("count".to_string(), serde_json::json!(42));
        fields.insert("nested".to_string(), serde_json::json!({ "a": { "b": [1, 2, 3] } }));

        let token = issuer
            .issue_with_caller_context("surf-001", None, None, None, None, None, vec![], fields.clone(), LIFETIME)
            .unwrap();
        let claims = issuer
            .validate(&token, LIFETIME)
            .unwrap();
        assert_eq!(claims.caller_context_fields["count"], serde_json::json!(42));
        assert_eq!(claims.caller_context_fields["nested"], serde_json::json!({ "a": { "b": [1, 2, 3] } }));
    }

    #[test]
    fn workload_binding_token_omits_caller_context_when_empty() {
        let issuer = test_issuer();
        // Legacy `issue` path carries no caller context.
        let token = issuer
            .issue("surf-001", None, None, None, None, None, vec![])
            .unwrap();
        // The claim is absent from the serialized token (skip_serializing_if).
        let payload = token
            .split('.')
            .nth(1)
            .unwrap();
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        assert!(
            raw.get("caller_context_fields")
                .is_none(),
            "empty caller context must be omitted from the wire token"
        );
        // And it round-trips to an empty map.
        let claims = issuer
            .validate(&token, LIFETIME)
            .unwrap();
        assert!(
            claims
                .caller_context_fields
                .is_empty()
        );
    }

    #[test]
    fn workload_binding_token_still_authorizes_only_configured_transit_point() {
        let issuer = test_issuer();
        let mut fields = serde_json::Map::new();
        fields.insert("sub".to_string(), serde_json::json!("alice-subject"));

        let token = issuer
            .issue_with_caller_context(
                "surf-001",
                None,
                None,
                None,
                None,
                None,
                vec!["delta".to_string()],
                fields,
                LIFETIME,
            )
            .unwrap();

        // Carrying caller context does not widen transit-point authorization.
        assert!(
            issuer
                .validate_for_transit_point(&token, "surf-001", "delta", LIFETIME)
                .is_ok()
        );
        assert!(
            issuer
                .validate_for_transit_point(&token, "surf-001", "other", LIFETIME)
                .is_err()
        );
    }

    fn fabric_request(caller_did: Option<&str>) -> FabricTransitTokenRequest<'_> {
        FabricTransitTokenRequest {
            surface_id: "surf-001",
            identity_source: "fabric-presentation",
            trace_id: Some("trace-1"),
            allowed_transit_points: vec!["delta".to_string()],
            caller_context_fields: serde_json::Map::new(),
            fabric: FabricTransitClaims {
                peer_gateway_id: "peer-record".to_string(),
                peer_issuer_did: Some("did:web:partner.example".to_string()),
                hops: 3,
                caller_did: caller_did.map(str::to_string),
                principal_hash: None,
            },
        }
    }

    /// `fabric_request` for a request whose caller the receiving surface
    /// verified, with the claims its Transit Points allowlist.
    fn verified_fabric_request(caller_did: Option<&str>) -> FabricTransitTokenRequest<'_> {
        let mut request = fabric_request(caller_did);
        request.fabric.principal_hash = Some("receiver-verified-hash".to_string());
        request.caller_context_fields =
            serde_json::Map::from_iter([("email".to_string(), serde_json::json!("ada@example.com"))]);
        request
    }

    /// A token issued on Fabric receive names the peer, the crossings and the
    /// caller DID in its `fabric` claim, never a principal or a `sub`, lives the
    /// lifetime asked for, and opens only the Transit Points it lists.
    #[test]
    fn a_fabric_token_carries_the_peer_and_its_crossings_and_no_principal() {
        let issuer = test_issuer();
        let (token, jti) = issuer
            .issue_for_fabric_request(fabric_request(Some("did:web:caller.example")), 120)
            .unwrap();

        let claims = issuer
            .validate_for_transit_point(&token, "surf-001", "delta", 120)
            .unwrap();
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.exp - claims.iat, 120);
        assert_eq!(claims.sub, None);
        assert_eq!(
            claims
                .identity_source
                .as_deref(),
            Some("fabric-presentation")
        );
        assert_eq!(claims.trace_id.as_deref(), Some("trace-1"));
        assert_eq!(claims.user_identity_hash, None);
        assert!(
            claims
                .caller_context_fields
                .is_empty()
        );
        assert_eq!(claims.caller_dna_uai, None);
        assert_eq!(
            claims.fabric,
            Some(FabricTransitClaims {
                peer_gateway_id: "peer-record".to_string(),
                peer_issuer_did: Some("did:web:partner.example".to_string()),
                hops: 3,
                caller_did: Some("did:web:caller.example".to_string()),
                principal_hash: None,
            })
        );
        assert!(
            issuer
                .validate_for_transit_point(&token, "surf-001", "other", 120)
                .is_err()
        );
        assert!(
            issuer
                .issue_for_fabric_request(fabric_request(None), 1000)
                .is_err(),
            "the lifetime bounds apply"
        );
    }

    /// The caller the receiving surface verified on a Fabric request rides only
    /// in `fabric.principal_hash`, beside the claims its Transit Points
    /// allowlist; the top-level `user_identity_hash`, which names a caller an
    /// Access Point verified, stays empty.
    #[test]
    fn a_fabric_token_carries_the_receivers_verified_principal_only_in_its_fabric_claim() {
        let issuer = test_issuer();
        let (token, _) = issuer
            .issue_for_fabric_request(verified_fabric_request(Some("did:web:caller.example")), LIFETIME)
            .unwrap();

        let claims = issuer
            .validate_for_transit_point(&token, "surf-001", "delta", LIFETIME)
            .unwrap();
        assert_eq!(claims.user_identity_hash, None);
        assert_eq!(
            claims
                .fabric
                .and_then(|fabric| fabric.principal_hash)
                .as_deref(),
            Some("receiver-verified-hash")
        );
        assert_eq!(
            serde_json::Value::Object(claims.caller_context_fields),
            serde_json::json!({ "email": "ada@example.com" })
        );
    }

    /// A release that predates the `fabric` claim reads a Fabric token's claims
    /// without it, and so sees no principal and no `sub`, and one that predates
    /// `fabric.principal_hash` reads the `fabric` claim without it: neither sees
    /// a principal, whatever the receiving surface verified, so neither keys a
    /// delegated credential by it or takes the caller DID a peer vouched for as
    /// a caller it verified.
    #[test]
    fn a_reader_without_the_fabric_claim_sees_no_principal_in_a_fabric_token() {
        #[derive(Deserialize)]
        struct EarlierClaims {
            sub: Option<String>,
            user_identity_hash: Option<String>,
        }
        /// The `fabric` claim as the release that introduced it reads it.
        #[derive(Debug, Deserialize, PartialEq)]
        struct FirstFabricClaims {
            peer_gateway_id: String,
            peer_issuer_did: Option<String>,
            hops: u8,
            caller_did: Option<String>,
        }
        #[derive(Deserialize)]
        struct FirstFabricReleaseClaims {
            user_identity_hash: Option<String>,
            fabric: Option<FirstFabricClaims>,
        }
        let issuer = test_issuer();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&["gw-test-001"]);
        for request in
            [fabric_request(Some("did:web:caller.example")), verified_fabric_request(Some("did:web:caller.example"))]
        {
            let (token, _) = issuer
                .issue_for_fabric_request(request, LIFETIME)
                .unwrap();
            let earlier = decode::<EarlierClaims>(&token, &DecodingKey::from_secret(&[7; 32]), &validation)
                .unwrap()
                .claims;
            assert_eq!(earlier.user_identity_hash, None);
            assert_eq!(earlier.sub, None);

            let first_fabric =
                decode::<FirstFabricReleaseClaims>(&token, &DecodingKey::from_secret(&[7; 32]), &validation)
                    .unwrap()
                    .claims;
            assert_eq!(first_fabric.user_identity_hash, None);
            assert_eq!(
                first_fabric.fabric,
                Some(FirstFabricClaims {
                    peer_gateway_id: "peer-record".to_string(),
                    peer_issuer_did: Some("did:web:partner.example".to_string()),
                    hops: 3,
                    caller_did: Some("did:web:caller.example".to_string()),
                })
            );
        }
    }
}
