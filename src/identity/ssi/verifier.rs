use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use anyhow::{Context as AnyhowContext, Result};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use did_peer::resolve_did_peer;
use futures::FutureExt;
use serde_json::Value;
use ssi::claims::data_integrity::{AnyDataIntegrity, AnySuite, Proof, Proofs};
use ssi::claims::vc::v2::syntax::{JsonCredential, JsonPresentation};
use ssi::claims::{ProofValidationError, Verification, VerificationParameters};
use ssi::dids::document::{self, representation::MediaType};
use ssi::dids::resolution::{self, Options};
use ssi::dids::{AnyDidMethod, DID, DIDResolver, DIDURL, VerificationMethodDIDResolver};
use ssi::verification_methods::{AnyMethod, ControllerProvider, ProofPurpose};

use super::canonicalisation_budget::{CanonicalisationBudget, ensure_canonicalisation_is_bounded};
use super::context::create_signature_environment;
use super::vp_issuer::VP_LIFETIME_MINUTES;

/// The JCS cryptosuites, which `ssi` cannot parse and the Verifiable Trust
/// Agent produces. Naming one on a proof is what routes that proof to
/// [`super::di_jcs`] instead.
const JCS_CRYPTOSUITES: &str = "eddsa-jcs-2022 or mldsa87-jcs-2024";

#[allow(dead_code)]
pub struct VcVerificationResult {
    pub issuer_did: String,
    pub subject_did: String,
    pub identity_fields: HashMap<String, Value>,
}

pub struct VpVerificationResult {
    pub holder_did: String,
    pub credentials: Vec<VcVerificationResult>,
    /// Raw `verifiableCredential` entries from the verified VP, preserved so
    /// downstream gateways can flatten this hop's VCs into a chained-provenance
    /// VP they re-issue. Order matches the inbound VP.
    pub raw_credentials: Vec<Value>,
    /// The audiences the presentation's proof names in `domain` (a string or an
    /// array of strings), empty when it names none.
    pub domains: Vec<String>,
    pub challenge: Option<String>,
    /// The replay key of each holder proof, `None` for one in a format that
    /// has none.
    pub replay_keys: Vec<Option<super::vp_replay::VpReplayKey>>,
}

/// A presentation refused for its proof's `created` or `expires`.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VpLifetimeRefusal(String);

#[async_trait]
pub trait Verifier: Send + Sync {
    async fn verify_vp(
        &self,
        presentation: &Value,
    ) -> Result<VpVerificationResult>;
}

pub struct LocalVerifier {
    did_cache: Arc<DIDCacheClient>,
}

impl LocalVerifier {
    pub fn new(did_cache: Arc<DIDCacheClient>) -> Self {
        Self { did_cache }
    }
}

#[derive(Default)]
struct ResolvedDocuments {
    documents: HashMap<String, resolution::Output<Vec<u8>>>,
    from_cache: HashSet<String>,
}

/// Resolves DIDs for one verification. A DID resolved through the DID cache is resolved once and
/// its document reused, so the signature and proof purpose checks of a presentation read the same
/// document.
struct CompositeResolver {
    ssi_resolver: AnyDidMethod,
    did_cache: Arc<DIDCacheClient>,
    resolved: Arc<std::sync::Mutex<ResolvedDocuments>>,
}

/// The DIDs a [`CompositeResolver`] answered from the DID cache rather than a fresh resolution.
struct CachedDocuments(Arc<std::sync::Mutex<ResolvedDocuments>>);

impl CachedDocuments {
    fn contains(
        &self,
        did: &str,
    ) -> bool {
        self.0
            .lock()
            .is_ok_and(|resolved| {
                resolved
                    .from_cache
                    .contains(did)
            })
    }
}

impl CompositeResolver {
    fn new(did_cache: Arc<DIDCacheClient>) -> Self {
        Self {
            ssi_resolver: AnyDidMethod::default(),
            did_cache,
            resolved: Arc::default(),
        }
    }

    fn cached_documents(&self) -> CachedDocuments {
        CachedDocuments(self.resolved.clone())
    }

    async fn resolve_peer_did(
        &self,
        did_str: &str,
    ) -> Result<Vec<u8>, resolution::Error> {
        let doc_json = resolve_did_peer(did_str)
            .await
            .map_err(|e| resolution::Error::Internal(format!("Failed to resolve did:peer: {:?}", e)))?;

        let mut doc: serde_json::Value = serde_json::from_str(&doc_json)
            .map_err(|e| resolution::Error::Internal(format!("Failed to parse did:peer document: {}", e)))?;
        // ssi lib expects did/v1
        doc["@context"] = serde_json::json!(["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]);

        serde_json::to_vec(&doc).map_err(|e| resolution::Error::Internal(e.to_string()))
    }

    async fn resolve_through_did_cache(
        &self,
        did: &DID,
    ) -> Result<resolution::Output<Vec<u8>>, resolution::Error> {
        if let Some(output) = self
            .resolved
            .lock()
            .ok()
            .and_then(|resolved| {
                resolved
                    .documents
                    .get(did.as_str())
                    .cloned()
            })
        {
            return Ok(output);
        }
        let signer = super::decodable_text::resolve_signer_document(&self.did_cache, did.as_str())
            .await
            .map_err(|e| resolution::Error::Internal(format!("{e:#}")))?;
        let doc_bytes = serde_json::to_vec(&signer.document).map_err(|e| resolution::Error::Internal(e.to_string()))?;
        let output = resolution::Output::new(
            doc_bytes,
            document::Metadata::default(),
            resolution::Metadata::from_content_type(Some(MediaType::JsonLd.to_string())),
        );
        if let Ok(mut resolved) = self.resolved.lock() {
            resolved
                .documents
                .insert(did.as_str().to_string(), output.clone());
            if signer.from_cache {
                resolved
                    .from_cache
                    .insert(did.as_str().to_string());
            }
        }
        Ok(output)
    }
}

impl DIDResolver for CompositeResolver {
    async fn resolve_representation<'a>(
        &'a self,
        did: &'a DID,
        options: Options,
    ) -> Result<resolution::Output<Vec<u8>>, resolution::Error> {
        match did.method_name() {
            "peer" => {
                let doc_bytes = self
                    .resolve_peer_did(did.as_str())
                    .await?;
                Ok(resolution::Output::new(
                    doc_bytes,
                    document::Metadata::default(),
                    resolution::Metadata::from_content_type(Some(MediaType::JsonLd.to_string())),
                ))
            }
            "key" | "jwk" | "pkh" | "ethr" | "ion" | "tz" => {
                self.ssi_resolver
                    .resolve_representation(did, options)
                    .await
            }
            _ => {
                self.resolve_through_did_cache(did)
                    .await
            }
        }
    }
}

fn verify_vc_lifetime(vc: &Value) -> Result<()> {
    let now = Utc::now();

    if let Some(valid_from) = vc
        .get("validFrom")
        .and_then(|v| v.as_str())
    {
        let valid_from_dt: DateTime<Utc> = valid_from
            .parse()
            .context("Invalid validFrom date format")?;
        if now < valid_from_dt {
            anyhow::bail!("VC is not yet valid (validFrom: {})", valid_from);
        }
    }

    if let Some(valid_until) = vc
        .get("validUntil")
        .and_then(|v| v.as_str())
    {
        let valid_until_dt: DateTime<Utc> = valid_until
            .parse()
            .context("Invalid validUntil date format")?;
        if now > valid_until_dt {
            anyhow::bail!("VC has expired (validUntil: {})", valid_until);
        }
    }

    if let Some(expiration_date) = vc
        .get("expirationDate")
        .and_then(|v| v.as_str())
    {
        let expiration_dt: DateTime<Utc> = expiration_date
            .parse()
            .context("Invalid expirationDate format")?;
        if now > expiration_dt {
            anyhow::bail!("VC has expired (expirationDate: {})", expiration_date);
        }
    }

    if let Some(issuance_date) = vc
        .get("issuanceDate")
        .and_then(|v| v.as_str())
    {
        let issuance_dt: DateTime<Utc> = issuance_date
            .parse()
            .context("Invalid issuanceDate format")?;
        if now < issuance_dt {
            anyhow::bail!("VC is not yet valid (issuanceDate: {})", issuance_date);
        }
    }

    Ok(())
}

/// How far a VP proof's `created` may be ahead of this gateway's clock, and how far its `expires`
/// may run past the VP lifetime from now.
pub(crate) const VP_CLOCK_SKEW_SECONDS: i64 = 120;

fn proof_domains(proof: &Value) -> Result<Vec<String>> {
    match proof.get("domain") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(domain)) => Ok(vec![domain.clone()]),
        Some(Value::Array(domains)) => domains
            .iter()
            .map(|domain| {
                domain
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("VP proof domain entries must be strings"))
            })
            .collect(),
        Some(_) => anyhow::bail!("VP proof domain must be a string or an array of strings"),
    }
}

/// The receivers a presentation's proofs name in `domain`, as [`Verifier::verify_vp`] reports
/// them, read without verifying anything, so a site can refuse a presentation addressed elsewhere
/// before the work of verifying it.
pub fn presentation_domains(presentation: &Value) -> Result<Vec<String>> {
    check_presentation_size(presentation)?;
    let proofs = proofs_of(presentation, "VP")?;
    super::vp_replay::check_proof_count(proofs.len())?;
    receivers_of_proofs(&proofs)
}

/// The holder proof's receivers, which every later proof must name too.
fn receivers_of_proofs(proofs: &[Value]) -> Result<Vec<String>> {
    let Some((holder_proof, later)) = proofs.split_first() else {
        anyhow::bail!("VP has no proof");
    };
    let domains = proof_domains(holder_proof)?;
    let receivers = domains.iter().collect();
    for proof in later {
        check_same_receivers(&receivers, &proof_domains(proof)?)?;
    }
    Ok(domains)
}

/// Refuses a later proof whose `domain` names other receivers than the holder
/// proof's `holder_domains`, in any order: [`crate::identity::VpDomainRefusal::Missing`]
/// when it names none, `Label` when it names a label, `Wrong` otherwise.
fn check_same_receivers(
    holder_domains: &std::collections::BTreeSet<&String>,
    domains: &[String],
) -> Result<()> {
    if *holder_domains == domains.iter().collect() {
        return Ok(());
    }
    let refusal = if domains.is_empty() {
        crate::identity::VpDomainRefusal::Missing
    } else if domains.iter().any(|domain| {
        domain.starts_with(crate::identity::vp_domain::VP_DOMAIN_LABEL_PREFIX)
            || domain == crate::identity::vc_issuer::AUDIT_ONLY_VP_DOMAIN
    }) {
        crate::identity::VpDomainRefusal::Label
    } else {
        crate::identity::VpDomainRefusal::Wrong
    };
    Err(anyhow::Error::new(refusal).context("VP proofs name different receivers"))
}

/// The members of a proof that give its expiry. The gateway's contexts define both as the one
/// property `https://w3id.org/security#expiration`, so an `eddsa-rdfc-2022` signature does not tell
/// them apart. A proof that names the property any other way is not in its issued shape
/// ([`ensure_issued_shape`], [`ensure_plain_proof`]).
const PROOF_EXPIRY_MEMBERS: [&str; 2] = ["expires", "expiration"];

/// Checks one credential proof's dates: its expiry ([`PROOF_EXPIRY_MEMBERS`]), when present, must
/// not have passed, and its `created`, when present, must not be later than the gateway's clock plus clock skew.
/// Unlike a presentation proof, a credential proof may live as long as its issuer chose.
fn verify_vc_proof_dates(
    proof: &Value,
    what: &str,
) -> Result<()> {
    let now = Utc::now();
    for member in PROOF_EXPIRY_MEMBERS {
        if let Some(expires) = proof_date(proof, member, what)?
            && now > expires
        {
            anyhow::bail!("{what} proof has expired ({member}: {expires})");
        }
    }
    if let Some(created) = proof_date(proof, "created", what)?
        && created > now + Duration::seconds(VP_CLOCK_SKEW_SECONDS)
    {
        anyhow::bail!("{what} proof is created in the future (created: {created})");
    }
    Ok(())
}

/// The date a proof gives as `name`, refusing one that is not a date in text.
fn proof_date(
    proof: &Value,
    name: &str,
    what: &str,
) -> Result<Option<DateTime<Utc>>> {
    match proof.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => text
            .parse()
            .map(Some)
            .with_context(|| format!("{what} proof {name} is not a date")),
        Some(_) => anyhow::bail!("{what} proof {name} is not a date"),
    }
}

/// Checks one VP proof's lifetime: its expiry ([`PROOF_EXPIRY_MEMBERS`]), or its `created` plus the
/// VP lifetime when it has none, must not have passed.
fn verify_vp_proof_lifetime(proof: &Value) -> Result<()> {
    let now = Utc::now();
    let skew = Duration::seconds(VP_CLOCK_SKEW_SECONDS);
    let lifetime = Duration::minutes(VP_LIFETIME_MINUTES);
    let created = proof_date(proof, "created", "VP")?;
    if let Some(created) = created
        && created > now + skew
    {
        anyhow::bail!("VP proof is created in the future (created: {created})");
    }

    let mut has_expiry = false;
    for member in PROOF_EXPIRY_MEMBERS {
        let Some(expires) = proof_date(proof, member, "VP")? else { continue };
        has_expiry = true;
        if now > expires {
            anyhow::bail!("VP proof has expired (expires: {expires})");
        }
        if expires > now + lifetime + skew {
            anyhow::bail!(
                "VP proof expires too far ahead (expires: {expires}, at most {VP_LIFETIME_MINUTES} minutes allowed)"
            );
        }
        // A signed created bounds the whole window, so a long-lived proof
        // does not become acceptable once enough of it has elapsed.
        if let Some(created) = created
            && expires - created > lifetime + skew
        {
            anyhow::bail!(
                "VP proof lifetime is too long (created: {created}, expires: {expires}, at most \
                 {VP_LIFETIME_MINUTES} minutes allowed)"
            );
        }
    }
    if has_expiry {
        return Ok(());
    }

    // Proofs without expires are bounded by their signed created timestamp instead.
    let created = created.ok_or_else(|| anyhow::anyhow!("VP proof has neither expires nor created"))?;
    if now > created + lifetime {
        anyhow::bail!("VP proof has expired (created: {created}, no expires)");
    }
    Ok(())
}

/// Notes a credential that names a status list. The gateway does not resolve
/// status lists yet, so the status is logged and not checked.
fn check_revocation_status(vc: &Value) -> Result<()> {
    if let Some(status) = vc.get("credentialStatus") {
        let status_type = status
            .get("type")
            .and_then(|t| t.as_str());
        match status_type {
            Some("BitstringStatusListEntry") | Some("StatusList2021Entry") => {
                tracing::warn!(
                    "VC has credentialStatus of type {:?}, revocation check not yet implemented",
                    status_type
                );
            }
            Some(other) => {
                tracing::warn!("Unknown credentialStatus type: {}", other);
            }
            None => {}
        }
    }
    Ok(())
}

/// The proofs on a document, as raw JSON.
///
/// `proof` may be a single object or an array; both are normalised here so
/// every caller sees the same shape. An absent or empty `proof` is an error:
/// an unsigned document must never reach a verification decision.
fn proofs_of(
    document: &Value,
    what: &str,
) -> Result<Vec<Value>> {
    let proofs = match document.get("proof") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Object(_)) => vec![document["proof"].clone()],
        Some(_) => anyhow::bail!("{} proof must be an object or an array", what),
        None => anyhow::bail!("{} has no proof", what),
    };
    if proofs.is_empty() {
        anyhow::bail!("{} has no proof", what);
    }
    Ok(proofs)
}

/// The DID that controls a proof, taken from its `verificationMethod`. One with a query is refused:
/// `ssi` reads the query as options for resolving the DID, which are not the sender's to choose.
fn proof_controller(proof: &Value) -> Result<String> {
    let vm = proof
        .get("verificationMethod")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("proof has no verificationMethod"))?;
    let url = DIDURL::new(vm.as_bytes()).map_err(|_| anyhow::anyhow!("invalid proof verificationMethod {}", vm))?;
    anyhow::ensure!(url.query().is_none(), "proof names its key with a query");
    Ok(url.did().to_string())
}

/// `document` with its `proof` member removed.
///
/// Both cryptosuites hash the document *without* its proof, so this is what
/// either verifier must be handed.
fn without_proof(document: &Value) -> Value {
    let mut unsigned = document.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("proof");
    }
    unsigned
}

/// Check every proof on `document` against `expected_controller`, and verify
/// any `eddsa-jcs-2022` or `mldsa87-jcs-2024` proofs.
///
/// This is the **only** place the binding decision is made, for every
/// cryptosuite. That the proof's `verificationMethod` must be a method of the
/// DID the document claims is the gateway's own invariant — `ssi` does not
/// enforce it — so keeping it here, on raw JSON, means it holds identically
/// whichever library checks the signature.
///
/// Signature checking is the only thing that dispatches by suite:
/// - `eddsa-jcs-2022` and `mldsa87-jcs-2024` → [`super::di_jcs`], here, because `ssi`
///   implements no JCS cryptosuite at any released version.
/// - everything else → `ssi` at the call site, which owns `eddsa-rdfc-2022` and
///   the legacy suites and whose JSON-LD loader carries this gateway's own
///   contexts.
///
/// A document [`carries_jcs_proofs`] skips the `ssi` pass: `ssi` cannot parse
/// the JCS suite and would reject the document for the wrong reason. Its
/// signature is checked here, and the bindings for every proof on the document
/// are checked here regardless.
///
/// A document that mixes a JCS suite with any other suite is refused:
/// skipping the `ssi` pass would leave its other proofs with only their binding
/// checked, so an unsigned proof could carry a forged `challenge` or `domain`.
async fn check_bindings_and_jcs_proofs(
    document: &Value,
    expected_controller: &str,
    role: &str,
    allowed: &[ProofPurpose],
    what: &str,
    did_cache: &Arc<DIDCacheClient>,
) -> Result<()> {
    let any_jcs = carries_jcs_proofs(document, what)?;
    let proofs = proofs_of(document, what)?;
    let unsigned = without_proof(document);

    for proof in &proofs {
        let controller = proof_controller(proof).with_context(|| format!("{} proof binding failed", what))?;
        if controller != expected_controller {
            anyhow::bail!(
                "{}: proof verificationMethod {} does not belong to {} {}",
                what,
                proof
                    .get("verificationMethod")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<none>"),
                role,
                expected_controller
            );
        }

        if any_jcs {
            ensure_jcs_proof_purpose(proof, allowed, role, what)?;
            super::di_jcs::verify_jcs_proof(&unsigned, proof, did_cache.clone())
                .await
                .with_context(|| format!("{} verification failed", what))?;
        }
    }

    Ok(())
}

/// The longest key the gateway expands as JSON-LD. Expanding a key costs work for every value under
/// it, and a document's keys are terms or IRIs of a vocabulary.
const MAX_EXPANDED_KEY_BYTES: usize = 1024;

/// The most `@context` URLs one presentation may name, its credentials and proofs included. JSON-LD
/// processes a context again wherever it is named. A credential names two, and its proof may name
/// both again, so a presentation of 16 credentials names up to about 70.
const MAX_NAMED_CONTEXTS: usize = 128;

/// The deepest objects and arrays may nest in a document the gateway expands, outside JSON literal
/// data. Expansion copies a value once for each level it sits under. The presentations the gateway
/// signs and published test credentials nest at most 7 levels.
const MAX_EXPANDED_DEPTH: usize = 16;

/// The most values one presentation the gateway expands may hold, its credentials included, outside JSON
/// literal data: each object, array, text, number, boolean and null. Expansion may process a
/// context or copy the active one for every value, before any statement is measured. Presentations
/// of one credential hold about 30 values, and of 16 credentials under 1,000.
const MAX_EXPANDED_VALUES: usize = 2048;

/// What the documents of one presentation may still name and hold when the gateway expands them.
#[derive(Debug, Clone, Copy)]
struct ExpansionAllowance {
    contexts: usize,
    values: usize,
}

const EXPANSION_ALLOWANCE: ExpansionAllowance = ExpansionAllowance {
    contexts: MAX_NAMED_CONTEXTS,
    values: MAX_EXPANDED_VALUES,
};

/// What makes a document one the gateway does not expand as JSON-LD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unexpandable {
    InlineContext,
    UnknownContext,
    TooManyContexts,
    LongKey,
    TooDeep,
    TooManyValues,
}

/// Refuses `document`, which `ssi` expands as JSON-LD, when it defines a JSON-LD context of its own
/// anywhere rather than naming one by its URL or names one the gateway does not carry, so expanding
/// it uses only the terms of the contexts the gateway knows, when a key it expands is longer than
/// [`MAX_EXPANDED_KEY_BYTES`] or it nests deeper than [`MAX_EXPANDED_DEPTH`], or when it names more
/// contexts or holds more values than are `left` of `allowance`, from which it takes its own.
fn ensure_expandable(
    document: &Value,
    what: &str,
    allowance: ExpansionAllowance,
    left: &mut ExpansionAllowance,
) -> Result<()> {
    match unexpandable(document, left) {
        None => Ok(()),
        Some(Unexpandable::InlineContext) => anyhow::bail!("{what} defines a JSON-LD context of its own"),
        Some(Unexpandable::UnknownContext) => {
            anyhow::bail!("{what} names a JSON-LD context the gateway does not carry")
        }
        Some(Unexpandable::TooManyContexts) => {
            anyhow::bail!("{what} takes the presentation over the {} JSON-LD contexts it may name", allowance.contexts)
        }
        Some(Unexpandable::LongKey) => {
            anyhow::bail!("{what} has a key longer than the {MAX_EXPANDED_KEY_BYTES} bytes the gateway expands")
        }
        Some(Unexpandable::TooDeep) => {
            anyhow::bail!("{what} nests deeper than the {MAX_EXPANDED_DEPTH} levels the gateway expands")
        }
        Some(Unexpandable::TooManyValues) => {
            anyhow::bail!("{what} takes the presentation over the {} values the gateway expands", allowance.values)
        }
    }
}

/// Whether every `@context` JSON-LD processes in `json` is a URL or a list of URLs.
#[cfg(test)]
fn names_its_contexts_only(json: &Value) -> bool {
    unexpandable(json, &mut { EXPANSION_ALLOWANCE }) != Some(Unexpandable::InlineContext)
}

/// The first thing in `json` that JSON-LD would expand and the gateway does not: an `@context`
/// that is not a URL or a list of URLs, a URL of a context the gateway does not carry, more URLs or
/// values than are left of `allowance`, a key longer than [`MAX_EXPANDED_KEY_BYTES`], or nesting
/// deeper than [`MAX_EXPANDED_DEPTH`]. What it reads is taken from `allowance`. A value
/// under a term that the contexts `json` names declare a JSON literal (`"@type": "@json"`) is data
/// JSON-LD does not expand, so nothing inside it counts. Below a context the gateway does not carry,
/// whose terms are unknown, no value counts as data.
fn unexpandable(
    json: &Value,
    allowance: &mut ExpansionAllowance,
) -> Option<Unexpandable> {
    unexpandable_under(json, Some(&super::context::JsonLiteralTerms::new()), allowance, MAX_EXPANDED_DEPTH)
}

fn unexpandable_under(
    json: &Value,
    literal_terms: Option<&super::context::JsonLiteralTerms>,
    left: &mut ExpansionAllowance,
    levels_left: usize,
) -> Option<Unexpandable> {
    use super::context::TermValue;
    let Some(values) = left.values.checked_sub(1) else {
        return Some(Unexpandable::TooManyValues);
    };
    left.values = values;
    if !json.is_object() && !json.is_array() {
        return None;
    }
    let Some(levels_left) = levels_left.checked_sub(1) else {
        return Some(Unexpandable::TooDeep);
    };
    match json {
        Value::Object(object) => {
            let mut active = literal_terms.map(std::borrow::Cow::Borrowed);
            if let Some(contexts) = object.get("@context") {
                let urls = match contexts {
                    Value::String(url) => vec![url.as_str()],
                    Value::Array(contexts) => match contexts
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()
                    {
                        Some(urls) => urls,
                        None => return Some(Unexpandable::InlineContext),
                    },
                    _ => return Some(Unexpandable::InlineContext),
                };
                let Some(contexts) = left
                    .contexts
                    .checked_sub(urls.len())
                else {
                    return Some(Unexpandable::TooManyContexts);
                };
                left.contexts = contexts;
                if !urls
                    .iter()
                    .all(|url| super::context::carries_context(url))
                {
                    return Some(Unexpandable::UnknownContext);
                }
                for url in urls {
                    active = match (active, super::context::json_literal_terms(url)) {
                        (Some(mut terms), Some(named)) => {
                            terms
                                .to_mut()
                                .extend(named.clone());
                            Some(terms)
                        }
                        _ => None,
                    };
                }
            }
            object
                .iter()
                .filter(|(key, _)| key.as_str() != "@context")
                .find_map(|(key, value)| {
                    if key.len() > MAX_EXPANDED_KEY_BYTES {
                        return Some(Unexpandable::LongKey);
                    }
                    let Some(active) = active.as_deref() else {
                        return unexpandable_under(value, None, left, levels_left);
                    };
                    match active.get(key) {
                        Some(TermValue::JsonLiteral) => None,
                        Some(TermValue::Scoped(scoped)) => {
                            let mut inner = active.clone();
                            inner.extend(scoped.clone());
                            unexpandable_under(value, Some(&inner), left, levels_left)
                        }
                        None => unexpandable_under(value, Some(active), left, levels_left),
                    }
                })
        }
        Value::Array(values) => values
            .iter()
            .find_map(|value| unexpandable_under(value, literal_terms, left, levels_left)),
        _ => None,
    }
}

/// Whether `document`'s proofs are of a JCS suite, which `ssi` does not verify, refusing a document
/// that mixes a JCS suite with any other suite.
fn carries_jcs_proofs(
    document: &Value,
    what: &str,
) -> Result<bool> {
    let proofs = proofs_of(document, what)?;
    let jcs_proofs = proofs
        .iter()
        .filter(|proof| super::di_jcs::JcsSuite::of(proof).is_some())
        .count();
    if jcs_proofs > 0 && jcs_proofs != proofs.len() {
        anyhow::bail!("{what} mixes {JCS_CRYPTOSUITES} proofs with other cryptosuites");
    }
    Ok(jcs_proofs > 0)
}

/// Refuses `document` when one of its proofs is in a format whose verification
/// [`super::canonicalisation_budget`] does not measure. `ssi` verifies the formats listed here by
/// canonicalising the document's RDF statements, which the budget counts. It also reads
/// `ecdsa-sd-2023` and EIP-712, which do work the budget does not count, EIP-712 from parsing the
/// proof on, so this runs before `document` is parsed.
fn ensure_measured_proof_formats(
    document: &Value,
    what: &str,
) -> Result<()> {
    let measured = |proof: &Value| {
        let text = |name: &str| {
            proof
                .get(name)
                .and_then(Value::as_str)
        };
        match text("type") {
            Some("DataIntegrityProof") => {
                matches!(text("cryptosuite"), Some("eddsa-rdfc-2022" | "eddsa-2022" | "ecdsa-rdfc-2019"))
            }
            Some(
                "Ed25519Signature2018"
                | "Ed25519Signature2020"
                | "EcdsaSecp256k1Signature2019"
                | "EcdsaSecp256r1Signature2019"
                | "JsonWebSignature2020"
                | "RsaSignature2018",
            ) => true,
            _ => false,
        }
    };
    anyhow::ensure!(
        proofs_of(document, what)?
            .iter()
            .all(measured),
        "{what} has a proof in a format the gateway does not verify"
    );
    Ok(())
}

/// Refuses, and counts, a JCS proof that declares a purpose outside `allowed`; that
/// its key is listed under the purpose it declares is checked when the proof is verified.
fn ensure_jcs_proof_purpose(
    proof: &Value,
    allowed: &[ProofPurpose],
    role: &str,
    what: &str,
) -> Result<()> {
    let Some(declared) = proof
        .get("proofPurpose")
        .and_then(|p| p.as_str())
    else {
        return Ok(());
    };
    if allowed
        .iter()
        .any(|purpose| purpose_term(*purpose) == declared)
    {
        return Ok(());
    }
    let allowed = allowed
        .iter()
        .map(|purpose| purpose_term(*purpose))
        .collect::<Vec<_>>()
        .join(" or ");
    let reason = PurposeReason::PurposeNotAllowed.as_str();
    tracing::warn!(reason, "Refused a presentation: {what} proof declares purpose {declared} instead of {allowed}");
    crate::metrics::backends::prometheus::track_proof_purpose_mismatch(
        if role == "holder" {
            "vp"
        } else {
            "vc"
        },
        reason,
    );
    anyhow::bail!("{what} proof declares purpose {declared} instead of {allowed}")
}

fn purpose_term(purpose: ProofPurpose) -> String {
    match serde_json::to_value(purpose) {
        Ok(Value::String(term)) => term,
        _ => purpose.to_string(),
    }
}

const VC_PROOF_PURPOSES: &[ProofPurpose] = &[ProofPurpose::Assertion];
const VP_PROOF_PURPOSES: &[ProofPurpose] = &[ProofPurpose::Assertion, ProofPurpose::Authentication];

/// How long a signer DID whose cached document did not list a key waits before its document may be
/// fetched again for that reason.
const SIGNER_DOCUMENT_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PurposeReason {
    PurposeNotAllowed,
    NotListed,
    Unresolvable,
}

impl PurposeReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::PurposeNotAllowed => "purpose_not_allowed",
            Self::NotListed => "not_listed",
            Self::Unresolvable => "unresolvable",
        }
    }
}

struct PurposeProblem {
    reason: PurposeReason,
    message: String,
}

/// A refused proof's key was missing from a cached DID document; the signer may have listed it
/// since, so the presentation is verified again against the document as now published.
#[derive(Debug)]
struct StaleSignerDocument {
    did: String,
    role: &'static str,
}

impl std::fmt::Display for StaleSignerDocument {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        write!(f, "the cached DID document of {} does not list the proof key", self.did)
    }
}

impl std::error::Error for StaleSignerDocument {}

/// Whether `did`'s document may be fetched again now, at most once per
/// [`SIGNER_DOCUMENT_REFRESH_INTERVAL`], so a signer that keeps failing does not cost a fetch on
/// every presentation.
fn may_refresh_signer_document(did: &str) -> bool {
    static REFRESHED: std::sync::LazyLock<std::sync::Mutex<HashMap<String, std::time::Instant>>> =
        std::sync::LazyLock::new(Default::default);
    let Ok(mut refreshed) = REFRESHED.lock() else {
        return false;
    };
    let now = std::time::Instant::now();
    refreshed.retain(|_, at| now.duration_since(*at) < SIGNER_DOCUMENT_REFRESH_INTERVAL);
    if refreshed.contains_key(did) {
        return false;
    }
    refreshed.insert(did.to_string(), now);
    true
}

/// Why `proof` may not be used, if it may not: it declares a purpose outside `allowed`, the
/// signer's DID document does not list its key under the purpose it declares, or the document
/// could not be read to check.
async fn proof_purpose_problem(
    proof: &Proof<AnySuite>,
    allowed: &[ProofPurpose],
    controllers: &impl ControllerProvider,
) -> Option<PurposeProblem> {
    let vm = proof.verification_method.id();
    let declared = proof.proof_purpose;
    if !allowed.contains(&declared) {
        let allowed = allowed
            .iter()
            .map(|purpose| purpose_term(*purpose))
            .collect::<Vec<_>>()
            .join(" or ");
        return Some(PurposeProblem {
            reason: PurposeReason::PurposeNotAllowed,
            message: format!("proof by {vm} declares purpose {} instead of {allowed}", purpose_term(declared)),
        });
    }
    let unresolvable = |detail: String| {
        tracing::warn!("Could not check the proof purpose of {vm}: {detail}");
        Some(PurposeProblem {
            reason: PurposeReason::Unresolvable,
            message: format!("proof key {vm} could not be checked against its DID document"),
        })
    };
    let did = match DIDURL::new(vm.as_str()) {
        Ok(url) => url.did(),
        Err(e) => return unresolvable(format!("not a DID URL: {e}")),
    };
    match controllers
        .ensure_allows_verification_method(did.as_iri(), vm, declared)
        .await
    {
        Ok(()) => None,
        Err(ProofValidationError::InvalidKeyUse) => Some(PurposeProblem {
            reason: PurposeReason::NotListed,
            message: format!("proof key {vm} is not listed under {} in {did}", purpose_term(declared)),
        }),
        Err(e) => unresolvable(e.to_string()),
    }
}

/// Refuses, and counts, a proof in `proofs` that breaks `allowed`. A key missing from a document
/// read from the DID cache fails with [`StaleSignerDocument`] instead, unless its signer is in
/// `refreshed`, so the caller verifies the whole presentation again against the document as now
/// published.
async fn ensure_proof_purpose(
    proofs: &Proofs<AnySuite>,
    allowed: &[ProofPurpose],
    controllers: &impl ControllerProvider,
    cached: &CachedDocuments,
    refreshed: &HashSet<String>,
    what: &str,
    role: &'static str,
) -> Result<()> {
    for proof in proofs.iter() {
        let Some(problem) = proof_purpose_problem(proof, allowed, controllers).await else {
            continue;
        };
        if problem.reason == PurposeReason::NotListed
            && let Ok(url) = DIDURL::new(
                proof
                    .verification_method
                    .id()
                    .as_str(),
            )
            && !refreshed.contains(url.did().as_str())
            && cached.contains(url.did().as_str())
            && may_refresh_signer_document(url.did().as_str())
        {
            return Err(StaleSignerDocument {
                did: url.did().as_str().to_string(),
                role,
            }
            .into());
        }
        tracing::warn!(reason = problem.reason.as_str(), "Refused a presentation: {what} {}", problem.message);
        crate::metrics::backends::prometheus::track_proof_purpose_mismatch(role, problem.reason.as_str());
        anyhow::bail!("{what} {}", problem.message);
    }
    Ok(())
}

/// The most bytes a presentation may take written as JSON. The gateway's own take 1 to 13 KB.
const MAX_PRESENTATION_BYTES: usize = 256 * 1024;

/// Refuses a presentation larger than [`MAX_PRESENTATION_BYTES`] written as JSON, before any of its
/// work: expanding and canonicalising a document takes time and memory in proportion to its size.
fn check_presentation_size(presentation: &Value) -> Result<()> {
    anyhow::ensure!(
        written_within(presentation, MAX_PRESENTATION_BYTES),
        "VP is larger than the {} KiB the gateway verifies",
        MAX_PRESENTATION_BYTES / 1024
    );
    Ok(())
}

/// Whether `value` takes at most `limit` bytes written as JSON, writing no more than that to find
/// out.
fn written_within(
    value: &impl serde::Serialize,
    limit: usize,
) -> bool {
    struct Counter {
        written: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(
            &mut self,
            bytes: &[u8],
        ) -> std::io::Result<usize> {
            self.written += bytes.len();
            if self.written > self.limit {
                return Err(std::io::Error::other("over the limit"));
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Counter { written: 0, limit }, value).is_ok()
}

/// Runs `work` on a presentation, refusing it when `work` panics. `ssi` and the DID method libraries
/// panic on some values rather than refuse them, such as a number written with an exponent, before
/// any signature is checked.
async fn refusing_panics<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    std::panic::AssertUnwindSafe(work)
        .catch_unwind()
        .await
        .unwrap_or_else(|_| anyhow::bail!("the presentation cannot be read by the libraries that verify it"))
}

/// The room an identity binding's credentials leave in a presentation for the credential and the
/// proofs the gateway adds when it passes them on. The gateway's own presentations take 1 to 13 KB.
const PASSED_ON_HEADROOM_BYTES: usize = 32 * 1024;

/// Refuses identity binding `credentials` the gateway could not pass on after its own credential
/// in a presentation a verifier accepts: more than one fewer than [`MAX_PRESENTATION_CREDENTIALS`],
/// or larger written as JSON than [`MAX_PRESENTATION_BYTES`] less [`PASSED_ON_HEADROOM_BYTES`].
pub(crate) fn check_credentials_to_pass_on(credentials: &[Value]) -> Result<()> {
    let max_credentials = MAX_PRESENTATION_CREDENTIALS - 1;
    anyhow::ensure!(
        credentials.len() <= max_credentials,
        "carries more than {max_credentials} credentials, the most the gateway passes on with its own"
    );
    let max_bytes = MAX_PRESENTATION_BYTES - PASSED_ON_HEADROOM_BYTES;
    anyhow::ensure!(
        written_within(&credentials, max_bytes),
        "carries credentials larger than the {} KiB the gateway passes on with its own",
        max_bytes / 1024
    );
    Ok(())
}

/// What an identity binding's credentials leave of [`CANONICALISATION_BUDGET`] for the credential
/// the gateway adds when it passes them on. The gateway's own credential adds about 100 steps and
/// 5 KB of statements.
const PASSED_ON_HEADROOM: CanonicalisationBudget = CanonicalisationBudget {
    steps: 200,
    statement_bytes: 32 * 1024,
};

/// What an identity binding's credentials leave of [`EXPANSION_ALLOWANCE`] for the credential the
/// gateway adds and for its proofs, which may name the credential's two contexts again, and for the
/// proofs of the presentation it signs.
const PASSED_ON_EXPANSION_ALLOWANCE: ExpansionAllowance = ExpansionAllowance {
    contexts: MAX_NAMED_CONTEXTS - 8,
    values: MAX_EXPANDED_VALUES - 256,
};

/// Refuses identity binding `credentials` the gateway could not pass on in a presentation of its own
/// that a verifier accepts: one where a credential defines a JSON-LD context of its own, that names
/// or holds more than [`PASSED_ON_EXPANSION_ALLOWANCE`], or whose graphs take more than [`CANONICALISATION_BUDGET`] less [`PASSED_ON_HEADROOM`] to
/// canonicalise. The gateway signs that presentation with `eddsa-rdfc-2022`, so it canonicalises
/// every credential it passes on, whatever suite signed it.
pub(crate) async fn check_credentials_to_pass_on_are_bounded(credentials: &[Value]) -> Result<()> {
    let mut budget = CANONICALISATION_BUDGET - PASSED_ON_HEADROOM;
    let refs: Vec<&Value> = credentials.iter().collect();
    let presentation = presentation_passing_on(credentials);
    ensure_expandable(&presentation, "VP", PASSED_ON_EXPANSION_ALLOWANCE, &mut { PASSED_ON_EXPANSION_ALLOWANCE })?;
    // Read as the gateway reads it to sign it, which panics on a credential that cannot be written back.
    let signed: JsonPresentation = serde_json::from_value(presentation.clone())?;
    serde_json::to_value(&signed).context("a presentation cannot be signed with these credentials")?;
    let environment = expansion_environment().await?;
    refusing_panics(documents_for_ssi(&presentation, &refs, &environment, &mut budget)).await?;
    Ok(())
}

/// A presentation shaped as the one the gateway signs to pass `credentials` on, without its own
/// credential, with a proof that is never checked.
fn presentation_passing_on(credentials: &[Value]) -> Value {
    let holder = "did:example:gateway-agent";
    let mut presentation = super::vp_issuer::build_unsigned_presentation(holder, credentials);
    presentation["proof"] = serde_json::json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-rdfc-2022",
        "created": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "verificationMethod": format!("{holder}#key-1"),
        "proofPurpose": "authentication",
        "proofValue": "z1111111111111111111111111111111111111111111111111111111111111111",
    });
    presentation
}

/// What expanding a document as `ssi` does needs: the gateway's contexts, and no DID resolution.
async fn expansion_environment()
-> Result<VerificationParameters<VerificationMethodDIDResolver<AnyDidMethod, AnyMethod>, ssi::json_ld::ContextLoader>> {
    let env = create_signature_environment(None).await?;
    Ok(VerificationParameters::from_resolver(AnyDidMethod::default().into_vm_resolver::<AnyMethod>())
        .with_json_ld_loader(env.json_ld_loader))
}

/// The presentation and the credentials `ssi` verifies, typed, and `None` for each document with
/// JCS proofs, which [`check_bindings_and_jcs_proofs`] verifies. Every graph `ssi` will canonicalise,
/// the presentation's and each credential's, is checked against one `budget` first, after refusing a
/// document that defines a JSON-LD context of its own.
async fn documents_for_ssi(
    presentation: &Value,
    vcs: &[&Value],
    environment: &impl ssi::json_ld::JsonLdLoaderProvider,
    budget: &mut CanonicalisationBudget,
) -> Result<(Option<AnyDataIntegrity<JsonPresentation<Value>>>, Vec<Option<AnyDataIntegrity<JsonCredential>>>)> {
    let vp_for_ssi = if carries_jcs_proofs(presentation, "VP")? {
        None
    } else {
        ensure_measured_proof_formats(presentation, "VP")?;
        ensure_expandable(presentation, "VP", EXPANSION_ALLOWANCE, &mut { EXPANSION_ALLOWANCE })?;
        // Credentials are parsed as raw values, not as `AnyDataIntegrity`.
        // During the migration a presentation legitimately mixes suites —
        // VTA-signed JCS credentials inside a gateway-signed RDFC
        // presentation — and typing them here would reject the whole VP
        // because of one credential `ssi` has no suite for.
        let vp: AnyDataIntegrity<JsonPresentation<Value>> = serde_json::from_value(presentation.clone())
            .context("Failed to parse VP as Data Integrity presentation")?;
        anyhow::ensure!(
            vp.claims
                .verifiable_credentials
                .len()
                == vcs.len(),
            "VP credential count mismatch: {} parsed vs {} raw",
            vp.claims
                .verifiable_credentials
                .len(),
            vcs.len()
        );
        ensure_canonicalisation_is_bounded(&vp, environment, "VP", budget).await?;
        Some(vp)
    };
    // The credentials share one allowance: in a JCS presentation, which is not expanded itself,
    // nothing else limits what they hold together.
    let mut left = EXPANSION_ALLOWANCE;
    let mut vcs_for_ssi = Vec::with_capacity(vcs.len());
    for (i, vc_json) in vcs.iter().enumerate() {
        let what = format!("VC[{i}]");
        if carries_jcs_proofs(vc_json, &what)? {
            vcs_for_ssi.push(None);
            continue;
        }
        ensure_measured_proof_formats(vc_json, &what)?;
        ensure_expandable(vc_json, &what, EXPANSION_ALLOWANCE, &mut left)?;
        let vc: AnyDataIntegrity<JsonCredential> = serde_json::from_value((*vc_json).clone())
            .with_context(|| format!("{} is not a Data Integrity credential", what))?;
        ensure_canonicalisation_is_bounded(&vc, environment, &what, budget).await?;
        vcs_for_ssi.push(Some(vc));
    }
    Ok((vp_for_ssi, vcs_for_ssi))
}

/// The most credentials a presentation may carry.
const MAX_PRESENTATION_CREDENTIALS: usize = 16;
/// The most proofs a credential may carry, as many as a presentation may.
const MAX_CREDENTIAL_PROOFS: usize = super::vp_replay::MAX_PRESENTATION_PROOFS;
/// The most `credentialStatus` entries a credential may carry.
const MAX_CREDENTIAL_STATUS_ENTRIES: usize = 8;

/// Refuses a presentation whose credentials, or any credential's proofs or status entries, are
/// more than the gateway verifies, before any of them is resolved or verified.
fn check_document_limits(credentials: &[&Value]) -> Result<()> {
    let count = |value: Option<&Value>| match value {
        None => 0,
        Some(Value::Array(items)) => items.len(),
        Some(_) => 1,
    };
    if credentials.len() > MAX_PRESENTATION_CREDENTIALS {
        anyhow::bail!("VP carries more than {MAX_PRESENTATION_CREDENTIALS} credentials");
    }
    for (i, credential) in credentials.iter().enumerate() {
        if count(credential.get("proof")) > MAX_CREDENTIAL_PROOFS {
            anyhow::bail!("VC[{i}] carries more than {MAX_CREDENTIAL_PROOFS} proofs");
        }
        if count(credential.get("credentialStatus")) > MAX_CREDENTIAL_STATUS_ENTRIES {
            anyhow::bail!("VC[{i}] carries more than {MAX_CREDENTIAL_STATUS_ENTRIES} status entries");
        }
    }
    Ok(())
}

/// What canonicalising one presentation may take, across every graph of the presentation and its
/// credentials (see [`super::canonicalisation_budget`]). A presentation the gateway signs takes
/// about 100 steps, and one with 16 delegation credentials for different providers about 3,000; a
/// document whose look-alike blank nodes are related to each other takes a number of steps that
/// grows with the factorial of how many there are. The statements read take about 6 KB and 95 KB
/// respectively, written as N-Quads.
const CANONICALISATION_BUDGET: CanonicalisationBudget = CanonicalisationBudget {
    steps: 10_000,
    statement_bytes: 1024 * 1024,
};

fn ensure_verified(
    outcome: Result<Verification, ProofValidationError>,
    what: &str,
) -> Result<()> {
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(invalid)) => anyhow::bail!("{} proof verification failed: {}", what, invalid),
        Err(e) => Err(e).with_context(|| format!("{} verification failed", what)),
    }
}

/// Refuses a credential that is not in the JSON shape the gateway issues and policy reads:
/// - its `@context` lists context URLs only, never an inline context;
/// - every key outside `@context` and the values of [`JSON_LITERAL_TERMS`] is a plain term, never
///   a keyword (`@nest`, `@included`, `@context`), a compact IRI (`wa:delegated`) or an IRI;
/// - `credentialSubject`, its `workloadBinding` and the binding's `caller` are objects;
/// - `delegated` is a boolean, and `traceId`, `target`, `caller.user_hash`,
///   `caller.identity_source` and `caller.assurance` are strings.
///
/// `eddsa-rdfc-2022` signs RDF statements rather than JSON. `true`, `[true]` and
/// `{"@value": true}` are the same statement, and so are a term, its compact IRI, its IRI and a
/// term an inline context maps to it, so a credential reshaped that way still verifies while the
/// JSON policy reads loses the term, and a binding then reads as not delegated.
fn ensure_issued_shape(vc: &Value) -> Result<()> {
    match vc.get("@context") {
        Some(Value::Array(contexts))
            if contexts
                .iter()
                .all(Value::is_string) => {}
        Some(Value::String(_)) | None => {}
        Some(_) => anyhow::bail!("@context holds an inline context"),
    }
    let document = vc
        .as_object()
        .context("the credential is not an object")?;
    document
        .iter()
        .filter(|(key, _)| *key != "@context")
        .try_for_each(|(key, value)| ensure_plain_term(key, value, "the credential"))?;
    let Some(subject) = vc.get("credentialSubject") else {
        return Ok(());
    };
    let subject = subject
        .as_object()
        .context("credentialSubject is not an object")?;
    let Some(binding) = subject.get("workloadBinding") else {
        return Ok(());
    };
    let binding = binding
        .as_object()
        .context("workloadBinding is not an object")?;
    ensure_shape(binding, "delegated", Value::is_boolean, "a boolean")?;
    ensure_shape(binding, "traceId", Value::is_string, "a string")?;
    ensure_shape(binding, "target", Value::is_string, "a string")?;
    if let Some(caller) = binding.get("caller") {
        let caller = caller
            .as_object()
            .context("workloadBinding.caller is not an object")?;
        for term in ["user_hash", "identity_source", "assurance"] {
            ensure_shape(caller, term, Value::is_string, "a string")?;
        }
    }
    Ok(())
}

/// Refuses a presentation's `proof` with a key that is not a plain term, as [`ensure_issued_shape`]
/// does for a credential: the signature would hold, but the gateway would not see what it says.
fn ensure_plain_proof(proof: &Value) -> Result<()> {
    proof
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, _)| *key != "@context")
        .try_for_each(|(key, value)| ensure_plain_term(key, value, "proof"))
}

/// Terms every context the gateway issues under types `@json`: their values are signed as one
/// JSON literal, so their keys are data rather than terms.
const JSON_LITERAL_TERMS: [&str; 10] = [
    "identityFields",
    "agentIdentity",
    "llmInfo",
    "softwareInfo",
    "provisioningInfo",
    "userIdentity",
    "fields",
    "credential",
    "intent",
    "delegationAction",
];

fn ensure_plain_terms(
    value: &Value,
    path: &str,
) -> Result<()> {
    match value {
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| ensure_plain_terms(item, path)),
        Value::Object(object) => object
            .iter()
            .try_for_each(|(key, value)| ensure_plain_term(key, value, path)),
        _ => Ok(()),
    }
}

fn ensure_plain_term(
    key: &str,
    value: &Value,
    path: &str,
) -> Result<()> {
    if key.starts_with('@') || key.contains(':') {
        anyhow::bail!("{path} has the key {key:?}, which is not a plain term");
    }
    if JSON_LITERAL_TERMS.contains(&key) {
        return Ok(());
    }
    ensure_plain_terms(value, key)
}

fn ensure_shape(
    object: &serde_json::Map<String, Value>,
    term: &str,
    holds: fn(&Value) -> bool,
    expected: &str,
) -> Result<()> {
    match object.get(term) {
        Some(value) if !holds(value) => anyhow::bail!("{term} is not {expected}"),
        _ => Ok(()),
    }
}

fn verify_vc_fields(
    vc: &Value,
    holder_did: &str,
) -> Result<VcVerificationResult> {
    verify_vc_lifetime(vc)?;
    check_revocation_status(vc)?;

    let subject_did = vc
        .get("credentialSubject")
        .and_then(|cs| cs.get("id"))
        .and_then(|id| id.as_str())
        .ok_or_else(|| anyhow::anyhow!("VC missing credentialSubject.id"))?
        .to_string();

    if subject_did != holder_did {
        anyhow::bail!("VP holder ({:?}) does not match VC subject ({:?})", holder_did, subject_did);
    }

    let issuer_did = vc
        .get("issuer")
        .and_then(|i| i.as_str())
        .ok_or_else(|| anyhow::anyhow!("VC missing issuer field"))?
        .to_string();

    let mut identity_fields = vc
        .get("credentialSubject")
        .and_then(|cs| cs.get("identityFields"))
        .and_then(|fields| fields.as_object())
        .map(|obj| {
            obj.iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<HashMap<String, Value>>()
        })
        .unwrap_or_default();

    // Carry the Workload Binding object through so the identity-binding consumer
    // (`IdentityBindingContext::from_verified_parts`) can parse the nested
    // caller / delegated / target / agentIdentity shape. The Workload Binding
    // feature stores it under `credentialSubject.workloadBinding` (not the flat
    // `identityFields`), so without this the binding degrades to a flat identity
    // with `caller` absent.
    if let Some(workload_binding) = vc
        .get("credentialSubject")
        .and_then(|cs| cs.get("workloadBinding"))
    {
        identity_fields.insert("workloadBinding".to_string(), workload_binding.clone());
    }

    Ok(VcVerificationResult {
        issuer_did,
        subject_did,
        identity_fields,
    })
}

#[async_trait]
impl Verifier for LocalVerifier {
    async fn verify_vp(
        &self,
        presentation: &Value,
    ) -> Result<VpVerificationResult> {
        let mut refreshed = HashSet::new();
        loop {
            let result = refusing_panics(self.verify_vp_with(presentation, &refreshed)).await;
            match result
                .as_ref()
                .err()
                .and_then(|e| e.downcast_ref::<StaleSignerDocument>())
            {
                Some(stale) if refreshed.insert(stale.did.clone()) => {
                    self.fetch_again(stale)
                        .await?;
                }
                _ => return result,
            }
        }
    }
}

impl LocalVerifier {
    /// Replaces `stale`'s cached document with the one now published. A document that cannot be
    /// fetched again refuses the presentation, counted as `unresolvable`, and is not cached again.
    async fn fetch_again(
        &self,
        stale: &StaleSignerDocument,
    ) -> Result<()> {
        self.did_cache
            .remove(&stale.did)
            .await;
        if let Err(e) = self
            .did_cache
            .resolve(&stale.did)
            .await
        {
            let reason = PurposeReason::Unresolvable.as_str();
            tracing::warn!(
                reason,
                "Refused a presentation: the DID document of {} could not be fetched again: {e}",
                stale.did
            );
            crate::metrics::backends::prometheus::track_proof_purpose_mismatch(stale.role, reason);
            anyhow::bail!(
                "{} proof key could not be checked against the DID document of {}",
                stale.role.to_uppercase(),
                stale.did
            );
        }
        Ok(())
    }

    async fn verify_vp_with(
        &self,
        presentation: &Value,
        refreshed: &HashSet<String>,
    ) -> Result<VpVerificationResult> {
        check_presentation_size(presentation)?;
        let holder_did = presentation
            .get("holder")
            .and_then(|h| h.as_str())
            .ok_or_else(|| anyhow::anyhow!("VP missing holder field"))?
            .to_string();

        let vc_field = presentation
            .get("verifiableCredential")
            .ok_or_else(|| anyhow::anyhow!("VP missing verifiableCredential field"))?;

        let vcs: Vec<&Value> = if let Some(arr) = vc_field.as_array() {
            if arr.is_empty() {
                anyhow::bail!("VP has no credentials");
            }
            arr.iter().collect()
        } else if vc_field.is_object() {
            vec![vc_field]
        } else {
            anyhow::bail!("VP verifiableCredential must be an object or array");
        };
        check_document_limits(&vcs)?;
        super::decodable_text::ensure_proofs_are_decodable(presentation, "VP")?;
        for (i, vc) in vcs.iter().enumerate() {
            super::decodable_text::ensure_proofs_are_decodable(vc, &format!("VC[{i}]"))?;
        }
        for (i, vc) in vcs.iter().enumerate() {
            let what = format!("VC[{i}]");
            let proofs = match vc.get("proof") {
                Some(Value::Array(proofs)) => proofs.iter().collect(),
                Some(proof) => vec![proof],
                None => vec![],
            };
            for proof in proofs {
                verify_vc_proof_dates(proof, &what)?;
            }
        }

        // Reject a stale or far-future presentation before doing any signature
        // work: the proof's own `expires`, falling back to its signed `created`
        // time, each capped against this gateway's clock.
        //
        // Normalised through `proofs_of` so the three unsigned shapes are one
        // case: absent, `"proof": []`, and a `proof` that is neither object nor
        // array. An empty array in particular would otherwise pass a bare
        // `get("proof")` and carry an unsigned presentation into verification.
        // Every proof is bounded, so adding a second, stale proof cannot buy a
        // presentation more life than its shortest one allows.
        let proofs = proofs_of(presentation, "VP")?;
        super::vp_replay::check_proof_count(proofs.len())?;
        for proof in &proofs {
            verify_vp_proof_lifetime(proof).map_err(|error| VpLifetimeRefusal(format!("{error:#}")))?;
        }
        let replay_keys = proofs
            .iter()
            .map(super::vp_replay::replay_key)
            .collect::<Result<Vec<_>, _>>()?;

        let resolver = CompositeResolver::new(self.did_cache.clone());
        let cached = resolver.cached_documents();
        let vm_resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(resolver);

        let env = create_signature_environment(None).await?;
        let params = VerificationParameters::from_resolver(vm_resolver).with_json_ld_loader(env.json_ld_loader);
        let mut canonicalisation_budget = CANONICALISATION_BUDGET;
        let (vp_for_ssi, vcs_for_ssi) =
            documents_for_ssi(presentation, &vcs, &params, &mut canonicalisation_budget).await?;

        // The VP's bindings are checked on raw JSON, and a JCS holder proof is
        // verified there too. Only when it carries none is the `ssi` pass run,
        // on the presentation typed above, because `ssi` cannot deserialize a
        // JCS proof and would fail on the shape rather than on the signature.
        check_bindings_and_jcs_proofs(presentation, &holder_did, "holder", VP_PROOF_PURPOSES, "VP", &self.did_cache)
            .await?;

        if let Some(vp) = &vp_for_ssi {
            ensure_verified(vp.verify(&params).await, "VP")?;
            ensure_proof_purpose(&vp.proofs, VP_PROOF_PURPOSES, &params.resolver, &cached, refreshed, "VP", "vp")
                .await?;
            for proof in &proofs {
                ensure_plain_proof(proof).context("VP is not in its issued shape")?;
            }
        }

        let mut credentials = Vec::with_capacity(vcs.len());
        for ((i, vc_json), vc_for_ssi) in vcs
            .iter()
            .enumerate()
            .zip(&vcs_for_ssi)
        {
            let what = format!("VC[{}]", i);
            let vc_result =
                verify_vc_fields(vc_json, &holder_did).with_context(|| format!("{} validation failed", what))?;

            check_bindings_and_jcs_proofs(
                vc_json,
                &vc_result.issuer_did,
                "issuer",
                VC_PROOF_PURPOSES,
                &what,
                &self.did_cache,
            )
            .await?;

            if let Some(vc) = vc_for_ssi {
                ensure_verified(vc.verify(&params).await, &what)?;
                ensure_proof_purpose(&vc.proofs, VC_PROOF_PURPOSES, &params.resolver, &cached, refreshed, &what, "vc")
                    .await?;
                ensure_issued_shape(vc_json).with_context(|| format!("{} is not in its issued shape", what))?;
            }

            credentials.push(vc_result);
        }

        // Replay bindings come from the holder's proof. `proofs_of` guarantees
        // at least one, every proof's signature was verified above (one suite
        // per document), and the first is the holder proof in every shape the
        // gateway produces or accepts. Every proof must name the same receivers
        // as the first, so the caller's check of those domains covers them all.
        // The caller also refuses a challenge on any proof, since this gateway
        // issues none.
        let domains = receivers_of_proofs(&proofs)?;
        let challenge = proofs
            .iter()
            .find_map(|proof| proof.get("challenge"))
            .map(|challenge| {
                challenge
                    .as_str()
                    .map_or_else(|| challenge.to_string(), String::from)
            });

        Ok(VpVerificationResult {
            holder_did,
            credentials,
            raw_credentials: vcs
                .iter()
                .map(|v| (*v).clone())
                .collect(),
            domains,
            challenge,
            replay_keys,
        })
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_credential_naming_a_status_list_still_verifies() {
        for status_type in ["BitstringStatusListEntry", "StatusList2021Entry", "SomethingElse"] {
            let vc = json!({ "credentialStatus": { "type": status_type, "statusListIndex": "7" } });
            check_revocation_status(&vc).expect("a status list is logged, not checked");
        }
    }

    #[test]
    fn a_credential_without_a_status_passes_the_status_check() {
        check_revocation_status(&json!({ "credentialSubject": { "id": "did:key:z6Mk" } })).expect("nothing to check");
    }
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::sync::Arc;

    use serde_json::{Value, json};
    use ssi::jwk::JWK;
    use tokio::sync::RwLock;

    use super::super::canonicalisation_budget::graphs_ssi_canonicalises;
    use super::*;
    use crate::identity::VCIssuerConfig;
    use crate::identity::ssi::did_utils::create_signing_did_peer;
    use crate::identity::ssi::did_utils::jwk_to_multibase_ed25519;
    use crate::identity::ssi::vc_issuer::{
        AgentIdentity, IssueVcPayload, LocalVcIssuer, LocalVcSigner, VcIssuer, VcSigner,
    };
    use crate::identity::ssi::vp_issuer::{
        Credentials, LocalVpIssuer, LocalVpSigner, VpIssuer, VpIssuerPayload, VpSigner,
    };
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

    struct Fixture {
        issuer_did: String,
        holder_key: JWK,
        holder_did: String,
        verifier: LocalVerifier,
        issuer_config: Arc<RwLock<VCIssuerConfig>>,
    }

    fn signer_config(
        did: &str,
        key: &JWK,
    ) -> Arc<RwLock<VCIssuerConfig>> {
        Arc::new(RwLock::new(VCIssuerConfig {
            ml_dsa_87_key: None,
            storage_path: Default::default(),
            proxy_did: did.to_string(),
            signing_key: key.clone(),
        }))
    }

    async fn fixture() -> Fixture {
        crate::gateways::did_cache::init_shared_resolver()
            .await
            .expect("init_shared_resolver failed");
        let issuer_key = JWK::generate_ed25519().unwrap();
        let issuer_did = create_signing_did_peer(&issuer_key).unwrap();
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder_did = create_signing_did_peer(&holder_key).unwrap();
        Fixture {
            issuer_config: signer_config(&issuer_did, &issuer_key),
            issuer_did,
            holder_key,
            holder_did,
            verifier: LocalVerifier::new(crate::gateways::did_cache::shared_resolver().clone()),
        }
    }

    async fn issue_vc(
        f: &Fixture,
        subject_did: &str,
    ) -> Value {
        let signer = Arc::new(LocalVcSigner::new(f.issuer_config.clone()));
        let mut identity_fields = HashMap::new();
        identity_fields.insert("region".to_string(), json!("eu"));
        LocalVcIssuer::new(f.issuer_config.clone(), signer)
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(subject_did),
                identity_fields: Cow::Owned(identity_fields),
                workload_binding: None,
                display_name: None,
            }))
            .await
            .expect("VC issuance should succeed")
    }

    async fn present(
        holder_key: &JWK,
        holder_did: &str,
        vcs: Vec<Value>,
    ) -> Value {
        present_for(holder_key, holder_did, vcs, ssi::verification_methods::ProofPurpose::Assertion).await
    }

    async fn present_for(
        holder_key: &JWK,
        holder_did: &str,
        vcs: Vec<Value>,
        proof_purpose: ssi::verification_methods::ProofPurpose,
    ) -> Value {
        LocalVpIssuer::new(Arc::new(LocalVpSigner::new()))
            .issue(VpIssuerPayload::Credentials(Credentials {
                holder_key: Some(Cow::Borrowed(holder_key)),
                holder_did: Cow::Borrowed(holder_did),
                verifiable_credentials: Cow::Owned(vcs),
                challenge: None,
                domain: None,
                proof_purpose,
            }))
            .await
            .expect("VP issuance should succeed")
    }

    async fn verify(
        f: &Fixture,
        vp: &Value,
    ) -> Result<VpVerificationResult, String> {
        f.verifier
            .verify_vp(vp)
            .await
            .map_err(|e| format!("{:#}", e))
    }

    #[tokio::test]
    async fn verifies_vp_over_vc_with_display_name() {
        let f = fixture().await;
        let signer = Arc::new(LocalVcSigner::new(f.issuer_config.clone()));
        let vc = LocalVcIssuer::new(f.issuer_config.clone(), signer)
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(&f.holder_did),
                identity_fields: Cow::Owned(HashMap::new()),
                workload_binding: None,
                display_name: Some(Cow::Borrowed("OXYGEN")),
            }))
            .await
            .expect("VC issuance with a display name should succeed");
        assert_eq!(vc["credentialSubject"]["name"], json!("OXYGEN"));
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("VP over a named VC verifies");

        assert_eq!(result.credentials.len(), 1);
        assert_eq!(result.credentials[0].subject_did, f.holder_did);
        assert_eq!(result.raw_credentials[0]["credentialSubject"]["name"], json!("OXYGEN"));
    }

    fn sample_workload_binding() -> Value {
        json!({
            "agentIdentity": { "region": "eu" },
            "userIdentity": { "id": "member@example.test" },
            "caller": {
                "fields": { "sub": "member@example.test" },
                "user_hash": "sha256:alpha",
                "identity_source": "jwt_bearer",
                "assurance": "gateway_attested",
            },
            "delegated": true,
            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
            "target": "https://bravo.example.test/a2a",
        })
    }

    async fn issue_workload_vc(
        f: &Fixture,
        subject_did: &str,
    ) -> Value {
        let signer = Arc::new(LocalVcSigner::new(f.issuer_config.clone()));
        LocalVcIssuer::new(f.issuer_config.clone(), signer)
            .with_contexts(crate::identity::ssi::vc_issuer::CredentialContexts::Published)
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(subject_did),
                identity_fields: Cow::Owned(HashMap::new()),
                workload_binding: Some(sample_workload_binding()),
                display_name: None,
            }))
            .await
            .expect("workload attestation issuance should succeed")
    }

    #[tokio::test]
    async fn verifies_a_workload_attestation_credential() {
        let f = fixture().await;
        let vc = issue_workload_vc(&f, &f.holder_did).await;
        assert_eq!(vc["type"], json!(["VerifiableCredential", "WorkloadAttestationCredential"]));
        assert_eq!(vc["@context"][1], json!(crate::identity::ssi::context::CTX_WORKLOAD_ATTESTATION_URL));
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("a locally signed workload attestation verifies");

        assert_eq!(result.credentials[0].subject_did, f.holder_did);
        assert_eq!(result.credentials[0].identity_fields["workloadBinding"], sample_workload_binding());
    }

    /// `traceId` is an explicit term of the workload context, so it is part of the signed
    /// statements: changing it after signing breaks the proof.
    #[tokio::test]
    async fn rejects_a_workload_attestation_whose_trace_was_altered_after_signing() {
        let f = fixture().await;
        let mut vc = issue_workload_vc(&f, &f.holder_did).await;
        vc["credentialSubject"]["workloadBinding"]["traceId"] = json!("00000000000000000000000000000000");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        assert!(verify(&f, &vp).await.is_err(), "an altered trace must not verify");
    }

    const WA_DELEGATED: &str = "https://schema.affinidi.io/TWorkloadAttestationCredentialV1R0.jsonld#delegated";

    fn rename(
        object: &mut Value,
        from: &str,
        to: &str,
    ) {
        let object = object
            .as_object_mut()
            .expect("an object");
        let value = object
            .remove(from)
            .expect("the key to rename");
        object.insert(to.to_string(), value);
    }

    /// Each reshaping leaves the signed RDF statements, and so the `eddsa-rdfc-2022` proof,
    /// unchanged, but would make policy read the binding differently or not at all.
    #[tokio::test]
    async fn rejects_a_workload_attestation_reshaped_after_signing() {
        let f = fixture().await;
        type Reshaping = (&'static str, &'static str, fn(&mut Value));
        let reshapings: [Reshaping; 11] = [
            ("delegated as an array", "issued shape", |vc| {
                vc["credentialSubject"]["workloadBinding"]["delegated"] = json!([true])
            }),
            ("delegated as a value object", "issued shape", |vc| {
                vc["credentialSubject"]["workloadBinding"]["delegated"] = json!({ "@value": true })
            }),
            ("target as an array", "issued shape", |vc| {
                vc["credentialSubject"]["workloadBinding"]["target"] = json!(["https://bravo.example.test/a2a"])
            }),
            ("caller as an array", "issued shape", |vc| {
                let binding = &mut vc["credentialSubject"]["workloadBinding"];
                binding["caller"] = json!([binding["caller"].clone()])
            }),
            ("assurance as an array", "issued shape", |vc| {
                vc["credentialSubject"]["workloadBinding"]["caller"]["assurance"] = json!(["gateway_attested"])
            }),
            ("delegated under its compact IRI", "issued shape", |vc| {
                rename(&mut vc["credentialSubject"]["workloadBinding"], "delegated", "wa:delegated")
            }),
            ("delegated under its IRI", "issued shape", |vc| {
                rename(&mut vc["credentialSubject"]["workloadBinding"], "delegated", WA_DELEGATED)
            }),
            ("delegated nested under @nest", "issued shape", |vc| {
                let binding = &mut vc["credentialSubject"]["workloadBinding"];
                let delegated = binding
                    .as_object_mut()
                    .and_then(|b| b.remove("delegated"))
                    .expect("delegated");
                binding["@nest"] = json!({ "delegated": delegated });
            }),
            ("user_hash under its compact IRI", "issued shape", |vc| {
                rename(&mut vc["credentialSubject"]["workloadBinding"]["caller"], "user_hash", "wa:userHash")
            }),
            ("delegated under a term an inline context defines", "defines a JSON-LD context of its own", |vc| {
                vc["@context"]
                    .as_array_mut()
                    .expect("the contexts")
                    .push(json!({ "flag": WA_DELEGATED }));
                rename(&mut vc["credentialSubject"]["workloadBinding"], "delegated", "flag")
            }),
            ("the binding moved into @included", "issued shape", |vc| {
                let subject = vc["credentialSubject"]
                    .as_object_mut()
                    .expect("the subject");
                let binding = subject
                    .remove("workloadBinding")
                    .expect("the binding");
                let id = subject["id"].clone();
                vc["@included"] = json!([{ "id": id, "workloadBinding": binding }]);
            }),
        ];
        for (reshaping, refusal, reshape) in reshapings {
            let mut vc = issue_workload_vc(&f, &f.holder_did).await;
            reshape(&mut vc);
            let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

            let Err(err) = verify(&f, &vp).await else {
                panic!("{reshaping} verified");
            };
            assert!(format!("{err:#}").contains(refusal), "{reshaping} refused for another reason: {err:#}");
        }
    }

    /// `["<date>"]` is the same RDF statement as `"<date>"`, and the lifetime check reads only a
    /// string, so a wrapped lifetime must be refused before it can skip that check.
    #[tokio::test]
    async fn rejects_a_credential_whose_lifetime_was_wrapped_after_signing() {
        let f = fixture().await;
        for term in ["validFrom", "validUntil"] {
            let vc = issue_workload_vc(&f, &f.holder_did).await;
            let mut vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;
            let presented = &mut vp["verifiableCredential"];
            presented[term] = json!([presented[term].clone()]);

            let Err(err) = verify(&f, &vp).await else {
                panic!("a credential with {term} wrapped in an array verified");
            };
            assert!(err.contains("invalid type: sequence"), "{term} refused for another reason: {err}");
        }
    }

    /// The same check on the credential alone, without a signature in the way.
    #[test]
    fn a_credential_in_its_issued_shape_passes_the_shape_check() {
        let vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", crate::identity::ssi::context::CTX_WORKLOAD_ATTESTATION_URL],
            "credentialSubject": { "id": "did:example:alpha", "workloadBinding": sample_workload_binding() },
        });
        ensure_issued_shape(&vc).expect("the issued shape");

        let mut wrapped = vc.clone();
        wrapped["credentialSubject"]["workloadBinding"] = json!([sample_workload_binding()]);
        assert!(ensure_issued_shape(&wrapped).is_err(), "a binding wrapped in an array");

        let mut renamed = vc.clone();
        rename(&mut renamed["credentialSubject"], "workloadBinding", "wa:workloadBinding");
        assert!(ensure_issued_shape(&renamed).is_err(), "a binding under its compact IRI");

        let mut included_in_issuer = vc.clone();
        included_in_issuer["issuer"] = json!({
            "id": "did:example:issuer",
            "@included": [{ "id": "did:example:alpha", "workloadBinding": sample_workload_binding() }],
        });
        assert!(ensure_issued_shape(&included_in_issuer).is_err(), "@included in an issuer object");

        let mut json_literal = vc.clone();
        json_literal["credentialSubject"]["identityFields"] = json!({ "urn:example:claim": { "@id": "kept" } });
        ensure_issued_shape(&json_literal).expect("keys inside a JSON literal are data");
    }

    /// Credentials issued before the published contexts name the earlier agent-identity
    /// context, which the gateway keeps for verification.
    #[tokio::test]
    async fn verifies_a_credential_issued_with_the_earlier_agent_identity_context() {
        let f = fixture().await;
        let credential = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                crate::identity::ssi::context::CTX_AGENT_IDENTITY_V1_URL,
            ],
            "type": ["VerifiableCredential", "AgentIdentityCredential"],
            "issuer": f.issuer_did,
            "validFrom": chrono::Utc::now().to_rfc3339(),
            "validUntil": (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
            "credentialSubject": { "id": f.holder_did, "workloadBinding": sample_workload_binding() },
            "id": "urn:uuid:1c5d0000-0000-4000-8000-0000000e0a71",
        });
        let vc = LocalVcSigner::new(f.issuer_config.clone())
            .sign(credential)
            .await
            .expect("signing with the earlier context");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        verify(&f, &vp)
            .await
            .expect("a credential issued with the earlier context still verifies");
    }

    /// Delegation credentials issued before the published contexts are a `DelegationCredential`
    /// under the earlier delegation context, which the gateway keeps for verification.
    #[tokio::test]
    async fn verifies_a_credential_issued_with_the_earlier_delegation_context() {
        let f = fixture().await;
        let credential = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                crate::identity::ssi::context::CTX_DELEGATION_V1_URL,
            ],
            "type": ["VerifiableCredential", "DelegationCredential"],
            "issuer": f.issuer_did,
            "validFrom": chrono::Utc::now().to_rfc3339(),
            "credentialSubject": {
                "id": f.holder_did,
                "delegationType": "oauth2_on_behalf_of",
                "delegatedBy": { "identityHash": "sha256:alpha", "claimSource": "jwt_bearer" },
                "resource": { "providerId": "github", "providerName": "GitHub", "scopes": ["repo"] },
                "consentedAt": chrono::Utc::now().to_rfc3339(),
            },
            "id": "urn:uuid:1c5d0000-0000-4000-8000-0000000de1e8",
        });
        let vc = LocalVcSigner::new(f.issuer_config.clone())
            .sign(credential)
            .await
            .expect("signing with the earlier delegation context");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("a delegation credential issued with the earlier context still verifies");

        assert_eq!(result.raw_credentials[0]["type"], json!(["VerifiableCredential", "DelegationCredential"]));
        assert_eq!(result.credentials[0].subject_did, f.holder_did);
    }

    async fn issue_delegation_vc(f: &Fixture) -> Value {
        let credential = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                crate::identity::ssi::context::CTX_AGENT_DELEGATION_URL,
            ],
            "type": ["VerifiableCredential", "AgentDelegationCredential"],
            "issuer": f.issuer_did,
            "validFrom": chrono::Utc::now().to_rfc3339(),
            "credentialSubject": {
                "id": f.holder_did,
                "delegationType": "oauth2_on_behalf_of",
                "delegatedBy": { "identityHash": "sha256:alpha", "claimSource": "jwt_bearer" },
                "resource": { "providerId": "github", "providerName": "GitHub", "scopes": ["repo"] },
                "consentedAt": chrono::Utc::now().to_rfc3339(),
            },
            "id": "urn:uuid:1c5d0000-0000-4000-8000-0000000de1e9",
        });
        LocalVcSigner::new(f.issuer_config.clone())
            .sign(credential)
            .await
            .expect("signing a delegation credential")
    }

    #[tokio::test]
    async fn verifies_an_agent_delegation_credential() {
        let f = fixture().await;
        let vc = issue_delegation_vc(&f).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("a locally signed delegation credential verifies");

        assert_eq!(result.credentials[0].subject_did, f.holder_did);
        assert_eq!(result.raw_credentials[0]["credentialSubject"]["resource"]["scopes"], json!(["repo"]));
    }

    #[tokio::test]
    async fn rejects_an_agent_delegation_credential_whose_scopes_were_altered_after_signing() {
        let f = fixture().await;
        let mut vc = issue_delegation_vc(&f).await;
        vc["credentialSubject"]["resource"]["scopes"] = json!(["repo", "admin:org"]);
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        assert!(verify(&f, &vp).await.is_err(), "an altered delegation credential must not verify");
    }

    #[tokio::test]
    async fn rejects_vc_whose_display_name_was_altered_after_signing() {
        let f = fixture().await;
        let signer = Arc::new(LocalVcSigner::new(f.issuer_config.clone()));
        let mut vc = LocalVcIssuer::new(f.issuer_config.clone(), signer)
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(&f.holder_did),
                identity_fields: Cow::Owned(HashMap::new()),
                workload_binding: None,
                display_name: Some(Cow::Borrowed("OXYGEN")),
            }))
            .await
            .unwrap();
        vc["credentialSubject"]["name"] = json!("HELIUM");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        assert!(verify(&f, &vp).await.is_err(), "a tampered display name must fail verification");
    }

    #[tokio::test]
    async fn verifies_vp_signed_by_holder_over_issuer_signed_vc() {
        let f = fixture().await;
        let vc = issue_vc(&f, &f.holder_did).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("holder-signed VP over issuer-signed VC verifies");

        assert_eq!(result.holder_did, f.holder_did);
        assert_eq!(result.credentials.len(), 1);
        assert_eq!(result.credentials[0].issuer_did, f.issuer_did);
        assert_eq!(result.credentials[0].subject_did, f.holder_did);
        assert_eq!(result.credentials[0].identity_fields["region"], json!("eu"));
        assert_eq!(result.raw_credentials.len(), 1);
        assert!(result.challenge.is_none());
    }

    #[tokio::test]
    async fn rejects_vc_subject_other_than_holder() {
        let f = fixture().await;
        let vc = issue_vc(&f, &f.issuer_did).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("VC subject must equal the VP holder");

        assert!(err.contains("does not match VC subject"), "{err}");
    }

    #[tokio::test]
    async fn rejects_vc_without_proof() {
        let f = fixture().await;
        let mut vc = issue_vc(&f, &f.holder_did).await;
        vc.as_object_mut()
            .unwrap()
            .remove("proof");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a VC without a proof must be rejected");

        assert!(err.contains("VC[0]") && err.contains("has no proof"), "{err}");
    }

    #[tokio::test]
    async fn rejects_vc_mutated_after_issuance() {
        let f = fixture().await;
        let mut vc = issue_vc(&f, &f.holder_did).await;
        vc["credentialSubject"]["identityFields"]["region"] = json!("evil");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a VC changed after the issuer signed it must be rejected");

        assert!(err.contains("VC[0]") && err.contains("proof verification failed"), "{err}");
    }

    #[tokio::test]
    async fn rejects_vc_whose_proof_key_is_not_the_issuer() {
        let f = fixture().await;
        let mut vc = issue_vc(&f, &f.holder_did).await;
        vc.as_object_mut()
            .unwrap()
            .remove("proof");
        assert_eq!(vc["issuer"], json!(f.issuer_did));
        let forged = LocalVcSigner::new(signer_config(&f.holder_did, &f.holder_key))
            .sign(vc)
            .await
            .expect("holder can sign a credential with its own key");
        let vp = present(&f.holder_key, &f.holder_did, vec![forged]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a VC signed by a key the issuer does not control must be rejected");

        assert!(err.contains("does not belong to issuer"), "{err}");
    }

    #[tokio::test]
    async fn rejects_vp_signed_by_key_of_another_did() {
        let f = fixture().await;
        let attacker_key = JWK::generate_ed25519().unwrap();
        let attacker_did = create_signing_did_peer(&attacker_key).unwrap();
        let vc = issue_vc(&f, &f.holder_did).await;
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": f.holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:5d5d5d5d-0000-4000-8000-000000000001",
        });
        let vp = LocalVpSigner::new()
            .sign(
                unsigned_vp,
                &attacker_key,
                &attacker_did,
                None,
                None,
                ssi::verification_methods::ProofPurpose::Assertion,
            )
            .await
            .expect("attacker can sign a presentation with its own key");

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a VP whose proof key is not the holder's must be rejected");

        assert!(err.contains("does not belong to holder"), "{err}");
    }

    fn two_key_peer_did(key: &JWK) -> String {
        let public_key = jwk_to_multibase_ed25519(key).unwrap();
        let keys = (0..2)
            .map(|_| did_peer::DIDPeerCreateKeys {
                purpose: did_peer::DIDPeerKeys::Verification,
                type_: None,
                public_key_multibase: Some(public_key.clone()),
            })
            .collect::<Vec<_>>();
        did_peer::DIDPeer::create_peer_did(&keys, None)
            .unwrap()
            .0
    }

    async fn mint_vp() -> (Value, String) {
        mint_vp_over_credential_edited(|_| {}).await
    }

    /// A presentation the holder signs over its credential once `edit` has changed it.
    async fn mint_vp_over_credential_edited(edit: impl FnOnce(&mut Value)) -> (Value, String) {
        let signing_key = JWK::generate_ed25519().unwrap();
        let issuer_did = two_key_peer_did(&signing_key);
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder_did = two_key_peer_did(&holder_key);
        let config = Arc::new(RwLock::new(VCIssuerConfig {
            ml_dsa_87_key: None,
            storage_path: Default::default(),
            proxy_did: issuer_did,
            signing_key,
        }));
        let vc = LocalVcIssuer::new(config.clone(), Arc::new(LocalVcSigner::new(config)))
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(&holder_did),
                identity_fields: Cow::Owned(HashMap::new()),
                workload_binding: None,
                display_name: None,
            }))
            .await
            .unwrap();
        let mut vc = vc;
        edit(&mut vc);
        let vp = LocalVpIssuer::new(Arc::new(LocalVpSigner::new()))
            .issue(VpIssuerPayload::Credentials(Credentials {
                holder_key: Some(Cow::Owned(holder_key)),
                holder_did: Cow::Borrowed(&holder_did),
                verifiable_credentials: Cow::Owned(vec![vc]),
                challenge: None,
                domain: None,
                proof_purpose: ssi::verification_methods::ProofPurpose::Assertion,
            }))
            .await
            .unwrap();
        (vp, holder_did)
    }

    async fn did_web_resolution_error(
        host_policy: affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy
    ) -> String {
        let client = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_host_policy(host_policy)
                .build(),
        )
        .await
        .expect("Failed to create DID cache client");
        let resolver = CompositeResolver::new(Arc::new(client));
        match resolver
            .resolve_representation(DID::new("did:web:localhost%3A1").unwrap(), Options::default())
            .await
        {
            Ok(_) => panic!("resolving an unreachable did:web must fail"),
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test]
    async fn did_web_on_a_private_host_is_refused_under_the_default_policy() {
        let error =
            did_web_resolution_error(affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy::PublicOnly).await;
        assert!(error.contains("SSRF-prone host"), "expected a blocked-host refusal, got: {error}");
    }

    #[tokio::test]
    async fn did_web_on_a_private_host_is_fetched_when_private_hosts_are_allowed() {
        let error =
            did_web_resolution_error(affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy::AllowPrivate)
                .await;
        assert!(!error.contains("SSRF-prone host"), "AllowPrivate must not refuse localhost, got: {error}");
    }

    async fn local_verifier() -> LocalVerifier {
        let config = DIDCacheConfigBuilder::default()
            .with_cache_capacity(100)
            .with_cache_ttl(300)
            .build();
        let client = DIDCacheClient::new(config)
            .await
            .expect("Failed to create DID cache client");
        LocalVerifier::new(Arc::new(client))
    }

    #[test]
    fn proof_lifetime_rejects_past_expires() {
        let err = verify_vp_proof_lifetime(&json!({
            "created": "2000-01-01T00:00:00Z",
            "expires": "2000-01-01T00:05:00Z"
        }))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("expired"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_accepts_expires_within_lifetime() {
        let expires = (Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES)).to_rfc3339();
        verify_vp_proof_lifetime(&json!({ "expires": expires })).unwrap();
    }

    #[test]
    fn proof_lifetime_accepts_expires_within_clock_skew() {
        let expires =
            (Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES) + Duration::seconds(VP_CLOCK_SKEW_SECONDS - 5))
                .to_rfc3339();
        verify_vp_proof_lifetime(&json!({ "expires": expires })).unwrap();
    }

    #[test]
    fn proof_lifetime_rejects_expires_beyond_lifetime() {
        let expires =
            (Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES) + Duration::seconds(VP_CLOCK_SKEW_SECONDS + 5))
                .to_rfc3339();
        let err = verify_vp_proof_lifetime(&json!({ "expires": expires })).unwrap_err();
        assert!(
            err.to_string()
                .contains("too far ahead"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_rejects_far_future_expires() {
        let err = verify_vp_proof_lifetime(&json!({
            "created": "2000-01-01T00:00:00Z",
            "expires": "2999-01-01T00:00:00Z"
        }))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("too far ahead"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_rejects_long_window_once_mostly_elapsed() {
        let created = (Utc::now() - Duration::minutes(25)).to_rfc3339();
        let expires = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let err = verify_vp_proof_lifetime(&json!({ "created": created, "expires": expires })).unwrap_err();
        assert!(
            err.to_string()
                .contains("lifetime is too long"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_accepts_created_and_expires_within_lifetime() {
        let created = Utc::now().to_rfc3339();
        let expires = (Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES)).to_rfc3339();
        verify_vp_proof_lifetime(&json!({ "created": created, "expires": expires })).unwrap();
    }

    #[test]
    fn proof_lifetime_rejects_created_in_the_future_with_expires() {
        let created = (Utc::now() + Duration::minutes(10)).to_rfc3339();
        let expires = (Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES)).to_rfc3339();
        let err = verify_vp_proof_lifetime(&json!({ "created": created, "expires": expires })).unwrap_err();
        assert!(
            err.to_string()
                .contains("in the future"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_rejects_created_in_the_future() {
        let created = (Utc::now() + Duration::seconds(VP_CLOCK_SKEW_SECONDS + 5)).to_rfc3339();
        let err = verify_vp_proof_lifetime(&json!({ "created": created })).unwrap_err();
        assert!(
            err.to_string()
                .contains("in the future"),
            "{err}"
        );
    }

    #[test]
    fn proof_lifetime_accepts_created_within_clock_skew() {
        let created = (Utc::now() + Duration::seconds(VP_CLOCK_SKEW_SECONDS - 5)).to_rfc3339();
        verify_vp_proof_lifetime(&json!({ "created": created })).unwrap();
    }

    #[test]
    fn proof_lifetime_accepts_expires_within_the_cap() {
        let expires = Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES) + Duration::seconds(60);
        assert!(verify_vp_proof_lifetime(&json!({ "expires": expires.to_rfc3339() })).is_ok());
    }

    #[tokio::test]
    async fn verify_vp_keys_the_holder_proof_of_a_presentation_the_gateway_signs() {
        let (vp, _) = mint_vp().await;

        let result = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .expect("a gateway-signed presentation verifies");

        assert_eq!(result.replay_keys.len(), 1);
        assert!(result.replay_keys[0].is_some(), "an eddsa-rdfc-2022 proof is keyable");
    }

    #[tokio::test]
    async fn verify_vp_keys_the_holder_proof_of_a_trust_agent_presentation() {
        let f = fixture().await;
        let (vp, _) = bound_presentation(None, None).await;

        let result = verify(&f, &vp)
            .await
            .expect("a trust agent proof within its lifetime verifies");

        assert_eq!(result.replay_keys.len(), 1);
        assert!(result.replay_keys[0].is_some(), "an eddsa-jcs-2022 proof is keyable");
    }

    #[test]
    fn proof_lifetime_rejects_malformed_expires() {
        assert!(verify_vp_proof_lifetime(&json!({ "expires": "not-a-date" })).is_err());
    }

    #[test]
    fn proof_lifetime_without_expires_is_bounded_by_created() {
        let within = Utc::now() - Duration::minutes(VP_LIFETIME_MINUTES) + Duration::seconds(5);
        assert!(verify_vp_proof_lifetime(&json!({ "created": within.to_rfc3339() })).is_ok());

        let stale = (Utc::now() - Duration::minutes(VP_LIFETIME_MINUTES) - Duration::seconds(5)).to_rfc3339();
        let err = verify_vp_proof_lifetime(&json!({ "created": stale })).unwrap_err();
        assert!(
            err.to_string()
                .contains("expired"),
            "{err}"
        );
    }

    #[test]
    fn proof_domains_reads_a_string_an_array_or_nothing() {
        assert_eq!(proof_domains(&json!({})).unwrap(), Vec::<String>::new());
        assert_eq!(proof_domains(&json!({ "domain": "did:example:gw2" })).unwrap(), vec!["did:example:gw2"]);
        assert_eq!(
            proof_domains(&json!({ "domain": ["did:example:a", "https://b.example"] })).unwrap(),
            vec!["did:example:a", "https://b.example"]
        );
    }

    #[test]
    fn proof_domains_rejects_a_domain_that_is_not_text() {
        assert!(proof_domains(&json!({ "domain": 7 })).is_err());
        assert!(proof_domains(&json!({ "domain": ["did:example:a", 7] })).is_err());
    }

    #[test]
    fn proof_lifetime_rejects_proof_without_timestamps() {
        assert!(verify_vp_proof_lifetime(&json!({ "type": "DataIntegrityProof" })).is_err());
    }

    #[tokio::test]
    async fn verify_vp_accepts_fresh_presentation_within_lifetime() {
        let (vp, holder_did) = mint_vp().await;

        let result = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .expect("fresh VP must verify");

        assert_eq!(result.holder_did, holder_did);
        assert_eq!(result.credentials.len(), 1);
        let expires: DateTime<Utc> = vp["proof"]["expires"]
            .as_str()
            .expect("minted VP proof must carry expires")
            .parse()
            .unwrap();
        assert!(expires > Utc::now());
        assert!(expires <= Utc::now() + Duration::minutes(VP_LIFETIME_MINUTES));
    }

    #[tokio::test]
    async fn verify_vp_rejects_expired_proof() {
        let (mut vp, _) = mint_vp().await;
        vp["proof"]["expires"] = json!("2000-01-01T00:00:00Z");

        let err = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .expect("expired VP proof must be rejected");
        assert!(format!("{err:#}").contains("VP proof has expired"), "{err:#}");
    }

    #[tokio::test]
    async fn verify_vp_rejects_tampered_issuer() {
        let (mut vp, _) = mint_vp().await;
        first_vc_mut(&mut vp)["issuer"] = json!("did:web:did.dev.example.io:fake-issuer");

        assert!(
            local_verifier()
                .await
                .verify_vp(&vp)
                .await
                .is_err()
        );
    }

    /// `k` blank nodes, each linked to every other, so none can be told apart by the quads
    /// that mention it.
    fn indistinguishable_blank_nodes(k: usize) -> Value {
        Value::Array(
            (0..k)
                .map(|i| {
                    json!({
                        "@id": format!("_:b{i}"),
                        "https://vocab.example/link": (0..k)
                            .filter(|j| *j != i)
                            .map(|j| json!({ "@id": format!("_:b{j}") }))
                            .collect::<Vec<_>>()
                    })
                })
                .collect(),
        )
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_presentation_with_too_many_indistinguishable_blank_nodes() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);

        let error = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .expect("refused");

        assert!(format!("{error:#}").contains("more work to canonicalise than the gateway allows"), "{error:#}");
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_with_too_many_indistinguishable_blank_nodes() {
        let (mut vp, _) = mint_vp().await;
        first_vc_mut(&mut vp)["credentialSubject"]["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);

        let error = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .expect("refused");

        assert!(format!("{error:#}").contains("more work to canonicalise than the gateway allows"), "{error:#}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_allows_a_few_linked_blank_nodes_and_refuses_more() {
        let (mut vp, _) = mint_vp().await;

        vp["https://vocab.example/nodes"] = indistinguishable_blank_nodes(4);
        assert_eq!(bound_refusal(&vp).await, None, "4 linked blank nodes");

        vp["https://vocab.example/nodes"] = indistinguishable_blank_nodes(6);
        let refusal = bound_refusal(&vp)
            .await
            .expect("6 linked blank nodes");
        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_allows_many_look_alike_blank_nodes_that_are_not_related() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/delegations"] = Value::Array(
            (0..16)
                .map(|_| json!({ "https://vocab.example/delegatedBy": { "https://vocab.example/hash": "same" } }))
                .collect(),
        );

        assert_eq!(bound_refusal(&vp).await, None);
    }

    /// Gives each of the blank nodes `_:b0` to `_:b{k-1}` a quad of its own, which tells it apart.
    fn blank_node_tags(k: usize) -> Value {
        Value::Array(
            (0..k)
                .map(|i| json!({ "@id": format!("_:b{i}"), "https://vocab.example/tag": i.to_string() }))
                .collect(),
        )
    }

    /// Two graphs that cannot be told apart, each relating `times` subjects to the one blank
    /// node `_:r`.
    fn graphs_relating_one_blank_node(times: usize) -> Value {
        Value::Array(
            (0..2)
                .map(|g| {
                    json!({
                        "@id": format!("_:g{g}"),
                        "@graph": (0..times)
                            .map(|i| json!({
                                "@id": format!("https://subject.example/{i}"),
                                "https://vocab.example/link": { "@id": "_:r" }
                            }))
                            .collect::<Vec<_>>()
                    })
                })
                .collect(),
        )
    }

    fn first_proof_mut(document: &mut Value) -> &mut Value {
        match &mut document["proof"] {
            Value::Array(proofs) => &mut proofs[0],
            proof => proof,
        }
    }

    /// Verification parameters with the gateway's context loader, for expanding documents as `ssi`
    /// does.
    async fn expansion_parameters()
    -> VerificationParameters<VerificationMethodDIDResolver<AnyDidMethod, AnyMethod>, ssi::json_ld::ContextLoader> {
        expansion_environment()
            .await
            .unwrap()
    }

    /// Why the canonicalisation bound refuses `document`, a presentation or a credential, with a
    /// whole budget, or `None` when it does not.
    async fn bound_refusal(document: &Value) -> Option<String> {
        let params = expansion_parameters().await;
        let mut budget = CANONICALISATION_BUDGET;
        let outcome = if document
            .get("verifiableCredential")
            .is_some()
        {
            let typed: AnyDataIntegrity<JsonPresentation<Value>> =
                serde_json::from_value(document.clone()).expect("a Data Integrity presentation");
            ensure_canonicalisation_is_bounded(&typed, &params, "VP", &mut budget).await
        } else {
            let typed: AnyDataIntegrity<JsonCredential> =
                serde_json::from_value(document.clone()).expect("a Data Integrity credential");
            ensure_canonicalisation_is_bounded(&typed, &params, "VC", &mut budget).await
        };
        outcome
            .err()
            .map(|error| format!("{error:#}"))
    }

    /// `count` graphs named by look-alike blank nodes in a ring: graph `i` holds `links`
    /// statements pointing at the blank node naming graph `i + 1`.
    fn ring_of_graphs(
        count: usize,
        links: usize,
    ) -> Value {
        Value::Array(
            (0..count)
                .map(|i| {
                    json!({
                        "@id": format!("_:n{i}"),
                        "@graph": (0..links)
                            .map(|j| json!({
                                "@id": format!("https://subject.example/{j}"),
                                "https://vocab.example/link": { "@id": format!("_:n{}", (i + 1) % count) }
                            }))
                            .collect::<Vec<_>>()
                    })
                })
                .collect(),
        )
    }

    #[tokio::test]
    async fn canonicalisation_bound_refuses_a_ring_whose_orderings_multiply_down_the_recursion() {
        for (count, links) in [(3, 5), (3, 6)] {
            let (mut vp, _) = mint_vp().await;
            vp["https://vocab.example/graphs"] = ring_of_graphs(count, links);

            let refusal = bound_refusal(&vp)
                .await
                .unwrap_or_else(|| panic!("a ring of {count} with {links} links must be refused"));

            assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
        }
    }

    /// Two blank nodes that look alike, linked to each other by `links` predicates, each carrying
    /// `text` bytes of text.
    fn look_alike_nodes_with_large_text(
        links: usize,
        text: usize,
    ) -> Value {
        let node = |me: &str, other: &str| {
            let mut node = serde_json::Map::new();
            node.insert("@id".into(), json!(me));
            node.insert("https://vocab.example/text".into(), json!("x".repeat(text)));
            for i in 0..links {
                node.insert(format!("https://vocab.example/link{i}"), json!({ "@id": other }));
            }
            Value::Object(node)
        };
        json!([node("_:y", "_:r"), node("_:r", "_:y")])
    }

    #[tokio::test]
    async fn canonicalisation_bound_counts_the_size_of_what_canonicalisation_hashes_again() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/nodes"] = look_alike_nodes_with_large_text(100, 1_000);

        let refusal = bound_refusal(&vp)
            .await
            .expect("hashing two large nodes hundreds of times is more work than the gateway allows");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_refuses_a_blank_node_named_like_a_canonical_label() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/node"] = json!({ "@id": "_:c14n0", "https://vocab.example/tag": "a" });

        let refusal = bound_refusal(&vp)
            .await
            .expect("a caller cannot choose the labels canonicalisation issues");

        assert!(refusal.contains("names a blank node like a canonical label"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_refuses_blank_nodes_told_apart_only_inside_the_proof() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);
        first_proof_mut(&mut vp)["https://vocab.example/tags"] = blank_node_tags(8);

        let refusal = bound_refusal(&vp)
            .await
            .expect("the presentation without its proof is what is canonicalised");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_refuses_blank_nodes_in_the_proof_told_apart_only_outside_it() {
        let (mut vp, _) = mint_vp().await;
        first_proof_mut(&mut vp)["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);
        vp["https://vocab.example/tags"] = blank_node_tags(8);

        let refusal = bound_refusal(&vp)
            .await
            .expect("the proof is canonicalised on its own");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_refuses_a_blank_node_related_to_another_too_many_times() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/graphs"] = graphs_relating_one_blank_node(7);

        let refusal = bound_refusal(&vp)
            .await
            .expect("over the limit");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_allows_a_blank_node_related_to_another_a_few_times() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/graphs"] = graphs_relating_one_blank_node(5);

        assert_eq!(bound_refusal(&vp).await, None);
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_whose_blank_nodes_only_its_own_proof_tells_apart() {
        let (vp, _) = mint_vp_over_credential_edited(|vc| {
            vc["credentialSubject"]["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);
            first_proof_mut(vc)["https://vocab.example/tags"] = blank_node_tags(8);
        })
        .await;

        let refusal = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .map(|error| format!("{error:#}"))
            .expect("refused");

        assert!(refusal.contains("VC[0]"), "{refusal}");
        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[test]
    fn proof_dates_refuse_a_date_that_is_not_text() {
        for name in ["expires", "created"] {
            let proof = json!({ name: 1_700_000_000 });

            let credential = verify_vc_proof_dates(&proof, "VC[0]").expect_err("credential proof");
            let presentation = verify_vp_proof_lifetime(&proof).expect_err("presentation proof");

            assert!(format!("{credential:#}").contains(&format!("{name} is not a date")), "{credential:#}");
            assert!(format!("{presentation:#}").contains(&format!("{name} is not a date")), "{presentation:#}");
        }
    }

    async fn refusal_of(vp: &Value) -> String {
        let error = local_verifier()
            .await
            .verify_vp(vp)
            .await
            .err()
            .expect("refused");
        format!("{error:#}")
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_presentation_with_more_credentials_than_the_limit() {
        let (mut vp, _) = mint_vp().await;
        let credential = first_vc_mut(&mut vp).clone();
        vp["verifiableCredential"] = json!(vec![credential; MAX_PRESENTATION_CREDENTIALS + 1]);

        let refusal = refusal_of(&vp).await;

        assert!(refusal.contains("carries more than 16 credentials"), "{refusal}");
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_with_more_proofs_than_the_limit() {
        let (mut vp, _) = mint_vp().await;
        let credential = first_vc_mut(&mut vp);
        let proof = credential["proof"].clone();
        credential["proof"] = json!(vec![proof; MAX_CREDENTIAL_PROOFS + 1]);

        let refusal = refusal_of(&vp).await;

        assert!(refusal.contains("VC[0] carries more than 4 proofs"), "{refusal}");
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_with_more_status_entries_than_the_limit() {
        let (mut vp, _) = mint_vp().await;
        let entry = json!({ "type": "BitstringStatusListEntry", "statusPurpose": "revocation" });
        first_vc_mut(&mut vp)["credentialStatus"] = json!(vec![entry; MAX_CREDENTIAL_STATUS_ENTRIES + 1]);

        let refusal = refusal_of(&vp).await;

        assert!(refusal.contains("VC[0] carries more than 8 status entries"), "{refusal}");
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_whose_proof_has_expired() {
        let (mut vp, _) = mint_vp().await;
        first_vc_mut(&mut vp)["proof"]["expires"] = json!((Utc::now() - Duration::minutes(1)).to_rfc3339());

        let refusal = refusal_of(&vp).await;

        assert!(refusal.contains("VC[0] proof has expired"), "{refusal}");
    }

    /// How to sign as `did`, the `did:key` of the signer, with a proof that expires at `expires`.
    fn proof_options_expiring(
        did: &ssi::dids::DIDBuf,
        expires: DateTime<Utc>,
    ) -> ssi::claims::data_integrity::AnyInputOptions {
        let method = format!("{did}#{}", did.method_specific_id());
        let mut options = ssi::prelude::ProofOptions::from_method(
            ssi::verification_methods::ReferenceOrOwned::Reference(method.parse().unwrap()),
        );
        options.expires = Some(
            expires
                .to_rfc3339()
                .parse()
                .unwrap(),
        );
        options
    }

    /// A presentation by a `did:key` holder of a credential about it, whose `eddsa-rdfc-2022` proof
    /// expires at `expires`.
    async fn vp_whose_proof_expires(
        f: &Fixture,
        expires: DateTime<Utc>,
    ) -> Value {
        use ssi::claims::data_integrity::CryptographicSuite as _;
        let key = JWK::generate_ed25519().unwrap();
        let holder = ssi::dids::DIDKey::generate(&key).unwrap();
        let credential = issue_vc(f, holder.as_str()).await;
        let presentation: JsonPresentation = serde_json::from_value(
            super::super::vp_issuer::build_unsigned_presentation(holder.as_str(), &[credential]),
        )
        .unwrap();
        let signed = AnySuite::EdDsaRdfc2022
            .sign_with(
                create_signature_environment(None)
                    .await
                    .unwrap(),
                presentation,
                AnyDidMethod::default().into_vm_resolver::<AnyMethod>(),
                ssi::verification_methods::SingleSecretSigner::new(key).into_local(),
                proof_options_expiring(&holder, expires),
                Default::default(),
            )
            .await
            .expect("sign the presentation");
        serde_json::to_value(&signed).unwrap()
    }

    /// `document` with `member` in its proof in place of `expires`, naming `context` too.
    fn with_expiry_as(
        document: &Value,
        context: &str,
        member: &Value,
    ) -> Value {
        let mut document = document.clone();
        document["@context"]
            .as_array_mut()
            .unwrap()
            .push(json!(context));
        let proof = document["proof"]
            .as_object_mut()
            .unwrap();
        proof.remove("expires");
        proof.extend(
            member
                .as_object()
                .unwrap()
                .clone(),
        );
        document
    }

    #[tokio::test]
    async fn verify_vp_refuses_an_expired_presentation_whatever_member_gives_its_expiry() {
        let f = fixture().await;
        let vp = vp_whose_proof_expires(&f, Utc::now() - Duration::minutes(1)).await;
        let mut accepted = Vec::new();

        for (context, member) in expiry_in_other_members(&vp["proof"]["expires"]) {
            match verify(&f, &with_expiry_as(&vp, context, &member)).await {
                Ok(_) => accepted.push(member),
                Err(refusal) => assert!(
                    refusal.contains("VP proof has expired")
                        || refusal.contains("VP is not in its issued shape: proof has the key"),
                    "{member}: {refusal}"
                ),
            }
        }

        assert!(accepted.is_empty(), "accepted although its proof expired: {accepted:#?}");
    }

    #[tokio::test]
    async fn verify_vp_accepts_a_presentation_that_has_not_expired_as_expires_or_expiration() {
        let f = fixture().await;
        let vp = vp_whose_proof_expires(&f, Utc::now() + Duration::minutes(2)).await;
        let as_expiration =
            with_expiry_as(&vp, "https://w3id.org/security/v1", &json!({ "expiration": vp["proof"]["expires"] }));

        for vp in [vp, as_expiration] {
            verify(&f, &vp)
                .await
                .expect("the presentation has not expired");
        }
    }

    #[test]
    fn a_presentation_proof_named_expiration_is_held_to_the_lifetime_too() {
        let far = (Utc::now() + Duration::hours(1)).to_rfc3339();

        let refusal = verify_vp_proof_lifetime(&json!({ "expiration": far })).expect_err("an hour is too far ahead");

        assert!(
            refusal
                .to_string()
                .contains("expires too far ahead"),
            "{refusal}"
        );
    }

    /// A credential about `subject_did` from a `did:key` issuer, whose `eddsa-rdfc-2022` proof
    /// expires at `expires`.
    async fn vc_whose_proof_expires(
        subject_did: &str,
        expires: DateTime<Utc>,
    ) -> Value {
        use ssi::claims::data_integrity::CryptographicSuite as _;
        let key = JWK::generate_ed25519().unwrap();
        let issuer = ssi::dids::DIDKey::generate(&key).unwrap();
        let credential: ssi::claims::vc::v2::SpecializedJsonCredential = serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:22222222-2222-4222-8222-222222222222",
            "type": ["VerifiableCredential"],
            "issuer": issuer.as_str(),
            "credentialSubject": { "id": subject_did },
        }))
        .unwrap();
        let signed = ssi::claims::data_integrity::AnySuite::EdDsaRdfc2022
            .sign_with(
                create_signature_environment(None)
                    .await
                    .unwrap(),
                credential,
                AnyDidMethod::default().into_vm_resolver::<AnyMethod>(),
                ssi::verification_methods::SingleSecretSigner::new(key).into_local(),
                proof_options_expiring(&issuer, expires),
                Default::default(),
            )
            .await
            .expect("sign the credential");
        serde_json::to_value(&signed).unwrap()
    }

    /// Other members a proof can give the signed value of its `expires` as, each with the context
    /// the document names for it.
    fn expiry_in_other_members(expires: &Value) -> Vec<(&'static str, Value)> {
        let typed = json!({ "@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": expires });
        vec![
            ("https://w3id.org/security/v1", json!({ "expiration": expires })),
            ("https://w3id.org/security/v2", json!({ "expiration": expires })),
            ("https://w3id.org/security/v1", json!({ "sec:expiration": typed })),
            ("https://w3id.org/security/v1", json!({ "https://w3id.org/security#expiration": typed })),
            ("https://w3id.org/security/v1", json!({ "@nest": { "expires": expires } })),
            ("https://w3id.org/security/v1", json!({ "@nest": [{ "@nest": { "expiration": expires } }] })),
        ]
    }

    #[tokio::test]
    async fn verify_vp_refuses_an_expired_credential_proof_whatever_member_gives_its_expiry() {
        let f = fixture().await;
        let vc = vc_whose_proof_expires(&f.holder_did, Utc::now() - Duration::hours(1)).await;
        let mut accepted = Vec::new();

        for (context, member) in expiry_in_other_members(&vc["proof"]["expires"]) {
            let vc = with_expiry_as(&vc, context, &member);
            let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

            match verify(&f, &vp).await {
                Ok(_) => accepted.push(member),
                Err(refusal) => assert!(
                    refusal.contains("VC[0] proof has expired")
                        || refusal.contains("VC[0] is not in its issued shape: proof has the key"),
                    "{member}: {refusal}"
                ),
            }
        }

        assert!(accepted.is_empty(), "accepted although its proof expired: {accepted:#?}");
    }

    #[test]
    fn every_term_the_gateways_contexts_define_as_a_proofs_expiry_is_read() {
        let mut terms = std::collections::BTreeSet::new();
        super::super::context::for_each_carried_definition(&mut |term, definition| {
            let iri = definition
                .get("@id")
                .unwrap_or(definition);
            if iri == "sec:expiration" || iri == "https://w3id.org/security#expiration" {
                terms.insert(term.to_string());
            }
        });

        assert_eq!(
            terms,
            PROOF_EXPIRY_MEMBERS
                .map(String::from)
                .into()
        );
    }

    #[tokio::test]
    async fn verify_vp_accepts_a_credential_proof_that_has_not_expired_as_expires_or_expiration() {
        let f = fixture().await;
        let vc = vc_whose_proof_expires(&f.holder_did, Utc::now() + Duration::hours(1)).await;
        let as_expiration =
            with_expiry_as(&vc, "https://w3id.org/security/v1", &json!({ "expiration": vc["proof"]["expires"] }));

        for vc in [vc, as_expiration] {
            let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;
            verify(&f, &vp)
                .await
                .expect("the credential's proof has not expired");
        }
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_credential_whose_proof_is_created_in_the_future() {
        let (mut vp, _) = mint_vp().await;
        first_vc_mut(&mut vp)["proof"]["created"] = json!((Utc::now() + Duration::minutes(10)).to_rfc3339());

        let refusal = refusal_of(&vp).await;

        assert!(refusal.contains("VC[0] proof is created in the future"), "{refusal}");
    }

    #[test]
    fn credential_proof_dates_accept_a_long_lived_proof_created_within_clock_skew() {
        let proof = json!({
            "created": (Utc::now() + Duration::seconds(VP_CLOCK_SKEW_SECONDS - 10)).to_rfc3339(),
            "expires": (Utc::now() + Duration::days(365)).to_rfc3339(),
        });

        verify_vc_proof_dates(&proof, "VC[0]").expect("a credential proof may live long");
    }

    #[test]
    fn credential_proof_dates_accept_a_proof_without_dates() {
        verify_vc_proof_dates(&json!({ "type": "DataIntegrityProof" }), "VC[0]").expect("no dates to check");
    }

    #[test]
    fn credential_proof_dates_refuse_an_unreadable_date() {
        verify_vc_proof_dates(&json!({ "expires": "tomorrow" }), "VC[0]").expect_err("an unreadable expires");
    }

    #[test]
    fn presentation_size_accepts_the_limit_and_refuses_a_byte_more() {
        let padding = MAX_PRESENTATION_BYTES - r#"{"p":""}"#.len();
        let at_limit = json!({ "p": "x".repeat(padding) });
        let over_limit = json!({ "p": "x".repeat(padding + 1) });

        check_presentation_size(&at_limit).expect("at the limit");
        let refusal = check_presentation_size(&over_limit).expect_err("over the limit");

        assert!(format!("{refusal:#}").contains("larger than the 256 KiB the gateway verifies"), "{refusal:#}");
    }

    #[tokio::test]
    async fn verify_vp_refuses_a_presentation_over_the_size_limit_before_reading_it() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/padding"] = json!("x".repeat(MAX_PRESENTATION_BYTES));

        let refusal = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .map(|error| format!("{error:#}"))
            .expect("refused");

        assert!(refusal.contains("larger than the 256 KiB the gateway verifies"), "{refusal}");
    }

    #[test]
    fn document_limits_accept_a_presentation_at_every_limit() {
        let proof = json!({ "type": "DataIntegrityProof" });
        let credential = json!({
            "proof": vec![proof; MAX_CREDENTIAL_PROOFS],
            "credentialStatus": vec![json!({}); MAX_CREDENTIAL_STATUS_ENTRIES],
        });
        let credentials = vec![&credential; MAX_PRESENTATION_CREDENTIALS];

        check_document_limits(&credentials).expect("at every limit");
    }

    #[test]
    fn document_limits_count_a_single_status_entry_as_one() {
        let credential = json!({ "credentialStatus": { "type": "BitstringStatusListEntry" } });

        check_document_limits(&[&credential]).expect("one status entry");
    }

    /// `quads` with each blank node replaced by its label in `labels`, sorted: the canonical form,
    /// which does not depend on which of two interchangeable blank nodes got which label.
    fn canonical_form(
        quads: &[ssi::rdf::LexicalQuad],
        labels: &[(ssi::json_ld::rdf_types::BlankIdBuf, ssi::json_ld::rdf_types::BlankIdBuf)],
    ) -> Vec<String> {
        use ssi::rdf::urdna2015::BlankNodeComponentsMut;
        let labels: HashMap<_, _> = labels
            .iter()
            .cloned()
            .collect();
        let mut lines: Vec<String> = quads
            .iter()
            .map(|quad| {
                let mut quad = quad.clone();
                for blank_node in quad.blank_node_components_mut() {
                    *blank_node = labels[&*blank_node].clone();
                }
                format!("{quad:?}")
            })
            .collect();
        lines.sort();
        lines.dedup();
        lines
    }

    /// The copy of the algorithm the budget counts canonicalises a document as `ssi-rdf` does.
    #[tokio::test]
    async fn the_counted_canonicalisation_gives_the_canonical_form_ssi_gives() {
        let params = expansion_parameters().await;
        let same = Value::Array(
            (0..16)
                .map(|_| json!({ "https://vocab.example/delegatedBy": { "https://vocab.example/hash": "same" } }))
                .collect(),
        );
        for (label, shape) in [
            ("gateway presentation", None),
            ("look-alike delegations", Some(same)),
            ("4 linked blank nodes", Some(indistinguishable_blank_nodes(4))),
            ("repeated links", Some(graphs_relating_one_blank_node(4))),
            ("ring", Some(ring_of_graphs(3, 3))),
        ] {
            let (mut vp, _) = mint_vp().await;
            if let Some(shape) = shape {
                vp["https://vocab.example/nodes"] = shape;
            }
            let typed: AnyDataIntegrity<JsonPresentation<Value>> = serde_json::from_value(vp.clone()).unwrap();
            let mut unlimited = u64::MAX;
            let quads = graphs_ssi_canonicalises(&typed, &params, "VP", &mut unlimited)
                .await
                .unwrap()
                .claims;

            let ssi: Vec<_> = ssi::rdf::urdna2015::normalize(
                quads
                    .iter()
                    .map(|quad| quad.as_lexical_quad_ref()),
            )
            .into_substitution()
            .into_iter()
            .collect();

            let counted = super::super::canonicalisation_budget::canonical_labels(&quads);

            assert_eq!(canonical_form(&quads, &counted), canonical_form(&quads, &ssi), "{label}");
            for (counted, ssi) in super::super::canonicalisation_budget::n_degree_hashes(&quads) {
                assert_eq!(counted, ssi, "{label}");
            }
        }
    }

    #[tokio::test]
    async fn canonicalisation_bound_counts_a_statement_repeated_in_the_proof_once() {
        let (mut vp, _) = mint_vp().await;
        let nodes: Vec<Value> = (0..7)
            .map(|i| {
                json!({
                    "@id": format!("_:b{i}"),
                    "https://vocab.example/tag": vec!["same"; i + 1],
                    "https://vocab.example/link": (0..7)
                        .filter(|j| *j != i)
                        .map(|j| json!({ "@id": format!("_:b{j}") }))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        first_proof_mut(&mut vp)["https://vocab.example/nodes"] = Value::Array(nodes);

        let refusal = bound_refusal(&vp)
            .await
            .expect("a statement repeated in a proof tells no blank nodes apart");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_budget_is_shared_by_a_presentation_and_its_credentials() {
        let (vp, _) = mint_vp_over_credential_edited(|vc| {
            vc["credentialSubject"]["https://vocab.example/graphs"] = ring_of_graphs(3, 3);
        })
        .await;
        let credential = match &vp["verifiableCredential"] {
            Value::Array(credentials) => credentials[0].clone(),
            credential => credential.clone(),
        };
        assert_eq!(bound_refusal(&vp).await, None, "the presentation alone is within the budget");
        assert_eq!(bound_refusal(&credential).await, None, "the credential alone is within the budget");

        let refusal = local_verifier()
            .await
            .verify_vp(&vp)
            .await
            .err()
            .map(|error| format!("{error:#}"))
            .expect("the presentation and its credential together spend more than one budget");

        assert!(refusal.contains("VC[0]"), "{refusal}");
        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    /// Gives `vp` a proof of a suite signed with `jws`, under a context that makes `proofValue` an
    /// ordinary term, holding `nodes`. Such a suite canonicalises every property of its proof but
    /// `jws`.
    fn jws_proof_with_a_proof_value(
        vp: &mut Value,
        nodes: Value,
    ) {
        let key = JWK::generate_ed25519().unwrap();
        let did = ssi::dids::DIDJWK::generate(&key.to_public());
        vp["holder"] = json!(did.to_string());
        let mut contexts = match vp["@context"].clone() {
            Value::Array(contexts) => contexts,
            context => vec![context],
        };
        contexts.push(json!({
            "JsonWebSignature2020": "https://w3id.org/security#JsonWebSignature2020",
            "jws": "https://w3id.org/security#jws",
            "created": { "@id": "http://purl.org/dc/terms/created", "@type": "http://www.w3.org/2001/XMLSchema#dateTime" },
            "verificationMethod": { "@id": "https://w3id.org/security#verificationMethod", "@type": "@id" },
            "proofPurpose": { "@id": "https://w3id.org/security#proofPurpose", "@type": "@vocab" },
            "authentication": "https://w3id.org/security#authenticationMethod",
            "proofValue": "https://vocab.example/proofValue"
        }));
        vp["@context"] = Value::Array(contexts);
        vp["proof"] = json!({
            "type": "JsonWebSignature2020",
            "created": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "verificationMethod": format!("{did}#0"),
            "proofPurpose": "authentication",
            "jws": "eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..AAAA",
            "proofValue": nodes,
        });
    }

    #[tokio::test]
    async fn canonicalisation_bound_counts_a_proof_value_a_jws_proof_keeps() {
        let (mut vp, _) = mint_vp().await;
        jws_proof_with_a_proof_value(&mut vp, indistinguishable_blank_nodes(7));

        let refusal = bound_refusal(&vp)
            .await
            .expect("a suite signed with jws canonicalises the proofValue of its proof");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_charges_the_claims_once_for_each_proof() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/graphs"] = ring_of_graphs(3, 3);
        assert_eq!(bound_refusal(&vp).await, None, "one proof checks the claims once");
        let proof = first_proof_mut(&mut vp).clone();
        vp["proof"] = json!([proof.clone(), proof]);

        let refusal = bound_refusal(&vp)
            .await
            .expect("two proofs check the claims twice");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn canonicalisation_bound_counts_hashing_a_large_node_that_stands_alone() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/node"] = json!({ "https://vocab.example/text": "a".repeat(200_000) });
        assert_eq!(bound_refusal(&vp).await, None, "one proof hashes the node once");
        let proof = first_proof_mut(&mut vp).clone();
        vp["proof"] = json!([proof.clone(), proof.clone(), proof.clone(), proof]);

        let refusal = bound_refusal(&vp)
            .await
            .expect("four proofs hash 200 KB four times, more than the budget allows");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn verifies_json_data_that_holds_a_context_key() {
        let f = fixture().await;
        let signer = Arc::new(LocalVcSigner::new(f.issuer_config.clone()));
        let mut binding = sample_workload_binding();
        binding["caller"]["fields"]["claims"] = json!({ "@context": { "source": "https://idp.example.test" } });
        binding["intent"] = json!({ "@context": "https://intent.example.test", "action": "buy" });
        let vc = LocalVcIssuer::new(f.issuer_config.clone(), signer)
            .with_contexts(crate::identity::ssi::vc_issuer::CredentialContexts::Published)
            .issue(IssueVcPayload::AgentIdentity(AgentIdentity {
                did: Cow::Borrowed(&f.holder_did),
                identity_fields: Cow::Owned(HashMap::from([(
                    "profile".to_string(),
                    json!({ "@context": { "name": "https://schema.example.test/name" } }),
                )])),
                workload_binding: Some(binding),
                display_name: None,
            }))
            .await
            .expect("issuance succeeds");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        verify(&f, &vp)
            .await
            .expect("a context key inside JSON data is data, not a context");
    }

    #[test]
    fn a_context_under_a_json_term_counts_only_where_a_named_context_declares_the_term() {
        let inline = json!({ "@context": { "term": "https://vocab.example/term" } });
        let named = |context: &str, body: Value| {
            let mut document = json!({ "@context": ["https://www.w3.org/ns/credentials/v2", context] });
            document
                .as_object_mut()
                .unwrap()
                .extend(
                    body.as_object()
                        .unwrap()
                        .clone(),
                );
            document
        };
        let identity = crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL;
        let workload = crate::identity::ssi::context::CTX_WORKLOAD_ATTESTATION_URL;

        assert!(names_its_contexts_only(&named(identity, json!({ "identityFields": inline }))));
        assert!(names_its_contexts_only(&named(
            workload,
            json!({ "workloadBinding": { "caller": { "fields": inline } } })
        )));
        assert!(
            !names_its_contexts_only(&named(workload, json!({ "identityFields": inline }))),
            "no named context makes it data"
        );
        assert!(
            !names_its_contexts_only(&named(workload, json!({ "fields": inline }))),
            "fields is data only inside a caller"
        );
        assert!(
            !names_its_contexts_only(&named(identity, json!({ "ai:identityFields": inline }))),
            "only the term itself is data"
        );
    }

    #[test]
    fn a_context_under_a_term_another_named_context_does_not_declare_a_json_literal_counts() {
        let inline = json!({ "@context": { "term": "https://vocab.example/term" } });
        let v2 = "https://www.w3.org/ns/credentials/v2";
        let delegation_v1 = crate::identity::ssi::context::CTX_DELEGATION_V1_URL;
        let delegation = crate::identity::ssi::context::CTX_AGENT_DELEGATION_URL;

        assert!(
            !names_its_contexts_only(&json!({
                "@context": [v2, delegation_v1, delegation],
                "credentialSubject": { "delegatedBy": inline },
            })),
            "a later context in the same list redefines the term"
        );
        assert!(
            !names_its_contexts_only(&json!({
                "@context": [v2, delegation_v1],
                "credentialSubject": { "@context": delegation, "resource": inline },
            })),
            "a context named on a nested node redefines the term"
        );
    }

    #[test]
    fn a_context_under_a_json_term_counts_below_a_context_the_gateway_does_not_carry() {
        let inline = json!({ "@context": { "term": "https://vocab.example/term" } });
        let identity = crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL;

        assert!(!names_its_contexts_only(&json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", identity, "https://w3id.org/security/data-integrity/v2"],
            "identityFields": inline,
        })));
        assert!(!names_its_contexts_only(&json!({
            "@context": ["https://w3id.org/security/data-integrity/v2"],
            "credentialSubject": { "@context": identity, "identityFields": inline },
        })));
    }

    #[test]
    fn receivers_are_not_read_from_more_proofs_than_a_presentation_may_carry() {
        let proof = json!({ "domain": "https://gateway.example" });
        let naming = |proofs: usize| presentation_domains(&json!({ "proof": vec![proof.clone(); proofs] }));

        assert_eq!(naming(4).unwrap(), ["https://gateway.example"]);
        let refusal = naming(5).expect_err("a fifth proof is not read");
        assert!(refusal.is::<crate::identity::ssi::vp_replay::TooManyProofs>(), "{refusal:#}");
    }

    #[test]
    fn receivers_are_not_read_from_a_presentation_larger_than_the_gateway_verifies() {
        let domains = vec!["https://gateway.example"; MAX_PRESENTATION_BYTES / 20];

        let refusal = presentation_domains(&json!({ "proof": { "domain": domains } })).expect_err("too large");

        assert!(
            refusal
                .to_string()
                .contains("VP is larger than"),
            "{refusal:#}"
        );
    }

    #[tokio::test]
    async fn refuses_a_presentation_whose_signature_is_too_long_to_decode() {
        let f = fixture().await;
        for (member, prefix) in [("proofValue", "z"), ("jws", "")] {
            let (mut vp, _) = mint_vp().await;
            let proof = first_proof_mut(&mut vp)
                .as_object_mut()
                .expect("a proof");
            proof.remove("proofValue");
            proof.insert(member.to_string(), json!(format!("{prefix}{}", "2".repeat(8 * 1024 + 1))));

            let Err(refusal) = verify(&f, &vp).await else {
                panic!("a {member} no accepted format has is refused");
            };

            assert!(refusal.contains("VP proof holds a text longer than the 8192 bytes"), "{member}: {refusal}");
        }
    }

    #[tokio::test]
    async fn refuses_a_credential_whose_signature_is_too_long_to_decode() {
        let f = fixture().await;
        let mut credential = issue_vc(&f, &f.holder_did).await;
        first_proof_mut(&mut credential)["proofValue"] = json!(format!("z{}", "2".repeat(8 * 1024)));
        let vp = present(&f.holder_key, &f.holder_did, vec![credential]).await;

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a credential with such a signature is refused");
        };

        assert!(refusal.contains("VC[0] proof holds a text longer than the 8192 bytes"), "{refusal}");
    }

    /// `levels` of `wrapper` around a number.
    fn nested_in(
        wrapper: &str,
        levels: usize,
    ) -> Value {
        (0..levels).fold(json!(0), |inner, _| json!({ wrapper: inner }))
    }

    #[test]
    fn a_document_nested_deeper_than_the_gateway_expands_is_refused() {
        for wrapper in ["@set", "@list", "https://vocab.example/p"] {
            assert_eq!(unexpandable(&nested_in(wrapper, 16), &mut { EXPANSION_ALLOWANCE }), None, "{wrapper}");
            assert_eq!(
                unexpandable(&nested_in(wrapper, 17), &mut { EXPANSION_ALLOWANCE }),
                Some(Unexpandable::TooDeep),
                "{wrapper}"
            );
        }
        let arrays = (0..17).fold(json!(0), |inner, _| json!([inner]));
        assert_eq!(unexpandable(&arrays, &mut { EXPANSION_ALLOWANCE }), Some(Unexpandable::TooDeep));
    }

    #[test]
    fn a_document_of_more_values_than_the_gateway_expands_is_refused() {
        let allowance = ExpansionAllowance {
            values: 10,
            ..EXPANSION_ALLOWANCE
        };
        // The document, the property's list and its entries each count.
        for value in [json!({}), json!([]), json!(0), json!("a"), Value::Null] {
            let document = |entries: usize| json!({ "https://vocab.example/p": vec![value.clone(); entries] });
            assert_eq!(unexpandable(&document(8), &mut { allowance }), None, "{value}");
            assert_eq!(unexpandable(&document(9), &mut { allowance }), Some(Unexpandable::TooManyValues), "{value}");
        }
    }

    #[test]
    fn values_inside_json_literal_data_are_not_counted() {
        let credential = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL],
            "credentialSubject": { "identityFields": { "roles": vec!["admin"; 10_000] } },
        });

        assert_eq!(unexpandable(&credential, &mut { EXPANSION_ALLOWANCE }), None);
    }

    #[test]
    fn nesting_inside_json_literal_data_is_not_counted() {
        let credential = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL],
            "credentialSubject": { "identityFields": nested_in("claim", 60) },
        });

        assert_eq!(unexpandable(&credential, &mut { EXPANSION_ALLOWANCE }), None);
    }

    #[tokio::test]
    async fn a_credential_with_a_status_list_2021_entry_is_within_the_bound() {
        let f = fixture().await;
        let mut credential = issue_vc(&f, &f.holder_did).await;
        credential["@context"]
            .as_array_mut()
            .expect("a list of contexts")
            .push(json!("https://w3id.org/vc/status-list/2021/v1"));
        credential["credentialStatus"] = json!({
            "id": "https://issuer.example/status/1#7",
            "type": "StatusList2021Entry",
            "statusPurpose": "revocation",
            "statusListIndex": "7",
            "statusListCredential": "https://issuer.example/status/1",
        });

        assert_eq!(unexpandable(&credential, &mut { EXPANSION_ALLOWANCE }), None);
        assert_eq!(bound_refusal(&credential).await, None);
    }

    /// `document` with its first proof made an EIP-712 one that declares a member type of `depth`
    /// nested arrays.
    fn with_nested_eip712_type(
        mut document: Value,
        depth: usize,
    ) -> Value {
        let proof = first_proof_mut(&mut document)
            .as_object_mut()
            .expect("a proof");
        proof.remove("cryptosuite");
        proof.insert("type".to_string(), json!("EthereumEip712Signature2021"));
        proof.insert("proofValue".to_string(), json!(format!("0x{}", "11".repeat(65))));
        proof.insert(
            "eip712".to_string(),
            json!({
                "types": {
                    "EIP712Domain": [{ "name": "name", "type": "string" }],
                    "Document": [{ "name": "m", "type": format!("bool{}", "[]".repeat(depth)) }],
                },
                "primaryType": "Document",
                "domain": { "name": "EthereumEip712Signature2021" },
            }),
        );
        document
    }

    #[tokio::test]
    async fn refuses_a_presentation_proof_in_an_unmeasured_format_before_parsing_it() {
        let f = fixture().await;
        let (vp, _) = mint_vp().await;

        let Err(refusal) = verify(&f, &with_nested_eip712_type(vp, 4_000)).await else {
            panic!("an EIP-712 proof is refused");
        };

        assert!(refusal.contains("VP has a proof in a format the gateway does not verify"), "{refusal}");
    }

    #[tokio::test]
    async fn refuses_a_credential_proof_in_an_unmeasured_format_before_parsing_it() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        let credential = with_nested_eip712_type(issue_vc(&f, &f.holder_did).await, 4_000);
        vp["verifiableCredential"] = json!([credential]);
        first_proof_mut(&mut vp)["cryptosuite"] = json!("eddsa-jcs-2022");

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a credential with an EIP-712 proof is refused");
        };

        assert!(refusal.contains("VC[0] has a proof in a format the gateway does not verify"), "{refusal}");
    }

    /// Each format `ssi` verifies by canonicalising RDF statements, which the work budget measures,
    /// is left to `ssi`; every other one is refused, wherever it stands among the proofs.
    #[test]
    fn only_proof_formats_the_budget_measures_are_left_to_ssi() {
        let named = |kind: &str| json!({ "type": kind });
        let data_integrity = |suite: &str| json!({ "type": "DataIntegrityProof", "cryptosuite": suite });
        let left_to_ssi = |proofs: Value| ensure_measured_proof_formats(&json!({ "proof": proofs }), "VC").is_ok();
        let measured = [
            data_integrity("eddsa-rdfc-2022"),
            data_integrity("eddsa-2022"),
            data_integrity("ecdsa-rdfc-2019"),
            named("Ed25519Signature2018"),
            named("Ed25519Signature2020"),
            named("EcdsaSecp256k1Signature2019"),
            named("EcdsaSecp256r1Signature2019"),
            named("JsonWebSignature2020"),
            named("RsaSignature2018"),
        ];
        let unmeasured = [
            named("EthereumEip712Signature2021"),
            data_integrity("ecdsa-sd-2023"),
            data_integrity("unheard-of-2030"),
            named("DataIntegrityProof"),
            named("UnheardOfSignature"),
            json!({ "type": ["Ed25519Signature2020"] }),
            json!({}),
        ];

        for proof in &measured {
            assert!(left_to_ssi(proof.clone()), "{proof}");
        }
        for proof in &unmeasured {
            assert!(!left_to_ssi(proof.clone()), "{proof}");
            assert!(!left_to_ssi(json!([measured[0], proof])), "{proof} after an accepted proof");
        }
    }

    #[tokio::test]
    async fn refuses_a_context_the_document_defines() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["@context"]
            .as_array_mut()
            .expect("a list of contexts")
            .push(json!({ "term": "https://vocab.example/term" }));

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a context the document defines itself is refused");
        };

        assert!(refusal.contains("defines a JSON-LD context of its own"), "{refusal}");
    }

    #[tokio::test]
    async fn refuses_a_context_the_gateway_does_not_carry() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/node"] = json!({ "@context": "https://w3id.org/traceability/v1" });

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a context the gateway does not carry is refused");
        };

        assert!(refusal.contains("VP names a JSON-LD context the gateway does not carry"), "{refusal}");
    }

    #[tokio::test]
    async fn refuses_a_document_naming_more_contexts_than_the_gateway_expands() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/nodes"] =
            json!(vec![json!({ "@context": "https://www.w3.org/ns/credentials/v2" }); MAX_NAMED_CONTEXTS]);

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a document naming too many contexts is refused");
        };

        assert!(refusal.contains("VP takes the presentation over the 128 JSON-LD contexts"), "{refusal}");
    }

    #[tokio::test]
    async fn a_presentation_naming_a_standard_context_is_within_the_bound() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/node"] = json!({ "@context": "https://w3id.org/security/suites/ed25519-2020/v1" });

        assert_eq!(bound_refusal(&vp).await, None);
    }

    #[tokio::test]
    async fn refuses_a_context_a_node_inside_the_document_defines() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/node"] = json!({
            "@context": { "term": "https://vocab.example/term" },
            "term": "a"
        });

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a context a nested node defines is refused");
        };

        assert!(refusal.contains("defines a JSON-LD context of its own"), "{refusal}");
    }

    /// A delegation credential the gateway issues for `provider` with `scopes`, unsigned.
    async fn delegation_credential(
        provider: &str,
        scopes: &[&str],
    ) -> Value {
        let mut issuing = crate::delegation_vault::test_support::provider(provider, None);
        issuing.provider_id = provider.to_string();
        crate::delegation_vault::oauth::build_delegation_vc(
            "did:example:gateway",
            "did:example:alpha",
            "sha256:alpha",
            &issuing,
            &scopes
                .iter()
                .map(|scope| scope.to_string())
                .collect::<Vec<_>>(),
            Some(Utc::now() + Duration::hours(1)),
            None,
        )
        .await
        .expect("delegation credential")
    }

    #[tokio::test]
    async fn canonicalisation_budget_allows_sixteen_delegation_credentials_for_different_providers() {
        let (mut vp, _) = mint_vp().await;
        let mut credentials = Vec::new();
        for i in 0..16 {
            credentials.push(delegation_credential(&format!("cp-{i}"), &["repo", "read"]).await);
        }
        vp["verifiableCredential"] = Value::Array(credentials);

        assert_eq!(bound_refusal(&vp).await, None);
    }

    #[tokio::test]
    async fn canonicalisation_budget_is_spent_by_two_delegation_credentials_with_the_same_three_scopes() {
        let (mut vp, _) = mint_vp().await;
        let credential = delegation_credential("cp-alpha", &["repo", "read", "write"]).await;
        vp["verifiableCredential"] = json!([credential.clone(), credential]);

        let refusal = bound_refusal(&vp)
            .await
            .expect("their shared resource object has too many orderings to try");

        assert!(refusal.contains("more work to canonicalise than the gateway allows"), "{refusal}");
    }

    /// A node with a long IRI related to `count` numbers: few bytes of JSON, `count` statements that
    /// each repeat the IRI.
    fn long_iri_related_to_numbers(
        iri_bytes: usize,
        count: usize,
    ) -> Value {
        json!({
            "@id": format!("https://vocab.example/{}", "a".repeat(iri_bytes)),
            "https://vocab.example/related": vec![0; count],
        })
    }

    #[tokio::test]
    async fn refuses_a_presentation_whose_statements_repeat_a_long_iri_before_building_them() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/big"] = long_iri_related_to_numbers(65_536, 1_500);

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("98 MB of statements are refused");
        };

        assert!(refusal.contains("VP would make more RDF statements than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn refuses_a_proof_whose_statements_repeat_a_long_iri_before_building_them() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        first_proof_mut(&mut vp)["https://vocab.example/big"] = long_iri_related_to_numbers(8_000, 500);

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("4 MB of proof statements are refused");
        };

        assert!(refusal.contains("VP proof 0 would make more RDF statements than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn refuses_a_presentation_with_a_list_too_long_to_read_without_building_it() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/big"] = json!({ "@list": vec![0; 1_500] });

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a list nests one level per entry");
        };

        assert!(refusal.contains("VP nests its RDF statements deeper than the gateway allows"), "{refusal}");
    }

    #[tokio::test]
    async fn a_presentation_with_a_short_list_is_within_the_bound() {
        let (mut vp, _) = mint_vp().await;
        vp["https://vocab.example/list"] = json!({ "@list": (0..20).collect::<Vec<_>>() });

        assert_eq!(bound_refusal(&vp).await, None);
    }

    #[tokio::test]
    async fn refuses_a_presentation_with_a_key_too_long_to_expand() {
        let f = fixture().await;
        let (mut vp, _) = mint_vp().await;
        vp[format!("https://vocab.example/{}", "k".repeat(MAX_EXPANDED_KEY_BYTES))] = json!(0);

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a key longer than the gateway expands is refused");
        };

        assert!(refusal.contains("VP has a key longer than the 1024 bytes the gateway expands"), "{refusal}");
    }

    #[test]
    fn a_long_key_inside_json_literal_data_is_not_expanded() {
        let mut fields = serde_json::Map::new();
        fields.insert("k".repeat(MAX_EXPANDED_KEY_BYTES + 1), json!(0));
        let credential = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL],
            "credentialSubject": { "identityFields": fields },
        });

        assert_eq!(unexpandable(&credential, &mut { EXPANSION_ALLOWANCE }), None);
    }

    #[tokio::test]
    async fn canonicalisation_bound_passes_a_presentation_the_gateway_signs() {
        let (vp, _) = mint_vp().await;

        assert_eq!(bound_refusal(&vp).await, None, "a gateway presentation takes almost no work to canonicalise");
    }

    // ─── `eddsa-jcs-2022` (the suite the Verifiable Trust Agent produces) ───
    //
    // `ssi` implements no JCS cryptosuite, so these credentials are signed with
    // `affinidi-data-integrity` — the same crate the VTA signs with — and must
    // be verified through the dispatch in `check_bindings_and_jcs_proofs`.

    /// Sign `credential` with an `eddsa-jcs-2022` proof as `did:key` holder of
    /// `key`, the way the VTA's context-scoped issue task does.
    async fn sign_jcs(
        mut credential: Value,
        key: &ed25519_dalek::SigningKey,
        issuer_did: &str,
        verification_method: &str,
        proof_purpose: &str,
    ) -> Value {
        credential
            .as_object_mut()
            .expect("credential is an object")
            .insert("issuer".into(), json!(issuer_did));

        let proof = sign_jcs_proof(&credential, key, verification_method, proof_purpose).await;
        credential
            .as_object_mut()
            .unwrap()
            .insert("proof".into(), proof);
        credential
    }

    /// An `eddsa-jcs-2022` proof over `document` exactly as it stands.
    async fn sign_jcs_proof(
        document: &Value,
        key: &ed25519_dalek::SigningKey,
        verification_method: &str,
        proof_purpose: &str,
    ) -> Value {
        use affinidi_data_integrity::crypto_suites::CryptoSuite;
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_secrets_resolver::secrets::Secret;

        let mut private = vec![0x80, 0x26];
        private.extend_from_slice(&key.to_bytes());
        let mut secret = Secret::from_multibase(&multibase::encode(multibase::Base::Base58Btc, &private), None)
            .expect("secret from multibase");
        secret.id = verification_method.to_string();

        let proof = DataIntegrityProof::sign(
            document,
            &secret,
            SignOptions::new()
                .with_proof_purpose(proof_purpose)
                .with_cryptosuite(CryptoSuite::EddsaJcs2022),
        )
        .await
        .expect("JCS signing should succeed");
        serde_json::to_value(&proof).expect("proof serialises")
    }

    /// A `did:key` identity: the signing key, the DID, and its verification
    /// method — which for `did:key` is `<did>#<multibase>`.
    fn did_key_identity() -> (ed25519_dalek::SigningKey, String, String) {
        // Seeded from UUIDs rather than an RNG: two `rand` majors are in the
        // tree and `ed25519-dalek` accepts only one of them. Test keys need to
        // differ between calls, not to be cryptographically sourced.
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(key.verifying_key().as_bytes());
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        let did = format!("did:key:{multibase}");
        let vm = format!("{did}#{multibase}");
        (key, did, vm)
    }

    fn unsigned_agent_vc(
        subject_did: &str,
        issuer_did: &str,
    ) -> Value {
        json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL,
            ],
            "type": ["VerifiableCredential", "AgentIdentityCredential"],
            "issuer": issuer_did,
            "validFrom": chrono::Utc::now().to_rfc3339(),
            "validUntil": (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
            "credentialSubject": { "id": subject_did, "identityFields": { "region": "eu" } },
            "id": "urn:uuid:1c5d0000-0000-4000-8000-00000000f00d",
        })
    }

    /// The shape trust agent signing produces: a VTA-signed `eddsa-jcs-2022` credential
    /// inside a gateway-signed `eddsa-rdfc-2022` presentation. Both suites must
    /// verify in one pass.
    #[tokio::test]
    async fn verifies_a_jcs_credential_inside_an_rdfc_presentation() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();

        let vc = sign_jcs(
            unsigned_agent_vc(&f.holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("a JCS credential in an RDFC presentation must verify");

        assert_eq!(result.credentials.len(), 1);
        assert_eq!(result.credentials[0].issuer_did, issuer_did);
        assert_eq!(result.credentials[0].subject_did, f.holder_did);
        assert_eq!(result.credentials[0].identity_fields["region"], json!("eu"));
    }

    /// A credential carrying an `mldsa87-jcs-2024` proof by its issuer's
    /// ML-DSA-87 key, as a trust agent context signs one through
    /// `keys/sign-document/0.3`.
    async fn ml_dsa_87_credential(
        subject_did: &str,
        key: &crate::vta::control_key::ControlKey,
        signer: &crate::vta::control_key::ControlKey,
    ) -> Value {
        let did = format!("did:key:{}", key.public_key_multibase());
        let mut credential = unsigned_agent_vc(subject_did, &did);
        let config = json!({
            "@context": credential["@context"],
            "type": "DataIntegrityProof",
            "cryptosuite": "mldsa87-jcs-2024",
            "created": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "verificationMethod": format!("{did}#{}", key.public_key_multibase()),
            "proofPurpose": "assertionMethod",
        });
        credential["proof"] = crate::identity::ssi::di_jcs::ml_dsa_87_jcs_proof(&credential, config, signer).await;
        credential
    }

    #[tokio::test]
    async fn verifies_an_ml_dsa_87_credential_inside_an_rdfc_presentation() {
        let f = fixture().await;
        let issuer = crate::vta::control_key::ControlKey::ml_dsa_87_from_seeds([31u8; 32], [32u8; 32]);
        let vc = ml_dsa_87_credential(&f.holder_did, &issuer, &issuer).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let result = verify(&f, &vp)
            .await
            .expect("an ML-DSA-87 credential in an RDFC presentation must verify");

        assert_eq!(result.credentials.len(), 1);
        assert_eq!(result.credentials[0].issuer_did, format!("did:key:{}", issuer.public_key_multibase()));
        assert_eq!(result.credentials[0].identity_fields["region"], json!("eu"));
    }

    #[tokio::test]
    async fn rejects_an_ml_dsa_87_credential_with_a_forged_proof() {
        let f = fixture().await;
        let issuer = crate::vta::control_key::ControlKey::ml_dsa_87_from_seeds([31u8; 32], [32u8; 32]);
        let forger = crate::vta::control_key::ControlKey::ml_dsa_87_from_seeds([33u8; 32], [34u8; 32]);
        let vc = ml_dsa_87_credential(&f.holder_did, &issuer, &forger).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let Err(err) = verify(&f, &vp).await else {
            panic!("a proof the issuer's key did not make must be refused");
        };
        assert!(err.contains("mldsa87-jcs-2024 proof verification failed"), "{err}");
    }

    /// A JCS credential proof must declare `assertionMethod`, as a credential proof of any other
    /// suite must, even when its key is listed under the purpose it declares.
    #[tokio::test]
    async fn rejects_a_jcs_credential_whose_proof_declares_authentication() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let vc = sign_jcs(
            unsigned_agent_vc(&f.holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "authentication",
        )
        .await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a credential proof for authentication must be refused");

        assert!(
            err.contains("declares purpose authentication instead of assertionMethod"),
            "refused for the wrong reason: {err}"
        );
    }

    /// A JCS presentation proof may declare `assertionMethod` as well as `authentication`.
    #[tokio::test]
    async fn verifies_a_jcs_presentation_whose_proof_declares_assertion_method() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-00000000000a",
        });
        let vp = sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "assertionMethod").await;

        let result = verify(&f, &vp)
            .await
            .expect("assertionMethod is allowed on a presentation");

        assert_eq!(result.holder_did, holder_did);
    }

    /// The custom `AgentIdentityCredential` context is exactly what
    /// `affinidi-data-integrity`'s RDFC path cannot expand. JCS does no
    /// expansion, so it must verify regardless — this pins that.
    #[tokio::test]
    async fn a_jcs_credential_verifies_despite_the_custom_jsonld_context() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let vc = unsigned_agent_vc(&f.holder_did, &issuer_did);
        assert_eq!(
            vc["@context"][1],
            json!(crate::identity::ssi::context::CTX_AGENT_IDENTITY_URL),
            "this test is meaningless unless the custom context is present"
        );

        let vc = sign_jcs(vc, &issuer_key, &issuer_did, &issuer_vm, "assertionMethod").await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        verify(&f, &vp)
            .await
            .expect("JCS needs no JSON-LD expansion, so the custom context is irrelevant");
    }

    #[tokio::test]
    async fn refuses_a_credential_too_costly_to_canonicalise_before_checking_a_jcs_holder_proof() {
        let f = fixture().await;
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let (signed, _) = mint_vp().await;
        let mut credential = match &signed["verifiableCredential"] {
            Value::Array(credentials) => credentials[0].clone(),
            credential => credential.clone(),
        };
        credential["https://vocab.example/nodes"] = indistinguishable_blank_nodes(8);
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [credential],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000003",
        });
        let mut vp = sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await;
        vp["proof"]["proofValue"] = json!("z1111111111111111111111111111111111111111111111111111111111111111");

        let Err(refusal) = verify(&f, &vp).await else {
            panic!("a credential too costly to canonicalise is refused");
        };

        assert!(refusal.contains("VC[0] would take more work to canonicalise than the gateway allows"), "{refusal}");
    }

    /// The gateway's own invariant — a proof key must belong to the issuer —
    /// is enforced for JCS exactly as it is for RDFC. This is the check that
    /// must never differ between the two paths.
    #[tokio::test]
    async fn rejects_a_jcs_credential_whose_proof_key_is_not_the_issuer() {
        let f = fixture().await;
        let (attacker_key, _attacker_did, attacker_vm) = did_key_identity();
        let (_, claimed_issuer, _) = did_key_identity();

        // Signed by the attacker's key, but claiming someone else as issuer.
        let vc = sign_jcs(
            unsigned_agent_vc(&f.holder_did, &claimed_issuer),
            &attacker_key,
            &claimed_issuer,
            &attacker_vm,
            "assertionMethod",
        )
        .await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a JCS proof key that is not the issuer's must be rejected");
        assert!(err.contains("does not belong to issuer"), "{err}");
    }

    /// A tampered JCS credential must fail the signature check, not slip
    /// through because the binding check passed.
    #[tokio::test]
    async fn rejects_a_jcs_credential_mutated_after_issuance() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let mut vc = sign_jcs(
            unsigned_agent_vc(&f.holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;

        vc["credentialSubject"]["identityFields"]["region"] = json!("us");
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a mutated JCS credential must fail verification");
        assert!(err.contains("verification failed") || err.contains("InvalidSignature"), "{err}");
    }

    #[tokio::test]
    async fn a_jcs_presentation_whose_credentials_leave_no_room_to_pass_them_on_still_verifies() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let mut unsigned_vc = unsigned_agent_vc(&holder_did, &issuer_did);
        unsigned_vc["credentialSubject"]["identityFields"]["notes"] = json!("x".repeat(225 * 1024));
        let vc = sign_jcs(unsigned_vc, &issuer_key, &issuer_did, &issuer_vm, "assertionMethod").await;
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000003",
        });
        let vp = sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await;

        verify(&f, &vp)
            .await
            .expect("a presentation within 256 KiB verifies");
        let refusal = check_credentials_to_pass_on(std::slice::from_ref(&vp["verifiableCredential"][0]))
            .expect_err("the gateway's own credential would not fit beside it");

        assert!(
            refusal
                .to_string()
                .contains("224 KiB"),
            "{refusal}"
        );
    }

    /// A JCS presentation over one JCS credential whose subject carries `nodes`, both self-signed.
    async fn jcs_binding_over_subject_value(
        property: &str,
        nodes: Value,
    ) -> Value {
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let mut unsigned_vc = unsigned_agent_vc(&holder_did, &issuer_did);
        unsigned_vc["credentialSubject"][property] = nodes;
        let vc = sign_jcs(unsigned_vc, &issuer_key, &issuer_did, &issuer_vm, "assertionMethod").await;
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000004",
        });
        sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await
    }

    #[tokio::test]
    async fn a_jcs_credential_too_costly_to_canonicalise_where_the_gateway_signs_it_is_not_passed_on() {
        let f = fixture().await;
        let vp = jcs_binding_over_subject_value("https://vocab.example/nodes", indistinguishable_blank_nodes(6)).await;
        let verified = verify(&f, &vp)
            .await
            .expect("a JCS presentation is not canonicalised to verify it");
        check_credentials_to_pass_on(&verified.raw_credentials).expect("few and small enough to pass on");

        let refusal = check_credentials_to_pass_on_are_bounded(&verified.raw_credentials)
            .await
            .expect_err("the gateway would canonicalise it when it signs");

        assert!(
            refusal
                .to_string()
                .contains("would take more work to canonicalise than the gateway allows"),
            "{refusal}"
        );
    }

    #[tokio::test]
    async fn a_jcs_credential_that_defines_a_context_of_its_own_is_not_passed_on() {
        let f = fixture().await;
        let vp = jcs_binding_over_subject_value(
            "extra",
            json!({ "@context": { "term": "https://vocab.example/term" }, "term": "a" }),
        )
        .await;
        let verified = verify(&f, &vp)
            .await
            .expect("a JCS presentation is not expanded to verify it");

        let refusal = check_credentials_to_pass_on_are_bounded(&verified.raw_credentials)
            .await
            .expect_err("the gateway would expand it when it signs");

        assert!(
            refusal
                .to_string()
                .contains("defines a JSON-LD context of its own"),
            "{refusal}"
        );
    }

    fn number_with_an_exponent() -> Value {
        serde_json::from_str("1e3").unwrap()
    }

    #[tokio::test]
    async fn a_presentation_a_library_panics_on_is_refused() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 5] = [
            ("a number with an exponent in the credential", |vp| {
                first_vc_mut(vp)["credentialSubject"]["identityFields"] = json!({ "n": number_with_an_exponent() });
            }),
            ("one in the presentation", |vp| vp["https://vocab.example/n"] = number_with_an_exponent()),
            ("one in the proof", |vp| first_proof_mut(vp)["https://vocab.example/n"] = number_with_an_exponent()),
            ("a did:peer without a key", |vp| {
                vp["holder"] = json!("did:peer:2");
                first_proof_mut(vp)["verificationMethod"] = json!("did:peer:2#key-1");
            }),
            ("a did:tz that is not UTF-8", |vp| {
                let did = "did:tz:%ff:tz1VSUr8wwNhLAzempoch5d6hLRiTh8Cjcjb";
                vp["holder"] = json!(did);
                first_proof_mut(vp)["verificationMethod"] = json!(format!("{did}#blockchainAccountId"));
            }),
        ];
        let f = fixture().await;
        for (what, change) in changes {
            let (mut vp, _) = mint_vp().await;
            change(&mut vp);

            let Err(refusal) = verify(&f, &vp).await else {
                panic!("{what} is refused");
            };

            assert!(refusal.contains("cannot be read by the libraries that verify it"), "{what}: {refusal}");
        }
    }

    #[tokio::test]
    async fn a_jcs_credential_whose_signing_would_panic_is_not_passed_on() {
        let f = fixture().await;
        let vp = jcs_binding_over_subject_value("https://vocab.example/n", number_with_an_exponent()).await;
        let verified = verify(&f, &vp)
            .await
            .expect("a JCS presentation is verified without the library that panics");

        let refusal = check_credentials_to_pass_on_are_bounded(&verified.raw_credentials)
            .await
            .expect_err("signing it would panic");

        assert!(
            refusal
                .to_string()
                .contains("cannot be signed with these credentials"),
            "{refusal}"
        );
    }

    #[tokio::test]
    async fn a_proof_key_named_with_a_query_is_refused() {
        let f = fixture().await;
        for query in ["versionId=1", "service=a&service=b"] {
            for of_presentation in [true, false] {
                let (mut vp, _) = mint_vp().await;
                let proof = if of_presentation {
                    first_proof_mut(&mut vp)
                } else {
                    first_proof_mut(first_vc_mut(&mut vp))
                };
                let key = proof["verificationMethod"]
                    .as_str()
                    .unwrap()
                    .replacen('#', &format!("?{query}#"), 1);
                proof["verificationMethod"] = json!(key);
                let document = if of_presentation {
                    vp.clone()
                } else {
                    first_vc_mut(&mut vp).clone()
                };

                let refusal = check_bindings_and_jcs_proofs(
                    &document,
                    key.split('?').next().unwrap(),
                    "signer",
                    VC_PROOF_PURPOSES,
                    "document",
                    &f.verifier.did_cache,
                )
                .await
                .expect_err("a query is refused");

                assert!(format!("{refusal:#}").contains("names its key with a query"), "{refusal:#}");
            }
        }
    }

    /// A JCS presentation over `count` self-issued credentials in `eddsa-rdfc-2022`, each edited by
    /// `edit` after it was signed.
    async fn jcs_presentation_of_rdfc_credentials(
        count: usize,
        edit: impl Fn(&mut Value),
    ) -> Value {
        let f = fixture().await;
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let mut credentials = Vec::with_capacity(count);
        for _ in 0..count {
            let mut credential = issue_vc(&f, &holder_did).await;
            edit(&mut credential);
            credentials.push(credential);
        }
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": credentials,
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000005",
        });
        sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await
    }

    #[tokio::test]
    async fn the_credentials_of_a_jcs_presentation_share_one_expansion_allowance() {
        let f = fixture().await;
        let values = |credential: &mut Value| {
            credential["https://vocab.example/p"] = json!(vec![Value::Null; MAX_EXPANDED_VALUES / 3]);
        };
        let contexts = |credential: &mut Value| {
            credential["https://vocab.example/p"] =
                json!(vec![json!({ "@context": "https://www.w3.org/ns/credentials/v2" }); MAX_NAMED_CONTEXTS / 3]);
        };
        let alone = verify(&f, &jcs_presentation_of_rdfc_credentials(1, values).await)
            .await
            .err()
            .expect("a credential with a key of its own is not in its issued shape");
        assert!(alone.contains("is not in its issued shape"), "{alone}");

        for (presentation, expected) in [
            (
                jcs_presentation_of_rdfc_credentials(4, values).await,
                "VC[2] takes the presentation over the 2048 values",
            ),
            (
                jcs_presentation_of_rdfc_credentials(4, contexts).await,
                "VC[2] takes the presentation over the 128 JSON-LD contexts",
            ),
        ] {
            let refusal = verify(&f, &presentation)
                .await
                .err()
                .expect("the credentials together hold too much");
            assert!(refusal.contains(expected), "{refusal}");
        }
    }

    #[tokio::test]
    async fn a_jcs_presentation_of_16_rdfc_credentials_is_accepted() {
        let f = fixture().await;
        let presentation = jcs_presentation_of_rdfc_credentials(MAX_PRESENTATION_CREDENTIALS, |_| {}).await;

        let verified = verify(&f, &presentation)
            .await
            .expect("16 real credentials fit one allowance");

        assert_eq!(verified.credentials.len(), MAX_PRESENTATION_CREDENTIALS);
    }

    /// `credential` with an `eddsa-rdfc-2022` proof of its own that is never checked.
    fn with_unchecked_proof(mut credential: Value) -> Value {
        credential["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "created": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "verificationMethod": "did:example:gateway#key-1",
            "proofPurpose": "assertionMethod",
            "proofValue": format!("z{}", uuid::Uuid::new_v4().simple()),
        });
        credential
    }

    /// `count` credentials whose proofs name their credential's two contexts again, as a trust agent
    /// signs them in `mldsa87-jcs-2024`.
    async fn credentials_with_contexts_in_their_proofs(count: usize) -> Vec<Value> {
        let mut credentials = Vec::with_capacity(count);
        for i in 0..count {
            let mut credential =
                with_unchecked_proof(delegation_credential(&format!("cp-{i}"), &["repo", "read"]).await);
            credential["proof"]["cryptosuite"] = json!("mldsa87-jcs-2024");
            credential["proof"]["@context"] = credential["@context"].clone();
            assert_eq!(
                credential["proof"]["@context"]
                    .as_array()
                    .map(Vec::len),
                Some(2)
            );
            credentials.push(credential);
        }
        credentials
    }

    /// Why a verifier refuses, before checking signatures, a presentation the gateway signs over
    /// `credentials`, or `None` when it does not.
    async fn verifier_refusal(credentials: &[Value]) -> Option<String> {
        let mut budget = CANONICALISATION_BUDGET;
        documents_for_ssi(
            &presentation_passing_on(credentials),
            &credentials
                .iter()
                .collect::<Vec<_>>(),
            &expansion_environment()
                .await
                .unwrap(),
            &mut budget,
        )
        .await
        .err()
        .map(|error| format!("{error:#}"))
    }

    #[tokio::test]
    async fn a_full_presentation_of_credentials_with_contexts_in_their_proofs_is_within_the_bound() {
        let credentials = credentials_with_contexts_in_their_proofs(MAX_PRESENTATION_CREDENTIALS).await;

        assert_eq!(verifier_refusal(&credentials).await, None);
    }

    #[tokio::test]
    async fn as_many_credentials_as_the_gateway_passes_on_may_name_contexts_in_their_proofs() {
        let credentials = credentials_with_contexts_in_their_proofs(MAX_PRESENTATION_CREDENTIALS - 1).await;

        check_credentials_to_pass_on_are_bounded(&credentials)
            .await
            .expect("a full binding is passed on");
    }

    #[tokio::test]
    async fn credentials_passed_on_leave_room_for_the_contexts_of_the_credential_the_gateway_adds() {
        let credentials = credentials_with_contexts_in_their_proofs(2).await;
        let naming = |contexts: usize| {
            let mut credential = credentials[1].clone();
            credential["proof"]["@context"] = json!(vec!["https://www.w3.org/ns/credentials/v2"; contexts]);
            credential
        };
        let mut most = 0;
        for contexts in 1..=MAX_NAMED_CONTEXTS {
            if check_credentials_to_pass_on_are_bounded(&[naming(contexts)])
                .await
                .is_ok()
            {
                most = contexts;
            }
        }
        assert!(most > 0, "some credential is passed on");
        let refusal = check_credentials_to_pass_on_are_bounded(&[naming(most + 1)])
            .await
            .expect_err("one more context leaves no room");
        assert!(
            refusal
                .to_string()
                .contains("over the 120 JSON-LD contexts"),
            "{refusal}"
        );

        let signed = [credentials[0].clone(), naming(most)];

        assert_eq!(verifier_refusal(&signed).await, None, "{most} contexts passed on");
    }

    #[tokio::test]
    async fn credentials_passed_on_leave_room_for_the_values_of_the_credential_the_gateway_adds() {
        let f = fixture().await;
        let own = issue_vc(&f, &f.holder_did).await;
        let holding = |values: usize| json!([{ "https://vocab.example/p": vec![Value::Null; values] }]);
        let most = (1..=MAX_EXPANDED_VALUES)
            .rev()
            .find(|values| {
                let passed_on = presentation_passing_on(
                    holding(*values)
                        .as_array()
                        .unwrap(),
                );
                unexpandable(&passed_on, &mut { PASSED_ON_EXPANSION_ALLOWANCE }).is_none()
            })
            .expect("some credential is passed on");

        let mut signed = vec![own];
        signed.extend(
            holding(most)
                .as_array()
                .unwrap()
                .clone(),
        );

        assert_eq!(unexpandable(&presentation_passing_on(&signed), &mut { EXPANSION_ALLOWANCE }), None);
        assert!(
            check_credentials_to_pass_on_are_bounded(
                holding(most + 1)
                    .as_array()
                    .unwrap()
            )
            .await
            .is_err_and(|refusal| refusal
                .to_string()
                .contains("over the 1792 values"))
        );
    }

    #[tokio::test]
    async fn credentials_cheap_to_canonicalise_alone_but_costly_together_are_not_passed_on() {
        let credential = with_unchecked_proof(delegation_credential("cp-alpha", &["repo", "read", "write"]).await);
        assert_eq!(bound_refusal(&credential).await, None, "one alone is within the budget");

        let refusal = check_credentials_to_pass_on_are_bounded(&[credential.clone(), credential])
            .await
            .expect_err("together they take more work than the gateway allows");

        assert!(
            refusal
                .to_string()
                .contains("more work to canonicalise"),
            "{refusal}"
        );
    }

    /// What the canonicalisation bound takes for `presentation` and its credentials.
    async fn spent_to_canonicalise(presentation: &Value) -> CanonicalisationBudget {
        let credentials = match &presentation["verifiableCredential"] {
            Value::Array(credentials) => credentials
                .iter()
                .collect::<Vec<_>>(),
            credential => vec![credential],
        };
        let mut budget = CANONICALISATION_BUDGET;
        documents_for_ssi(
            presentation,
            &credentials,
            &expansion_environment()
                .await
                .unwrap(),
            &mut budget,
        )
        .await
        .expect("within the budget");
        CANONICALISATION_BUDGET - budget
    }

    #[tokio::test]
    async fn credentials_passed_on_leave_room_for_the_credential_the_gateway_adds() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let mut passed_on = vec![
            issue_vc(&f, &f.holder_did).await,
            sign_jcs(
                unsigned_agent_vc(&f.holder_did, &issuer_did),
                &issuer_key,
                &issuer_did,
                &issuer_vm,
                "assertionMethod",
            )
            .await,
        ];
        for i in 0..4 {
            passed_on.push(with_unchecked_proof(delegation_credential(&format!("cp-{i}"), &["repo", "read"]).await));
        }
        check_credentials_to_pass_on_are_bounded(&passed_on)
            .await
            .expect("credentials a gateway issues are passed on");

        let mut signed_credentials = vec![issue_vc(&f, &f.holder_did).await];
        signed_credentials.extend(passed_on.clone());
        let signed = present(&f.holder_key, &f.holder_did, signed_credentials).await;
        let checked = spent_to_canonicalise(&presentation_passing_on(&passed_on)).await;
        let spent = spent_to_canonicalise(&signed).await;

        assert!(
            spent.steps <= checked.steps + PASSED_ON_HEADROOM.steps
                && spent.statement_bytes <= checked.statement_bytes + PASSED_ON_HEADROOM.statement_bytes,
            "the gateway's presentation took {spent:?}, {checked:?} checked before it added its own credential"
        );
    }

    /// A JCS presentation is what an agent whose key lives in a VTA makes — the holder proof moves to the
    /// VTA too. The dispatch must handle it at the VP level, not just for
    /// embedded credentials.
    #[tokio::test]
    async fn verifies_a_jcs_presentation() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();

        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;

        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000002",
        });
        let vp = sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await;

        let result = verify(&f, &vp)
            .await
            .expect("an all-JCS presentation must verify");
        assert_eq!(result.holder_did, holder_did);
        assert_eq!(result.credentials[0].issuer_did, issuer_did);
    }

    /// The presentation a trust agent signs for an agent: it names its holder
    /// with `holder` and, so the agent can find its signer, with `controller`
    /// as well. The verifier reads `holder`, so the extra member changes
    /// nothing — and the credential inside still has to be about that holder.
    #[tokio::test]
    async fn verifies_a_trust_agent_presentation_that_also_names_a_controller() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();

        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let mut vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "controller": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000003",
        });
        let proof = sign_jcs_proof(&vp, &holder_key, &holder_vm, "authentication").await;
        vp["proof"] = proof;

        let result = verify(&f, &vp)
            .await
            .expect("a presentation that also names a controller must verify");
        assert_eq!(result.holder_did, holder_did);
        assert_eq!(result.credentials[0].subject_did, holder_did);
    }

    /// The `controller` is not a way to present as someone else: a proof made by
    /// a key that is not the holder's is rejected however the document names its
    /// signer.
    #[tokio::test]
    async fn rejects_a_presentation_signed_by_someone_other_than_its_holder() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (_holder_key, holder_did, _holder_vm) = did_key_identity();
        let (other_key, other_did, other_vm) = did_key_identity();

        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let mut vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "controller": other_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000004",
        });
        let proof = sign_jcs_proof(&vp, &other_key, &other_vm, "authentication").await;
        vp["proof"] = proof;

        assert!(
            verify(&f, &vp).await.is_err(),
            "a proof from a key that is not the holder's must not verify as the holder"
        );
    }

    /// An `eddsa-jcs-2022` proof built the way the trust agent builds one: the
    /// proof options carry the verification method, the purpose and any
    /// challenge or domain, and the signature covers
    /// `SHA-256(JCS(options)) || SHA-256(JCS(document))`.
    fn trust_agent_proof(
        document: &Value,
        key: &ed25519_dalek::SigningKey,
        verification_method: &str,
        challenge: Option<Value>,
        domain: Option<&str>,
    ) -> Value {
        use sha2::{Digest, Sha256};

        let mut options = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "verificationMethod": verification_method,
            "proofPurpose": "authentication",
        });
        if let Some(context) = document.get("@context") {
            options["@context"] = context.clone();
        }
        if let Some(challenge) = challenge {
            options["challenge"] = challenge;
        }
        if let Some(domain) = domain {
            options["domain"] = json!(domain);
        }
        let jcs = |v: &Value| serde_json_canonicalizer::to_string(v).expect("canonicalise");
        let mut hash_data = Vec::new();
        hash_data.extend_from_slice(&Sha256::digest(jcs(&options).as_bytes()));
        hash_data.extend_from_slice(&Sha256::digest(jcs(document).as_bytes()));
        let signature = ed25519_dalek::Signer::sign(key, &hash_data);
        options["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, signature.to_bytes()));
        options
    }

    async fn bound_presentation(
        challenge: Option<&str>,
        domain: Option<&str>,
    ) -> (Value, String) {
        let (mut vp, holder_key, holder_vm, holder_did) = unsigned_trust_agent_presentation().await;
        vp["proof"] = trust_agent_proof(&vp, &holder_key, &holder_vm, challenge.map(|c| json!(c)), domain);
        (vp, holder_did)
    }

    /// An unsigned presentation of one signed credential, with its holder's
    /// key, verification method and DID.
    async fn unsigned_trust_agent_presentation() -> (Value, ed25519_dalek::SigningKey, String, String) {
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "controller": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000005",
        });
        (vp, holder_key, holder_vm, holder_did)
    }

    /// A challenge on a signed proof after the first is read, as a string or
    /// as the JSON of another value, so the caller refuses it as it refuses
    /// one on the first proof.
    #[tokio::test]
    async fn reads_a_challenge_on_a_signed_proof_after_the_first() {
        let f = fixture().await;
        for (challenge, read) in [(json!("nonce-2"), "nonce-2"), (json!(7), "7")] {
            let (mut vp, holder_key, holder_vm, _) = unsigned_trust_agent_presentation().await;
            let first = trust_agent_proof(&vp, &holder_key, &holder_vm, None, None);
            let second = trust_agent_proof(&vp, &holder_key, &holder_vm, Some(challenge), None);
            vp["proof"] = json!([first, second]);

            let result = verify(&f, &vp)
                .await
                .unwrap_or_else(|e| panic!("both proofs are signed by the holder: {e}"));
            assert_eq!(result.challenge.as_deref(), Some(read));
        }
    }

    /// Every signed proof must name the holder proof's receivers, so a later
    /// proof cannot name none, a label or another receiver past the caller's
    /// check of the first proof's domain.
    #[tokio::test]
    async fn refuses_a_later_proof_that_names_other_receivers() {
        use crate::identity::VpDomainRefusal;

        let f = fixture().await;
        let ours = "did:web:receiver.example";
        for (second, outcome) in [
            (Some(ours), None),
            (None, Some(VpDomainRefusal::Missing)),
            (Some("urn:agent-gateway:label:answer"), Some(VpDomainRefusal::Label)),
            (Some(crate::identity::vc_issuer::AUDIT_ONLY_VP_DOMAIN), Some(VpDomainRefusal::Label)),
            (Some("did:web:other.example"), Some(VpDomainRefusal::Wrong)),
        ] {
            let (mut vp, holder_key, holder_vm, _) = unsigned_trust_agent_presentation().await;
            let first = trust_agent_proof(&vp, &holder_key, &holder_vm, None, Some(ours));
            let later = trust_agent_proof(&vp, &holder_key, &holder_vm, None, second);
            vp["proof"] = json!([first, later]);

            let result = f
                .verifier
                .verify_vp(&vp)
                .await;
            match outcome {
                None => assert_eq!(
                    result
                        .unwrap_or_else(|e| panic!("{second:?}: {e:#}"))
                        .domains,
                    vec![ours.to_string()]
                ),
                Some(refusal) => {
                    let error = result
                        .err()
                        .expect("a later proof naming other receivers is refused");
                    assert_eq!(error.downcast_ref::<VpDomainRefusal>(), Some(&refusal), "{second:?}: {error:#}");
                }
            }
        }
    }

    /// A proof bound to a challenge and a domain verifies: both are part of what
    /// was signed, so the verifier has to reconstruct them to check anything.
    /// (The library this once used drops them, and every such proof failed.)
    #[tokio::test]
    async fn verifies_a_jcs_presentation_bound_to_a_challenge_and_domain() {
        let f = fixture().await;
        let (vp, holder_did) = bound_presentation(Some("nonce-1"), Some("verifier.example")).await;

        let result = verify(&f, &vp)
            .await
            .expect("a proof bound to a challenge and a domain must verify");
        assert_eq!(result.holder_did, holder_did);
        assert_eq!(vp["proof"]["challenge"], json!("nonce-1"));
    }

    /// The binding is part of the signature: changing the challenge or the
    /// domain afterwards — which is what replaying a proof somewhere else would
    /// need — breaks it.
    #[tokio::test]
    async fn rejects_a_jcs_proof_whose_challenge_or_domain_was_changed_after_signing() {
        let f = fixture().await;
        for member in ["challenge", "domain"] {
            let (mut vp, _) = bound_presentation(Some("nonce-1"), Some("verifier.example")).await;
            vp["proof"][member] = json!("someone-else");
            let err = verify(&f, &vp)
                .await
                .err()
                .unwrap_or_else(|| panic!("a changed {member} must not verify"));
            assert!(err.contains("verification failed"), "{member}: refused for the wrong reason: {err}");
        }
        let (mut vp, _) = bound_presentation(Some("nonce-1"), None).await;
        vp["proof"]["domain"] = json!("added-afterwards");
        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a domain added after signing must not verify");
        assert!(err.contains("verification failed"), "refused for the wrong reason: {err}");
    }

    /// An unsigned document must never reach a verification decision, whichever
    /// suite is in play.
    #[tokio::test]
    async fn rejects_a_presentation_with_no_proof() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let vc = sign_jcs(
            unsigned_agent_vc(&f.holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": f.holder_did,
            "verifiableCredential": [vc],
        });

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("an unsigned presentation must be rejected");
        assert!(err.contains("has no proof"), "{err}");
    }

    /// A captured trust-agent presentation replayed with an unsigned proof of
    /// another suite placed first, naming the holder and carrying a fresh
    /// challenge, is refused: that proof's signature would go unchecked, and its
    /// challenge is the one the caller compares.
    #[tokio::test]
    async fn rejects_a_jcs_presentation_with_an_unsigned_proof_of_another_suite() {
        let f = fixture().await;
        let (mut vp, _) = bound_presentation(Some("nonce-1"), None).await;
        let real = vp["proof"].clone();
        let forged = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-rdfc-2022",
            "created": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "verificationMethod": real["verificationMethod"],
            "proofPurpose": "authentication",
            "challenge": "fresh-challenge",
            "proofValue": "z1111111111111111111111111111111111111111111111111111111111111111",
        });
        vp["proof"] = json!([forged, real]);

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("an unverifiable proof must not ride along with a verified one");
        assert!(err.contains("mixes eddsa-jcs-2022"), "refused for the wrong reason: {err}");
    }

    /// Every proof on a JCS document is verified, so a second JCS proof whose
    /// signature does not hold is refused even when the first one verifies.
    #[tokio::test]
    async fn rejects_a_jcs_presentation_whose_second_proof_does_not_verify() {
        let f = fixture().await;
        let (mut vp, _) = bound_presentation(Some("nonce-1"), None).await;
        let real = vp["proof"].clone();
        let mut forged = real.clone();
        forged["challenge"] = json!("fresh-challenge");
        vp["proof"] = json!([forged, real]);

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a proof whose challenge was changed must not verify");
        assert!(err.contains("verification failed"), "refused for the wrong reason: {err}");
    }

    /// A presentation is refused for its proof count before any of its proofs
    /// is checked.
    #[tokio::test]
    async fn rejects_a_presentation_with_more_proofs_than_the_limit() {
        let f = fixture().await;
        let (mut vp, _) = bound_presentation(Some("nonce-1"), None).await;
        let proof = vp["proof"].clone();
        vp["proof"] = Value::Array(vec![proof; crate::identity::ssi::vp_replay::MAX_PRESENTATION_PROOFS + 1]);

        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a presentation over the proof limit must not verify");
        assert!(err.contains("more than"), "refused for the wrong reason: {err}");
    }

    /// A JCS proof is checked against the verification relationship it names,
    /// as `ssi` does for the other suites: a purpose no proof can use, or none
    /// at all, is refused.
    #[tokio::test]
    async fn rejects_a_jcs_proof_whose_purpose_is_not_a_proof_relationship() {
        let f = fixture().await;
        let (issuer_key, issuer_did, issuer_vm) = did_key_identity();
        let (holder_key, holder_did, holder_vm) = did_key_identity();
        let vc = sign_jcs(
            unsigned_agent_vc(&holder_did, &issuer_did),
            &issuer_key,
            &issuer_did,
            &issuer_vm,
            "assertionMethod",
        )
        .await;
        let unsigned_vp = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiablePresentation"],
            "holder": holder_did,
            "verifiableCredential": [vc],
            "id": "urn:uuid:7a7a0000-0000-4000-8000-000000000009",
        });
        let vp = sign_jcs(unsigned_vp.clone(), &holder_key, &holder_did, &holder_vm, "keyAgreement").await;
        let err = verify(&f, &vp)
            .await
            .err()
            .expect("keyAgreement is not a relationship a proof can use");
        assert!(err.contains("keyAgreement"), "refused for the wrong reason: {err}");

        let mut vp = sign_jcs(unsigned_vp, &holder_key, &holder_did, &holder_vm, "authentication").await;
        vp["proof"]
            .as_object_mut()
            .unwrap()
            .remove("proofPurpose");
        let err = verify(&f, &vp)
            .await
            .err()
            .expect("a proof with no purpose must be refused");
        assert!(err.contains("proofPurpose"), "refused for the wrong reason: {err}");
    }

    fn did_web_signer(
        key: &JWK,
        relationships: &[&str],
    ) -> (String, affinidi_did_common::Document) {
        let did = format!("did:web:localhost%3A1:{}", uuid::Uuid::new_v4());
        let vm = format!("{did}#key-2");
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": did,
            "verificationMethod": [{
                "id": vm,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": jwk_to_multibase_ed25519(key).unwrap(),
            }],
        });
        for relationship in relationships {
            document[*relationship] = json!([vm]);
        }
        (did, serde_json::from_value(document).unwrap())
    }

    /// A DID cache holding `documents`, each also published unchanged, so fetching one again
    /// returns the same document.
    async fn verifier_with(documents: &[(String, affinidi_did_common::Document)]) -> Arc<DIDCacheClient> {
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("Failed to create DID cache client");
        if !documents.is_empty() {
            client.set_resolver(
                affinidi_did_resolver_cache_sdk::MethodName::Web,
                Box::new(PublishedDocuments(
                    documents
                        .iter()
                        .cloned()
                        .collect(),
                )),
            );
        }
        cache(&client, documents).await;
        Arc::new(client)
    }

    /// A DID cache holding `documents`, none of which can be fetched again.
    async fn cached_only(documents: &[(String, affinidi_did_common::Document)]) -> Arc<DIDCacheClient> {
        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("Failed to create DID cache client");
        cache(&client, documents).await;
        Arc::new(client)
    }

    async fn cache(
        client: &DIDCacheClient,
        documents: &[(String, affinidi_did_common::Document)],
    ) {
        for (did, document) in documents {
            client
                .get_cache()
                .insert(DIDCacheClient::hash_did(did), document.clone())
                .await;
        }
    }

    async fn verify_under(
        client: &Arc<DIDCacheClient>,
        vp: &Value,
    ) -> Result<VpVerificationResult, String> {
        LocalVerifier::new(client.clone())
            .verify_vp(vp)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    struct PurposeCase {
        client: Arc<DIDCacheClient>,
        vp: Value,
        vc: Value,
    }

    async fn did_web_issuer_case(relationships: &[&str]) -> PurposeCase {
        let issuer_key = JWK::generate_ed25519().unwrap();
        let issuer = did_web_signer(&issuer_key, relationships);
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder_did = two_key_peer_did(&holder_key);
        let f = Fixture {
            issuer_config: signer_config(&issuer.0, &issuer_key),
            issuer_did: issuer.0.clone(),
            holder_key,
            holder_did,
            verifier: LocalVerifier::new(verifier_with(&[]).await),
        };
        let vc = issue_vc(&f, &f.holder_did).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc.clone()]).await;
        PurposeCase {
            client: verifier_with(&[issuer]).await,
            vp,
            vc,
        }
    }

    #[tokio::test]
    async fn refuses_a_key_too_long_to_decode_embedded_in_a_proof() {
        let f = fixture().await;
        for (suite, member) in
            [("Ed25519Signature2020", "publicKeyMultibase"), ("Ed25519Signature2018", "publicKeyBase58")]
        {
            let (vp, _) = mint_vp().await;
            let mut in_credential = vp.clone();
            let mut in_presentation = vp;
            let credential = match &mut in_credential["verifiableCredential"] {
                Value::Array(credentials) => &mut credentials[0],
                credential => credential,
            };
            for document in [&mut in_presentation, credential] {
                let proof = first_proof_mut(document);
                proof["type"] = json!(suite);
                proof["verificationMethod"] = json!({
                    "id": format!("{}#key-2", f.holder_did),
                    "type": suite.replace("Signature", "VerificationKey"),
                    "controller": f.holder_did,
                    member: format!("z{}", "2".repeat(8 * 1024)),
                });
            }
            for (what, presentation) in [("VP", in_presentation), ("VC[0]", in_credential)] {
                let Err(refusal) = verify(&f, &presentation).await else {
                    panic!("{suite}: a proof with such a key is refused");
                };

                assert!(
                    refusal.contains(&format!("{what} proof holds a text longer than the 8192 bytes")),
                    "{suite}: {refusal}"
                );
            }
        }
    }

    #[tokio::test]
    async fn refuses_a_signer_whose_did_document_holds_a_key_too_long_to_decode() {
        let issuer_key = JWK::generate_ed25519().unwrap();
        let (issuer_did, document) = did_web_signer(&issuer_key, &["assertionMethod"]);
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder_did = two_key_peer_did(&holder_key);
        let f = Fixture {
            issuer_config: signer_config(&issuer_did, &issuer_key),
            issuer_did: issuer_did.clone(),
            holder_key,
            holder_did,
            verifier: LocalVerifier::new(verifier_with(&[]).await),
        };
        let long = "2".repeat(8 * 1024);
        let keys = [
            json!({ "type": "Multikey", "publicKeyMultibase": format!("z{long}") }),
            json!({ "type": "JsonWebKey2020", "publicKeyJwk": { "kty": "RSA", "e": "AQAB", "n": format!("{long}2") } }),
        ];
        let sections = [
            "verificationMethod",
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ];
        for (key, section) in keys
            .iter()
            .flat_map(|key| sections.map(|section| (key, section)))
        {
            let mut document = serde_json::to_value(&document).unwrap();
            let mut method = key.clone();
            method["id"] = document["verificationMethod"][0]["id"].clone();
            method["controller"] = json!(issuer_did);
            document["verificationMethod"] = json!([]);
            document[section] = json!([method]);
            let client = verifier_with(&[(issuer_did.clone(), serde_json::from_value(document).unwrap())]).await;
            for cryptosuite in ["eddsa-rdfc-2022", "eddsa-jcs-2022"] {
                let mut credential = issue_vc(&f, &f.holder_did).await;
                first_proof_mut(&mut credential)["cryptosuite"] = json!(cryptosuite);
                let vp = present(&f.holder_key, &f.holder_did, vec![credential]).await;

                let Err(refusal) = verify_under(&client, &vp).await else {
                    panic!("{cryptosuite}, {section}: a signer with such a key is refused");
                };

                assert!(
                    refusal.contains("the DID document holds a text longer than the 8192 bytes"),
                    "{cryptosuite}, {section}: {refusal}"
                );
            }
        }
    }

    fn mismatch_count(role: &str) -> u64 {
        mismatches(role, PurposeReason::NotListed)
    }

    fn mismatches(
        role: &str,
        reason: PurposeReason,
    ) -> u64 {
        crate::metrics::backends::prometheus::PROOF_PURPOSE_MISMATCH
            .with_label_values(&[role, reason.as_str()])
            .get()
    }

    #[tokio::test]
    async fn vc_key_missing_from_assertion_method_is_refused() {
        let case = did_web_issuer_case(&[]).await;
        let before = mismatch_count("vc");

        let err = verify_under(&case.client, &case.vp)
            .await
            .err()
            .expect("a VC key listed under no relationship must be refused");

        assert!(err.contains("VC[0] proof key") && err.contains("is not listed under assertionMethod"), "{err}");
        assert!(mismatch_count("vc") > before);
    }

    #[tokio::test]
    async fn signer_document_that_cannot_be_fetched_again_is_not_cached_again() {
        let case = did_web_issuer_case(&[]).await;
        let (issuer, cached) = cached_issuer_document(&case).await;
        let client = cached_only(&[(issuer.clone(), cached)]).await;
        let before = mismatches("vc", PurposeReason::Unresolvable);

        verify_under(&client, &case.vp)
            .await
            .err()
            .expect("a VC key the cached document does not list must be refused");

        assert!(mismatches("vc", PurposeReason::Unresolvable) > before);

        assert!(
            client
                .get_cache()
                .get(&DIDCacheClient::hash_did(&issuer))
                .await
                .is_none(),
            "the out-of-date document must not be cached again"
        );
    }

    #[test]
    fn a_signer_document_is_refreshed_at_most_once_per_interval() {
        let did = format!("did:web:example.com:{}", uuid::Uuid::new_v4());
        let other = format!("did:web:example.com:{}", uuid::Uuid::new_v4());

        assert!(may_refresh_signer_document(&did));
        assert!(!may_refresh_signer_document(&did));
        assert!(may_refresh_signer_document(&other));
    }

    fn first_vc_mut(vp: &mut Value) -> &mut Value {
        if vp["verifiableCredential"].is_array() {
            &mut vp["verifiableCredential"][0]
        } else {
            &mut vp["verifiableCredential"]
        }
    }

    fn embedded_method(
        issuer: &str,
        key: &JWK,
    ) -> Value {
        json!({
            "id": format!("{issuer}#key-2"),
            "type": "Multikey",
            "controller": issuer,
            "publicKeyMultibase": jwk_to_multibase_ed25519(key).unwrap(),
        })
    }

    #[tokio::test]
    async fn relative_verification_method_is_refused() {
        let mut case = did_web_issuer_case(&["assertionMethod"]).await;
        first_vc_mut(&mut case.vp)["proof"]["verificationMethod"] = json!("#key-2");

        verify_under(&case.client, &case.vp)
            .await
            .err()
            .expect("a relative verification method must be refused");
    }

    #[tokio::test]
    async fn embedded_verification_method_is_checked_by_its_id() {
        for (relationships, listed) in [(&["assertionMethod"][..], true), (&[][..], false)] {
            let case = did_web_issuer_case(relationships).await;
            let (issuer, cached) = cached_issuer_document(&case).await;
            let mut vc = case.vc.clone();
            vc["proof"]["verificationMethod"] = embedded_method(&issuer, &JWK::generate_ed25519().unwrap());
            let vc: AnyDataIntegrity<JsonCredential> = serde_json::from_value(vc).unwrap();
            let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(CompositeResolver::new(
                verifier_with(&[(issuer, cached)]).await,
            ));

            let problem = proof_purpose_problem(vc.proofs.first().unwrap(), VC_PROOF_PURPOSES, &resolver).await;

            assert_eq!(problem.map(|p| p.reason), (!listed).then_some(PurposeReason::NotListed));
        }
    }

    #[tokio::test]
    async fn vc_key_under_assertion_method_verifies() {
        let case = did_web_issuer_case(&["assertionMethod"]).await;

        let result = verify_under(&case.client, &case.vp)
            .await
            .expect("a VC key listed under assertionMethod verifies");

        assert_eq!(result.credentials.len(), 1);
    }

    #[tokio::test]
    async fn did_peer_presentation_verifies() {
        let (vp, holder_did) = mint_vp().await;

        let result = verify_under(&verifier_with(&[]).await, &vp)
            .await
            .expect("did:peer keys are listed under assertionMethod");

        assert_eq!(result.holder_did, holder_did);
    }

    #[tokio::test]
    async fn vp_key_missing_from_assertion_method_is_refused() {
        let issuer_key = JWK::generate_ed25519().unwrap();
        let issuer_did = two_key_peer_did(&issuer_key);
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder = did_web_signer(&holder_key, &[]);
        let f = Fixture {
            issuer_config: signer_config(&issuer_did, &issuer_key),
            issuer_did,
            holder_key,
            holder_did: holder.0.clone(),
            verifier: LocalVerifier::new(verifier_with(&[]).await),
        };
        let vc = issue_vc(&f, &f.holder_did).await;
        let vp = present(&f.holder_key, &f.holder_did, vec![vc]).await;

        let err = verify_under(&verifier_with(&[holder]).await, &vp)
            .await
            .err()
            .expect("a VP key listed under no relationship must be refused");

        assert!(err.contains("VP proof key") && err.contains("is not listed under assertionMethod"), "{err}");
    }

    /// ssi alone never checks the proof purpose: it accepts a presentation that declares
    /// `authentication` although the holder lists its key under `assertionMethod` only. The
    /// purpose check refuses it.
    #[tokio::test]
    async fn only_the_purpose_check_refuses_authentication_by_a_key_listed_for_assertion() {
        let issuer_key = JWK::generate_ed25519().unwrap();
        let issuer_did = two_key_peer_did(&issuer_key);
        let holder_key = JWK::generate_ed25519().unwrap();
        let holder = did_web_signer(&holder_key, &["assertionMethod"]);
        let f = Fixture {
            issuer_config: signer_config(&issuer_did, &issuer_key),
            issuer_did,
            holder_key,
            holder_did: holder.0.clone(),
            verifier: LocalVerifier::new(verifier_with(&[]).await),
        };
        let vc = issue_vc(&f, &f.holder_did).await;
        let vp = present_for(&f.holder_key, &f.holder_did, vec![vc], ProofPurpose::Authentication).await;
        let client = verifier_with(&[holder]).await;
        let env = create_signature_environment(None)
            .await
            .unwrap();
        let params = VerificationParameters::from_resolver(VerificationMethodDIDResolver::<_, AnyMethod>::new(
            CompositeResolver::new(client.clone()),
        ))
        .with_json_ld_loader(env.json_ld_loader);
        let typed: AnyDataIntegrity<JsonPresentation<AnyDataIntegrity<JsonCredential>>> =
            serde_json::from_value(vp.clone()).unwrap();

        ensure_verified(typed.verify(&params).await, "VP").expect("ssi alone accepts the declared purpose");
        let err = verify_under(&client, &vp)
            .await
            .err()
            .expect("the purpose check refuses a key not listed under authentication");
        assert!(err.contains("is not listed under authentication"), "{err}");
    }

    #[tokio::test]
    async fn tampered_vc_fails_its_signature_before_its_purpose() {
        let mut case = did_web_issuer_case(&["authentication"]).await;
        first_vc_mut(&mut case.vp)["credentialSubject"]["identityFields"]["region"] = json!("evil");

        let err = verify_under(&case.client, &case.vp)
            .await
            .err()
            .expect("a tampered VC must be refused");

        assert!(err.contains("proof verification failed") && !err.contains("is not listed"), "{err}");
    }

    #[tokio::test]
    async fn proof_purpose_must_be_allowed_and_list_the_key() {
        let case = did_web_issuer_case(&["authentication"]).await;
        let vc: AnyDataIntegrity<JsonCredential> = serde_json::from_value(case.vc.clone()).unwrap();
        let mut declares_authentication = case.vc.clone();
        declares_authentication["proof"]["proofPurpose"] = json!("authentication");
        let declares_authentication: AnyDataIntegrity<JsonCredential> =
            serde_json::from_value(declares_authentication).unwrap();
        let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(CompositeResolver::new(case.client));
        let declares_authentication = declares_authentication
            .proofs
            .first()
            .unwrap();
        let declares_assertion = vc.proofs.first().unwrap();

        let outside = proof_purpose_problem(declares_authentication, VC_PROOF_PURPOSES, &resolver)
            .await
            .expect("a credential proof may not declare authentication");
        assert_eq!(outside.reason, PurposeReason::PurposeNotAllowed);
        let outside = outside.message;
        assert!(outside.contains("declares purpose authentication instead of assertionMethod"), "{outside}");

        assert!(
            proof_purpose_problem(declares_authentication, VP_PROOF_PURPOSES, &resolver)
                .await
                .is_none(),
            "a presentation proof may declare authentication with a key listed under it"
        );

        let unlisted = proof_purpose_problem(declares_assertion, VP_PROOF_PURPOSES, &resolver)
            .await
            .expect("an assertionMethod proof needs its key under assertionMethod");
        assert_eq!(unlisted.reason, PurposeReason::NotListed);
        let unlisted = unlisted.message;
        assert!(unlisted.contains("is not listed under assertionMethod"), "{unlisted}");
    }

    #[tokio::test]
    async fn a_verification_resolves_each_did_once() {
        let key = JWK::generate_ed25519().unwrap();
        let (did, document) = did_web_signer(&key, &["assertionMethod"]);
        let client = verifier_with(&[(did.clone(), document)]).await;
        let resolver = CompositeResolver::new(client.clone());
        let did = DID::new(did.as_str()).unwrap();
        let first = resolver
            .resolve_representation(did, Options::default())
            .await
            .expect("the cached document resolves");
        client
            .remove(did.as_str())
            .await;

        let again = resolver
            .resolve_representation(did, Options::default())
            .await
            .expect("the second resolution reuses the first document");

        assert_eq!(again.document, first.document);
    }

    #[tokio::test]
    async fn presentation_declaring_authentication_needs_its_key_under_authentication() {
        let case = did_web_issuer_case(&["assertionMethod"]).await;
        let mut declares_authentication = case.vc.clone();
        declares_authentication["proof"]["proofPurpose"] = json!("authentication");
        let declares_authentication: AnyDataIntegrity<JsonCredential> =
            serde_json::from_value(declares_authentication).unwrap();
        let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(CompositeResolver::new(case.client));

        let problem = proof_purpose_problem(
            declares_authentication
                .proofs
                .first()
                .unwrap(),
            VP_PROOF_PURPOSES,
            &resolver,
        )
        .await
        .expect("a key listed only under assertionMethod may not sign for authentication");

        assert_eq!(problem.reason, PurposeReason::NotListed);
        assert!(
            problem
                .message
                .contains("is not listed under authentication"),
            "{}",
            problem.message
        );
    }

    #[tokio::test]
    async fn an_unresolvable_signer_is_reported_without_the_resolver_error() {
        let case = did_web_issuer_case(&["assertionMethod"]).await;
        let vc: AnyDataIntegrity<JsonCredential> = serde_json::from_value(case.vc.clone()).unwrap();
        let resolver =
            VerificationMethodDIDResolver::<_, AnyMethod>::new(CompositeResolver::new(verifier_with(&[]).await));

        let problem = proof_purpose_problem(vc.proofs.first().unwrap(), VC_PROOF_PURPOSES, &resolver)
            .await
            .expect("a document that cannot be read cannot list the key");

        assert_eq!(problem.reason, PurposeReason::Unresolvable);
        assert!(
            problem
                .message
                .ends_with("could not be checked against its DID document"),
            "{}",
            problem.message
        );
        assert!(
            !problem
                .message
                .contains("SSRF"),
            "{}",
            problem.message
        );
    }

    struct PublishedDocuments(HashMap<String, affinidi_did_common::Document>);

    impl affinidi_did_resolver_cache_sdk::Resolver for PublishedDocuments {
        fn name(&self) -> &str {
            "PublishedDocuments"
        }

        fn resolve(
            &self,
            did: &affinidi_did_common::DID,
        ) -> affinidi_did_resolver_cache_sdk::Resolution {
            self.0
                .get(&did.to_string())
                .cloned()
                .map(Ok)
        }
    }

    async fn cached_issuer_document(case: &PurposeCase) -> (String, affinidi_did_common::Document) {
        let issuer = case.vc["issuer"]
            .as_str()
            .unwrap()
            .to_string();
        let cached = case
            .client
            .get_cache()
            .get(&DIDCacheClient::hash_did(&issuer))
            .await
            .unwrap();
        (issuer, cached)
    }

    /// A DID cache holding each signer's `cached` document while its DID publishes `published`.
    async fn client_with_published(
        signers: Vec<(String, affinidi_did_common::Document, affinidi_did_common::Document)>
    ) -> Arc<DIDCacheClient> {
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let (cached, published): (Vec<_>, HashMap<_, _>) = signers
            .into_iter()
            .map(|(did, cached, published)| ((did.clone(), cached), (did, published)))
            .unzip();
        client.set_resolver(affinidi_did_resolver_cache_sdk::MethodName::Web, Box::new(PublishedDocuments(published)));
        cache(&client, &cached).await;
        Arc::new(client)
    }

    #[tokio::test]
    async fn issuer_that_has_since_listed_its_key_is_accepted() {
        let case = did_web_issuer_case(&[]).await;
        let (issuer, cached) = cached_issuer_document(&case).await;
        let published = listing_key_under_assertion_method(&issuer, &cached);
        let client = client_with_published(vec![(issuer, cached, published)]).await;

        let result = verify_under(&client, &case.vp)
            .await
            .expect("the document as now published lists the key");

        assert_eq!(result.credentials.len(), 1);
    }

    fn listing_key_under_assertion_method(
        did: &str,
        cached: &affinidi_did_common::Document,
    ) -> affinidi_did_common::Document {
        let mut published = serde_json::to_value(cached).unwrap();
        published["assertionMethod"] = json!([format!("{did}#key-2")]);
        serde_json::from_value(published).unwrap()
    }

    #[tokio::test]
    async fn holder_and_issuer_that_have_both_since_listed_their_keys_are_accepted() {
        let issuer_key = JWK::generate_ed25519().unwrap();
        let (issuer_did, issuer_cached) = did_web_signer(&issuer_key, &[]);
        let holder_key = JWK::generate_ed25519().unwrap();
        let (holder_did, holder_cached) = did_web_signer(&holder_key, &[]);
        let f = Fixture {
            issuer_config: signer_config(&issuer_did, &issuer_key),
            issuer_did: issuer_did.clone(),
            holder_key,
            holder_did: holder_did.clone(),
            verifier: LocalVerifier::new(verifier_with(&[]).await),
        };
        let vc = issue_vc(&f, &holder_did).await;
        let vp = present(&f.holder_key, &holder_did, vec![vc]).await;
        let client = client_with_published(
            [(&issuer_did, issuer_cached), (&holder_did, holder_cached)]
                .into_iter()
                .map(|(did, cached)| {
                    let published = listing_key_under_assertion_method(did, &cached);
                    (did.clone(), cached, published)
                })
                .collect(),
        )
        .await;

        let result = verify_under(&client, &vp)
            .await
            .expect("both documents as now published list their keys");

        assert_eq!(result.holder_did, holder_did);
        assert_eq!(result.credentials[0].issuer_did, issuer_did);
    }

    #[tokio::test]
    async fn key_replaced_since_it_was_cached_is_refused() {
        let case = did_web_issuer_case(&[]).await;
        let (issuer, cached) = cached_issuer_document(&case).await;
        let (_, published) = did_web_signer(&JWK::generate_ed25519().unwrap(), &["assertionMethod"]);
        let mut published = serde_json::to_value(&published).unwrap();
        let vm = format!("{issuer}#key-2");
        published["id"] = json!(issuer);
        published["verificationMethod"][0]["id"] = json!(vm);
        published["verificationMethod"][0]["controller"] = json!(issuer);
        published["assertionMethod"] = json!([vm]);
        let client = client_with_published(vec![(issuer, cached, serde_json::from_value(published).unwrap())]).await;

        let err = verify_under(&client, &case.vp)
            .await
            .err()
            .expect("a signature by a key the published document no longer holds must be refused");

        assert!(err.contains("VC[0]") && !err.contains("is not listed"), "{err}");
    }
}
