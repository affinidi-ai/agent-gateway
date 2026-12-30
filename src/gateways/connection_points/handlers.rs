use affinidi_messaging_sdk::{ATM, protocols::oob_discovery::OOBDiscovery};
use affinidi_tdk_common::{TDKSharedState, profiles::TDKProfile, secrets_resolver::secrets::Secret};
use anyhow::Result;
use axum::{Extension, Json, extract::Path, http::StatusCode, response::IntoResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info, warn};

use super::filesystem::ConnectionPointStore;
use super::types::ConnectionPointDidMethod;
use super::types::{ConnectionPointView, GatewayConnectionPoint};
use super::ws_listener::ConnectionPointListenerManager;
use crate::auth_manager::pat::PatResourceScope;
use crate::gateways::filesystem::GatewayStore;
use crate::gateways::types::{Gateway, GatewayRole, GatewayType};
use crate::identity::VCIssuer;
use crate::mediators::filesystem::MediatorStore;
use crate::mediators::utils::set_acl_to_allow_everything_and_more;
use crate::messages::MessageType;
use crate::surfaces::AgentSurfaceStore;
use crate::tenancy::{PatTenantContext, ResourceKind, can_access, can_mutate, can_reference, scope_allows_resource};

/// Generates a `did:webvh` identity for a connection point.
///
/// Creates a birth log entry (`did.jsonl`), persists it to
/// `{storage_path}/{connection_point_id}/did.jsonl`, and returns the
/// canonical `did:webvh:<SCID>:<domain>:connection-points:<uuid>` DID, the
/// generated secret set, and the parallel `did:web` document for
/// `.well-known` resolution.
///
#[cfg(feature = "didwebvh")]
pub async fn generate_connection_point_identity_webvh(
    connection_point_id: &str,
    domain: &str,
    storage_path: &std::path::Path,
    mediator_url: &str,
    log_storage: Option<std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    identity_store: Option<std::sync::Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>,
) -> Result<(String, Vec<Secret>, serde_json::Value)> {
    use crate::identity::didwebvh::create::{create_webvh_did, extract_public_jwk, strip_jwk_private_key};
    use affinidi_tdk_common::secrets_resolver::secrets::SecretMaterial;

    // Read before the first await: a test override is per thread.
    let signing_algorithm = crate::identity::didcomm_signing::configured();
    let cp_keys_path = storage_path.join(connection_point_id);
    tokio::fs::create_dir_all(&cp_keys_path).await?;

    let safe_domain = domain.replace(':', "%3A");
    let placeholder_did = format!("did:webvh:{{SCID}}:{}:connection-points:{}", safe_domain, connection_point_id);

    // --- 1. Generate key material (Ed25519 + X25519 + P-256) ---
    let mut ed25519_secret = affinidi_tdk_common::secrets_resolver::secrets::Secret::generate_ed25519(None, None);
    let mut x25519_secret = affinidi_tdk_common::secrets_resolver::secrets::Secret::generate_x25519(None, None)
        .map_err(|e| anyhow::anyhow!("Failed to generate X25519 key: {:?}", e))?;
    let mut p256_secret = affinidi_tdk_common::secrets_resolver::secrets::Secret::generate_p256(None, None)
        .map_err(|e| anyhow::anyhow!("Failed to generate P-256 key: {:?}", e))?;

    ed25519_secret.id = format!("{}#key-1", placeholder_did);
    x25519_secret.id = format!("{}#key-2", placeholder_did);
    p256_secret.id = format!("{}#key-3", placeholder_did);

    // --- 2. Extract Ed25519 JWK ---
    let ed25519_jwk_value = match &ed25519_secret.secret_material {
        SecretMaterial::JWK(jwk) => {
            serde_json::to_value(jwk).map_err(|e| anyhow::anyhow!("Failed to serialize JWK: {}", e))?
        }
        _ => return Err(anyhow::anyhow!("Ed25519 secret is not a JWK")),
    };
    let ed25519_pub_jwk = strip_jwk_private_key(&ed25519_jwk_value);

    // --- 3. Extract X25519 and P-256 public JWKs for the DID document ---
    let x25519_pub_jwk = extract_public_jwk(&x25519_secret)?;
    let p256_pub_jwk = extract_public_jwk(&p256_secret)?;

    // --- 4. Build DID document JSON with {SCID} placeholder ---
    let mut did_document_json = serde_json::json!({
        "id": placeholder_did,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [
            {
                "id": format!("{}#key-1", placeholder_did),
                "type": "JsonWebKey2020",
                "controller": placeholder_did,
                "publicKeyJwk": ed25519_pub_jwk
            },
            {
                "id": format!("{}#key-2", placeholder_did),
                "type": "JsonWebKey2020",
                "controller": placeholder_did,
                "publicKeyJwk": x25519_pub_jwk
            },
            {
                "id": format!("{}#key-3", placeholder_did),
                "type": "JsonWebKey2020",
                "controller": placeholder_did,
                "publicKeyJwk": p256_pub_jwk
            }
        ],
        "authentication": [format!("{}#key-1", placeholder_did)],
        "assertionMethod": [format!("{}#key-1", placeholder_did)],
        "keyAgreement": [
            format!("{}#key-2", placeholder_did),
            format!("{}#key-3", placeholder_did)
        ],
        "service": [{
            "id": format!("{}#service", placeholder_did),
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{
                "uri": mediator_url,
                "accept": ["didcomm/v2"],
                "routingKeys": []
            }]
        }]
    });
    let ml_dsa_87_secret = crate::identity::didcomm_signing::add_ml_dsa_87_key(
        &mut did_document_json,
        &placeholder_did,
        signing_algorithm,
    )?;
    let mut ml_kem_secrets = crate::identity::key_agreement::add_ml_kem_keys(
        &mut did_document_json,
        &placeholder_did,
        4,
        crate::identity::key_agreement::configured(),
    )?;

    // --- 5. Create DID:webvh via shared helper ---
    let base_url = crate::identity::didwebvh::base_url_for_domain(domain);
    let result = create_webvh_did(&ed25519_jwk_value, did_document_json, &base_url).await?;

    let final_did = result.final_did;
    let scid = result.scid;
    let log_entry_json = result.log_entry_json;
    let signed_entry = result.signed_entry;

    // --- 6. Persist birth log to {cp_id}/did.jsonl ---
    crate::storage::did_artifacts::write_did_log_raw(&cp_keys_path, &log_entry_json).await?;

    if let Some(storage) = log_storage
        && let Err(e) = storage
            .append_raw(&final_did, &log_entry_json)
            .await
    {
        warn!("Failed to register connection point DID in log storage: {}", e);
    }

    // --- 7. Update secret IDs to reference the final DID ---
    ed25519_secret.id = format!("{}#key-1", final_did);
    x25519_secret.id = format!("{}#key-2", final_did);
    p256_secret.id = format!("{}#key-3", final_did);
    crate::identity::key_agreement::repoint(&mut ml_kem_secrets, &final_did);
    let mut secrets = vec![ed25519_secret, x25519_secret, p256_secret];
    secrets.append(&mut ml_kem_secrets);
    if let Some(mut secret) = ml_dsa_87_secret {
        secret.id = format!("{final_did}#{}", crate::identity::didcomm_signing::ML_DSA_87_FRAGMENT);
        secrets.push(secret);
    }

    for (i, secret) in secrets.iter().enumerate() {
        let secret_json = serde_json::to_string_pretty(secret)?;
        crate::encryption::secret_file::write_secret_file(&cp_keys_path.join(format!("key_{}.json", i)), &secret_json)
            .await?;
    }

    // --- 8. Persist identity record to DidWebVhIdentityStore ---
    if let Some(id_store) = identity_store {
        use crate::identity::didwebvh::generate_random_dna;
        use crate::identity::didwebvh::identity_manager::DidWebVhIdentity;
        use crate::identity::didwebvh::types::KeyPair;

        let ed25519_key_pair = KeyPair {
            public_key: ed25519_pub_jwk.clone(),
            private_key: ed25519_jwk_value.clone(),
            key_type: "Ed25519".to_string(),
        };

        let id = uuid::Uuid::new_v4();
        let now = chrono::Utc::now();
        let agent_dna = generate_random_dna(&scid);
        let mut metadata = std::collections::HashMap::new();
        if let Ok(dna_value) = serde_json::to_value(&agent_dna) {
            metadata.insert("agentDNA".to_string(), dna_value);
        }
        metadata.insert("connection_point_id".to_string(), serde_json::Value::String(connection_point_id.to_string()));

        let identity = DidWebVhIdentity {
            pending_key_pair: None,
            id,
            did: final_did.clone(),
            key_pair: Some(ed25519_key_pair),
            version: 1,
            created_at: now,
            updated_at: now,
            metadata,
            active: true,
        };

        if let Err(e) = id_store
            .create(identity)
            .await
        {
            warn!("Failed to persist connection point identity to store: {}", e);
        }
    }

    // --- 9. Generate parallel did:web document ---
    let state_json = serde_json::to_string(&signed_entry.state)?;
    let state_doc: serde_json::Value = serde_json::from_str(&state_json)?;
    let parallel_doc = crate::identity::didwebvh::generate_parallel_did_web(&state_doc, &final_did, &scid);

    // Save did.json so the legacy /did.json route still resolves
    let did_doc_json = serde_json::to_string_pretty(&parallel_doc)?;
    crate::storage::did_artifacts::write_did_document(&cp_keys_path, &did_doc_json).await?;

    info!("Generated connection point did:webvh: {}", final_did);
    info!("  Service endpoint (mediator): {}", mediator_url);

    // Return state_doc (did:webvh-keyed) for ATM resolver caching — not parallel_doc.
    // The parallel_doc uses did:web: key IDs which would mismatch the did:webvh: secret IDs.
    Ok((final_did, secrets, state_doc))
}

/// Dispatcher that generates a connection point identity using the specified DID method.
pub async fn generate_connection_point_identity(
    connection_point_id: &str,
    domain: &str,
    storage_path: &std::path::Path,
    mediator_url: &str,
    did_method: &ConnectionPointDidMethod,
    #[cfg(feature = "didwebvh")] log_storage: Option<std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    #[cfg(feature = "didwebvh")] identity_store: Option<
        std::sync::Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>,
    >,
) -> Result<(String, Vec<Secret>, serde_json::Value)> {
    match did_method {
        #[cfg(feature = "didwebvh")]
        ConnectionPointDidMethod::Webvh => {
            generate_connection_point_identity_webvh(
                connection_point_id,
                domain,
                storage_path,
                mediator_url,
                log_storage,
                identity_store,
            )
            .await
        }
        ConnectionPointDidMethod::Web => {
            generate_connection_point_identity_web(connection_point_id, domain, storage_path, mediator_url).await
        }
        ConnectionPointDidMethod::Peer => {
            generate_connection_point_identity_peer(connection_point_id, storage_path, mediator_url).await
        }
    }
}
/// Generates a `did:web` identity for a connection point.
/// Creates 2 key pairs (Ed25519 for verification, X25519 for key agreement)
/// and a W3C DID document with DIDComm service endpoint.
pub async fn generate_connection_point_identity_web(
    connection_point_id: &str,
    domain: &str,
    storage_path: &std::path::Path,
    mediator_url: &str,
) -> Result<(String, Vec<Secret>, serde_json::Value)> {
    generate_connection_point_identity_web_with(
        connection_point_id,
        domain,
        storage_path,
        mediator_url,
        crate::identity::key_agreement::configured(),
    )
    .await
}

pub(crate) async fn generate_connection_point_identity_web_with(
    connection_point_id: &str,
    domain: &str,
    storage_path: &std::path::Path,
    mediator_url: &str,
    key_agreement: crate::identity::key_agreement::KeyAgreementAlgorithm,
) -> Result<(String, Vec<Secret>, serde_json::Value)> {
    // Read before the first await: a test override is per thread.
    let signing_algorithm = crate::identity::didcomm_signing::configured();
    let cp_keys_path = storage_path.join(connection_point_id);
    tokio::fs::create_dir_all(&cp_keys_path).await?;

    let safe_domain = domain.replace(':', "%3A");
    let did = format!("did:web:{}:connection-points:{}", safe_domain, connection_point_id);

    info!("Generating connection point did:web: {}", did);
    info!("  Service endpoint (mediator): {}", mediator_url);

    // Generate 2 key pairs: Ed25519 (verification) + X25519 (key agreement / DIDComm)
    let mut v_key = Secret::generate_ed25519(None, None);
    let mut e_key =
        Secret::generate_x25519(None, None).map_err(|e| anyhow::anyhow!("Failed to generate X25519 key: {:?}", e))?;

    v_key.id = format!("{}#key-1", did);
    e_key.id = format!("{}#key-2", did);

    // Build DID document
    let mut did_document = build_did_web_document(&did, &[v_key.clone(), e_key.clone()], mediator_url)?;
    let ml_dsa_87_secret =
        crate::identity::didcomm_signing::add_ml_dsa_87_key(&mut did_document, &did, signing_algorithm)?;
    let mut ml_kem_secrets =
        crate::identity::key_agreement::add_ml_kem_keys(&mut did_document, &did, 3, key_agreement)?;

    let mut secrets = vec![v_key, e_key];
    secrets.append(&mut ml_kem_secrets);
    secrets.extend(ml_dsa_87_secret);

    // Save secrets to disk
    for (i, secret) in secrets.iter().enumerate() {
        let secret_json = serde_json::to_string_pretty(&secret)?;
        crate::encryption::secret_file::write_secret_file(&cp_keys_path.join(format!("key_{}.json", i)), &secret_json)
            .await?;
    }

    // Save DID document to disk
    let did_doc_json = serde_json::to_string_pretty(&did_document)?;
    crate::storage::did_artifacts::write_did_document(&cp_keys_path, &did_doc_json).await?;

    info!("Generated connection point did:web: {}", did);

    Ok((did, secrets, did_document))
}

/// Generates a `did:peer` identity for a connection point.
///
/// Creates 2 key pairs (Ed25519 for verification, X25519 for key agreement)
/// following the same pattern as trust registry peer identities.
pub async fn generate_connection_point_identity_peer(
    connection_point_id: &str,
    storage_path: &std::path::Path,
    mediator_url: &str,
) -> Result<(String, Vec<Secret>, serde_json::Value)> {
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint};

    let cp_keys_path = storage_path.join(connection_point_id);
    tokio::fs::create_dir_all(&cp_keys_path).await?;

    // Generate 2 key pairs: Ed25519 for verification, X25519 for key agreement (DIDComm)
    let mut v_key = Secret::generate_ed25519(None, None);
    let mut e_key =
        Secret::generate_x25519(None, None).map_err(|e| anyhow::anyhow!("Failed to generate X25519 key: {:?}", e))?;

    info!("Generating connection point did:peer for: {}", connection_point_id);
    info!("  Service endpoint (mediator): {}", mediator_url);

    let v_multibase = v_key
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get V multibase: {:?}", e))?;
    let e_multibase = e_key
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get E multibase: {:?}", e))?;

    let keys = vec![
        PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, v_multibase),
        PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, e_multibase),
    ];
    let services = vec![PeerService {
        id: None,
        type_: "dm".into(),
        endpoint: PeerServiceEndpoint::Uri(mediator_url.to_string()),
    }];

    let (peer_did, _) = DID::generate_peer(&keys, Some(&services))
        .map_err(|e| anyhow::anyhow!("Failed to generate did:peer: {:?}", e))?;

    let did_str = peer_did.to_string();

    // Update secret IDs to reference the DID
    v_key.id = format!("{}#key-1", did_str);
    e_key.id = format!("{}#key-2", did_str);

    let did_document = peer_did
        .resolve()
        .map_err(|e| anyhow::anyhow!("Failed to resolve did:peer document: {:?}", e))?;
    let did_document = serde_json::to_value(&did_document)
        .map_err(|e| anyhow::anyhow!("Failed to serialize did:peer document: {}", e))?;

    let secrets = vec![v_key, e_key];

    // Save secrets to disk
    for (i, secret) in secrets.iter().enumerate() {
        let secret_json = serde_json::to_string_pretty(&secret)?;
        crate::encryption::secret_file::write_secret_file(&cp_keys_path.join(format!("key_{}.json", i)), &secret_json)
            .await?;
    }

    // Save DID document to disk
    let did_doc_json = serde_json::to_string_pretty(&did_document)?;
    crate::storage::did_artifacts::write_did_document(&cp_keys_path, &did_doc_json).await?;

    info!("Generated connection point did:peer: {}", did_str);

    Ok((did_str, secrets, did_document))
}

/// Builds a W3C compliant DID document for did:web from generated secrets.
/// Uses P-256 (verification) + secp256k1 (key agreement).
fn build_did_web_document(
    did: &str,
    secrets: &[Secret],
    mediator_url: &str,
) -> Result<serde_json::Value> {
    let mut public_jwks = Vec::new();

    for secret in secrets {
        if let affinidi_tdk_common::secrets_resolver::secrets::SecretMaterial::JWK(jwk) = &secret.secret_material {
            let mut jwk_value =
                serde_json::to_value(jwk).map_err(|e| anyhow::anyhow!("Failed to serialize JWK: {}", e))?;
            if let Some(obj) = jwk_value.as_object_mut() {
                obj.remove("d");
            }
            public_jwks.push(jwk_value);
        } else {
            return Err(anyhow::anyhow!("Secret is not a JWK"));
        }
    }

    let did_document = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1"
        ],
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{}#key-1", did),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": public_jwks[0]
            },
            {
                "id": format!("{}#key-2", did),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": public_jwks[1]
            }
        ],
        "authentication": [format!("{}#key-1", did)],
        "assertionMethod": [format!("{}#key-1", did)],
        "keyAgreement": [format!("{}#key-2", did)],
        "service": [{
            "id": format!("{}#service", did),
            "type": ["DIDCommMessaging"],
            "serviceEndpoint": [{
                "uri": mediator_url,
                "accept": ["didcomm/v2"],
                "routingKeys": []
            }]
        }]
    });

    Ok(did_document)
}

/// Loads secrets for a connection point from disk
pub async fn load_connection_point_secrets(
    connection_point_id: &str,
    storage_path: &std::path::Path,
) -> Result<Vec<Secret>> {
    // storage_path is already the connection_points keys directory, just add the ID
    let cp_keys_path = storage_path.join(connection_point_id);

    let mut secrets = vec![];

    // Load all key files dynamically (did:peer uses 2 keys, did:webvh uses 3)
    for i in 0.. {
        let key_file = cp_keys_path.join(format!("key_{}.json", i));
        let Some(content) = crate::encryption::secret_file::read_secret_file(&key_file).await? else {
            break;
        };
        let secret: Secret = serde_json::from_str(&content)?;
        secrets.push(secret);
    }

    if secrets.is_empty() {
        return Err(anyhow::anyhow!("No key files found in {:?}", cp_keys_path));
    }

    Ok(secrets)
}

/// Request body for creating a connection point
#[derive(Debug, Deserialize)]
pub struct CreateConnectionPointRequest {
    pub gateway_id: String,
    pub mediator_id: String,
    pub name: String,
    pub description: String,
    pub expiry_seconds: Option<u64>,
    /// Secret required for accepting the OOB invitation
    pub secret: String,
    #[serde(default)]
    pub did_method: Option<ConnectionPointDidMethod>,
    /// Stop after minting the Connection Point DID and the permanent DID of the
    /// pairing, before the first mediator call, so the mediator can admit both.
    /// The invitation is opened by `POST /v1/connection-points/{id}/continue`.
    #[serde(default)]
    pub await_mediator_access: bool,
}

/// Response for connection point creation
#[derive(Debug, Serialize)]
pub struct CreateConnectionPointResponse {
    pub connection_point: ConnectionPointView,
    /// Present while the connection point waits for its mediator to admit its DIDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediator_access: Option<crate::gateways::mediator_access::MediatorAccess>,
}

/// The DIDs a paused connection point waits for: its own and the permanent DID it
/// reserved for the paired gateway.
fn connection_point_access(
    connection_point: &GatewayConnectionPoint,
    mediator_did: &str,
    mediator_name: String,
) -> crate::gateways::mediator_access::MediatorAccess {
    use crate::gateways::mediator_access::{AwaitedDid, DidRole, MediatorAccess};
    let mut dids = vec![AwaitedDid {
        role: DidRole::ConnectionPoint,
        did: connection_point
            .connection_point_did
            .clone(),
        mediator_did: mediator_did.to_string(),
        mediator_name: String::new(),
    }];
    if let Some(reserved) = &connection_point.reserved_permanent {
        dids.push(AwaitedDid {
            role: DidRole::Permanent,
            did: reserved.did.clone(),
            mediator_did: reserved.mediator_did.clone(),
            mediator_name: String::new(),
        });
    }
    MediatorAccess {
        mediator_did: mediator_did.to_string(),
        mediator_name,
        dids,
        expires_at: connection_point.recorded_expires_at(),
    }
}

/// The DID document of a stored connection point identity, as its generator
/// returned it: the `did:webvh` log's current state, else `did.json`.
pub async fn load_connection_point_did_document(
    connection_point_id: &str,
    storage_path: &std::path::Path,
    did_method: &ConnectionPointDidMethod,
) -> Option<serde_json::Value> {
    let directory = storage_path.join(connection_point_id);
    #[cfg(feature = "didwebvh")]
    if *did_method == ConnectionPointDidMethod::Webvh {
        let log = crate::storage::did_artifacts::read_did_log_raw(&directory)
            .await
            .ok()
            .flatten()?;
        let entry: serde_json::Value = serde_json::from_str(
            log.lines()
                .rev()
                .find(|line| !line.trim().is_empty())?,
        )
        .ok()?;
        return entry.get("state").cloned();
    }
    #[cfg(not(feature = "didwebvh"))]
    let _ = did_method;
    let document = crate::storage::did_artifacts::read_did_document(&directory)
        .await
        .ok()
        .flatten()?;
    serde_json::from_str(&document).ok()
}

fn tenant_context(context: &Option<Extension<PatTenantContext>>) -> Option<&PatTenantContext> {
    context
        .as_ref()
        .map(|Extension(context)| context)
}

fn resource_scope(scope: &Option<Extension<PatResourceScope>>) -> Option<&PatResourceScope> {
    scope
        .as_ref()
        .map(|Extension(scope)| scope)
}

/// `/v1/connection-points/*` serves `gateways.*`, which never reaches a payment
/// gateway, so a payment gateway's connection points answer like missing ones.
fn connection_point_allowed(
    connection_point: &GatewayConnectionPoint,
    gateway: &Gateway,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    gateway.role != GatewayRole::Payment
        && can_access(gateway.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(
            resource_scope(scope),
            tenant_context(context),
            ResourceKind::ConnectionPoints,
            &connection_point.id,
        )
}

/// May this caller change or delete the connection point? A connection point takes
/// its ownership from its gateway, so this requires [`can_mutate`] on the gateway
/// and a resource scope that matches the connection point id.
fn connection_point_writable(
    connection_point: &GatewayConnectionPoint,
    gateway: &Gateway,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_mutate(gateway.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(
            resource_scope(scope),
            tenant_context(context),
            ResourceKind::ConnectionPoints,
            &connection_point.id,
        )
}

async fn load_accessible_connection_point<S: ConnectionPointStore>(
    store: &S,
    gateway_store: &crate::gateways::FileSystemGatewayStore,
    id: &str,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
    mutation: bool,
) -> Result<(GatewayConnectionPoint, Gateway), (StatusCode, String)> {
    let connection_point = store
        .get(id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get connection point: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Connection point not found".to_string()))?;
    let gateway = gateway_store
        .get(&connection_point.gateway_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get parent gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Connection point not found".to_string()))?;
    if !connection_point_allowed(&connection_point, &gateway, context, scope) {
        return Err((StatusCode::NOT_FOUND, "Connection point not found".to_string()));
    }
    if mutation && !connection_point_writable(&connection_point, &gateway, context, scope) {
        return Err((StatusCode::FORBIDDEN, "Connection point not accessible".to_string()));
    }
    Ok((connection_point, gateway))
}

/// Loads a User connection point for the by-id routes that return or change the record: get,
/// use, update, exposed-surfaces, reconnect, mediator-access and continue. They answer 404 for
/// a System point, as the lists leave it out: a System point is the gateway's own, and a paused
/// acceptance's temporary point holds the inviter's invitation URL and secret.
async fn load_user_connection_point<S: ConnectionPointStore>(
    store: &S,
    gateway_store: &crate::gateways::FileSystemGatewayStore,
    id: &str,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
    mutation: bool,
) -> Result<(GatewayConnectionPoint, Gateway), (StatusCode, String)> {
    let (connection_point, gateway) =
        load_accessible_connection_point(store, gateway_store, id, context, scope, mutation).await?;
    if connection_point.cp_type != super::types::ConnectionPointType::User {
        return Err((StatusCode::NOT_FOUND, "Connection point not found".to_string()));
    }
    Ok((connection_point, gateway))
}

/// List all connection points
pub async fn list_connection_points<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<ConnectionPointView>>, (StatusCode, String)> {
    let connection_points = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list connection points: {}", e)))?;

    // Filter to only show User type connection points
    let gateways = gateway_store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list parent gateways: {}", e)))?;
    let gateways: std::collections::HashMap<_, _> = gateways
        .into_iter()
        .map(|gateway| (gateway.id.clone(), gateway))
        .collect();
    let user_connection_points: Vec<ConnectionPointView> = connection_points
        .into_iter()
        .filter(|cp| {
            cp.cp_type == super::types::ConnectionPointType::User
                && gateways
                    .get(&cp.gateway_id)
                    .is_some_and(|gateway| connection_point_allowed(cp, gateway, &context, &scope))
        })
        .map(ConnectionPointView::from)
        .collect();

    Ok(Json(user_connection_points))
}

/// List connection points for a specific gateway
pub async fn list_gateway_connection_points<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(gateway_id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<ConnectionPointView>>, (StatusCode, String)> {
    let gateway = gateway_store
        .get(&gateway_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Gateway not found".to_string()))?;
    if !can_access(gateway.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::NOT_FOUND, "Gateway not found".to_string()));
    }
    let connection_points = store
        .list_by_gateway(&gateway_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list connection points: {}", e)))?;

    // Filter to only show User type connection points
    let user_connection_points: Vec<ConnectionPointView> = connection_points
        .into_iter()
        .filter(|cp| {
            cp.cp_type == super::types::ConnectionPointType::User
                && connection_point_allowed(cp, &gateway, &context, &scope)
        })
        .map(ConnectionPointView::from)
        .collect();

    Ok(Json(user_connection_points))
}

/// Get a connection point by ID
pub async fn get_connection_point<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<ConnectionPointView>, (StatusCode, String)> {
    let (connection_point, _) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, false).await?;

    Ok(Json(connection_point.into()))
}

/// An error answer of connection point creation, with the seconds a client
/// should wait before asking again when the failure is temporary.
pub struct CreateError {
    status: StatusCode,
    message: String,
    retry_after_secs: Option<u32>,
    /// A structured answer, sent as JSON instead of `message`.
    body: Option<serde_json::Value>,
}

impl From<(StatusCode, String)> for CreateError {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self {
            status,
            message,
            retry_after_secs: None,
            body: None,
        }
    }
}

impl From<super::did_reach::DidMethodUnreachable> for CreateError {
    fn from(refusal: super::did_reach::DidMethodUnreachable) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: refusal.message(),
            retry_after_secs: None,
            body: Some(refusal.to_json()),
        }
    }
}

impl From<crate::mediators::handlers::DirectoryResolveError> for CreateError {
    fn from(error: crate::mediators::handlers::DirectoryResolveError) -> Self {
        let (status, message, retry_after_secs) = error.into_parts();
        Self {
            status,
            message,
            retry_after_secs,
            body: None,
        }
    }
}

impl IntoResponse for CreateError {
    fn into_response(self) -> axum::response::Response {
        if let Some(body) = self.body {
            return (self.status, Json(body)).into_response();
        }
        match self.retry_after_secs {
            Some(secs) => {
                (self.status, [(axum::http::header::RETRY_AFTER, secs.to_string())], self.message).into_response()
            }
            None => (self.status, self.message).into_response(),
        }
    }
}

/// The base endpoint of `mediator`, the DID document's service endpoint
/// (authoritative scheme, host and port) before the `https://` URL derived from its
/// DID, once a `did_method` DID on `did_domain` is known to be able to sign in to it.
fn reachable_mediator_endpoint(
    mediator: &crate::mediators::types::Mediator,
    did_method: &ConnectionPointDidMethod,
    did_domain: &str,
) -> Result<String, CreateError> {
    let endpoint = resolve_mediator_endpoint(&mediator.did, mediator.did_document.as_ref()).map_err(|e| {
        error!("Failed to extract mediator URL: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to extract mediator URL: {}", e))
    })?;
    super::did_reach::check_did_method_reach(did_method, did_domain, &[endpoint.as_str()]).map_err(|refusal| {
        warn!(
            did_method = refusal.did_method,
            did_host = %refusal.did_host,
            mediator_host = refusal.mediator_host.as_deref().unwrap_or("any"),
            "Refusing a connection point whose DIDs the mediator can't resolve"
        );
        CreateError::from(refusal)
    })?;
    Ok(endpoint)
}

/// Create a new connection point (OOB invitation)
pub async fn create_connection_point<P: ConnectionPointStore + 'static, G: GatewayStore, M: MediatorStore + 'static>(
    Extension(pub_store): Extension<std::sync::Arc<P>>,
    Extension(gateway_store): Extension<std::sync::Arc<G>>,
    Extension(mediator_store): Extension<std::sync::Arc<M>>,
    Extension(_vc_issuer): Extension<std::sync::Arc<VCIssuer>>,
    Extension(_config): Extension<std::sync::Arc<crate::config::GatewayConfig>>,
    Extension(bootstrap_config): Extension<std::sync::Arc<crate::config::BootstrapConfig>>,
    Extension(network_config): Extension<std::sync::Arc<crate::config::NetworkConfig>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Extension(notif_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    #[cfg(feature = "didwebvh")] Extension(log_storage): Extension<
        Option<std::sync::Arc<dyn crate::storage::DidLogStorage>>,
    >,
    #[cfg(feature = "didwebvh")] Extension(identity_store): Extension<
        Option<std::sync::Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>,
    >,
    Extension(event_hook): Extension<Option<Arc<crate::event_hook::EventHook>>>,
    Extension(mediator_directory): Extension<Option<Arc<crate::event_hook::MediatorDirectory>>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut req): Json<CreateConnectionPointRequest>,
) -> Result<Json<CreateConnectionPointResponse>, CreateError> {
    crate::config::enforce_add("connections.connectionpoints")
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;
    info!(
        "Creating connection point for gateway '{}' with mediator '{}', name: '{}', expiry: {:?}s",
        req.gateway_id, req.mediator_id, req.name, req.expiry_seconds
    );

    // Verify the gateway exists and is a self gateway
    let gateway = gateway_store
        .get(&req.gateway_id)
        .await
        .map_err(|e| {
            error!("Failed to get gateway '{}': {}", req.gateway_id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get gateway: {}", e))
        })?
        .ok_or_else(|| {
            warn!("Gateway '{}' not found", req.gateway_id);
            (StatusCode::NOT_FOUND, "Gateway not found".to_string())
        })?;

    if gateway.gateway_type != GatewayType::SelfGateway {
        warn!(
            "Attempted to create connection point for non-self gateway: {} (type: {:?})",
            req.gateway_id, gateway.gateway_type
        );
        return Err((StatusCode::BAD_REQUEST, "Can only create connection points for self gateway".to_string()).into());
    }

    if !can_mutate(gateway.tenant_id.as_deref(), tenant_context(&context)) {
        return Err((StatusCode::FORBIDDEN, "Gateway is outside this token's permitted scope".to_string()).into());
    }

    info!("Gateway '{}' validated (DID: {})", gateway.name, gateway.did);

    // The new connection point id is checked against the resource scope before anything is stored
    let temp_cp_id = uuid::Uuid::new_v4().to_string();
    if !scope_allows_resource(
        resource_scope(&scope),
        tenant_context(&context),
        ResourceKind::ConnectionPoints,
        &temp_cp_id,
    ) {
        return Err(
            (StatusCode::FORBIDDEN, "Connection point is outside this token's permitted scope".to_string()).into()
        );
    }

    let domain = &network_config.did.domain;
    let did_method = req
        .did_method
        .take()
        .unwrap_or_default();

    let via_directory = crate::event_hook::is_directory_mediator_id(&req.mediator_id);
    let mediator = if via_directory {
        match crate::mediators::handlers::resolve_directory_mediator(
            mediator_store.as_ref(),
            mediator_directory.as_ref(),
            &req.mediator_id,
            gateway.tenant_id.as_deref(),
            &context,
            &scope,
        )
        .await?
        {
            crate::mediators::handlers::DirectoryMediator::Stored(mediator) => mediator,
            crate::mediators::handlers::DirectoryMediator::Pending(pending) => {
                // Refused before the directory mediator is stored, so a refusal leaves
                // no mediator record behind.
                reachable_mediator_endpoint(&pending, &did_method, domain)?;
                crate::mediators::handlers::store_pending_directory_mediator_detached(
                    mediator_store.clone(),
                    notif_store.clone(),
                    pending,
                    gateway.tenant_id.clone(),
                    context.clone(),
                )
                .await?
            }
        }
    } else {
        // Verify the mediator exists
        mediator_store
            .get(&req.mediator_id)
            .await
            .map_err(|e| {
                error!("Failed to get mediator '{}': {}", req.mediator_id, e);
                (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e))
            })?
            .ok_or_else(|| {
                warn!("Mediator '{}' not found", req.mediator_id);
                (StatusCode::NOT_FOUND, "Mediator not found".to_string())
            })?
    };
    req.mediator_id = mediator.id.clone();

    if !can_reference(gateway.tenant_id.as_deref(), mediator.tenant_id.as_deref())
        || !(via_directory
            || scope_allows_resource(
                resource_scope(&scope),
                tenant_context(&context),
                ResourceKind::Mediators,
                &mediator.id,
            ))
    {
        return Err((StatusCode::BAD_REQUEST, "Mediator reference is not accessible".to_string()).into());
    }

    info!("Mediator '{}' validated (DID: {})", mediator.name, mediator.did);

    let storage_path = std::path::Path::new(
        &bootstrap_config
            .storage_paths
            .connection_points,
    );

    // Before any DID is minted: a mediator elsewhere can't fetch a did:web or
    // did:webvh document from a loopback DID domain, so such a DID could never sign
    // in to it.
    let mediator_url = reachable_mediator_endpoint(&mediator, &did_method, domain)?;

    info!("Generating unique DID for connection point '{}'", req.name);
    let (connection_point_did, cp_secrets, did_document) = generate_connection_point_identity(
        &temp_cp_id,
        domain,
        storage_path,
        &mediator_url,
        &did_method,
        #[cfg(feature = "didwebvh")]
        log_storage.clone(),
        #[cfg(feature = "didwebvh")]
        identity_store.clone(),
    )
    .await
    .map_err(|e| {
        error!("Failed to generate connection point identity: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate connection point DID: {}", e))
    })?;

    info!("✓ Generated connection point DID: {}", connection_point_did);
    info!("✓ Generated {} key(s) for connection point", cp_secrets.len());

    let minted = crate::event_hook::ConnectionPointPayload::minted(
        &temp_cp_id,
        &req.name,
        &req.description,
        &req.gateway_id,
        &req.mediator_id,
        &mediator.did,
        &connection_point_did,
    );
    let creation = crate::event_hook::CreationGuard::start(event_hook.clone(), minted);

    // Calculate expiry time (default 24 hours if not specified)
    let expiry_seconds = req
        .expiry_seconds
        .unwrap_or(86400); // 24 hours default
    let expiry_duration = std::time::Duration::from_secs(expiry_seconds);
    let expires_at = Some(
        chrono::Utc::now()
            + chrono::Duration::try_seconds(expiry_seconds as i64)
                .unwrap_or_else(|| chrono::Duration::try_hours(24).unwrap()),
    );

    // The reserved DID's announcement fails until the record that reserves it is stored.
    let mut reservation = None;
    let reserved_permanent = if req.await_mediator_access {
        let permanent_cp_id = uuid::Uuid::new_v4().to_string();
        if !scope_allows_resource(
            resource_scope(&scope),
            tenant_context(&context),
            ResourceKind::ConnectionPoints,
            &permanent_cp_id,
        ) {
            return Err((
                StatusCode::FORBIDDEN,
                "Connection point is outside this token's permitted scope".to_string(),
            )
                .into());
        }
        let (permanent_did, _, _) = generate_connection_point_identity(
            &permanent_cp_id,
            domain,
            storage_path,
            &mediator_url,
            &did_method,
            #[cfg(feature = "didwebvh")]
            log_storage,
            #[cfg(feature = "didwebvh")]
            identity_store,
        )
        .await
        .map_err(|e| {
            error!("Failed to generate the permanent DID of the pairing: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate the permanent DID: {}", e))
        })?;
        info!("✓ Reserved permanent DID {} for the paired gateway", permanent_did);
        reservation = Some(crate::event_hook::CreationGuard::start(
            event_hook.clone(),
            crate::event_hook::ConnectionPointPayload::minted(
                &permanent_cp_id,
                &req.name,
                &req.description,
                &req.gateway_id,
                &req.mediator_id,
                &mediator.did,
                &permanent_did,
            ),
        ));
        Some(super::types::ReservedPermanent {
            cp_id: permanent_cp_id,
            did: permanent_did,
            mediator_id: req.mediator_id.clone(),
            mediator_did: mediator.did.clone(),
            consumed: false,
        })
    } else {
        None
    };

    let (oob_id, oob_url, oob_message) = if reserved_permanent.is_some() {
        info!("Pausing before the first mediator call until the mediator admits the new DIDs");
        (String::new(), String::new(), json!({}))
    } else {
        // Without a configured directory nothing is offered, so a provided record gets
        // neither the retry nor the "no longer offered" hint.
        let listing = match mediator_directory.as_ref() {
            Some(directory) => Some(
                directory
                    .listing(&mediator.did)
                    .await,
            ),
            None => None,
        };
        let first_call_retry = super::first_call_retry::applies_to(mediator.provided, listing)
            .then(super::first_call_retry::FirstCallRetry::current);
        let no_longer_offered = super::first_call_retry::no_longer_offered(mediator.provided, listing);

        let oob_result = create_oob_invitation(
            &mediator_url,
            &mediator.did,
            &connection_point_did,
            &req.name,
            &req.description,
            cp_secrets.clone(),
            Some(did_document),
            mediator.did_document.clone(),
            Some(expiry_duration),
            first_call_retry,
        )
        .await;

        oob_result.map_err(|e| {
            error!("Failed to create OOB invitation: {}", e);
            let hint = if no_longer_offered {
                warn!("The mediator is no longer offered by the mediator directory; its first call was not retried");
                " (the mediator is no longer offered by the directory)"
            } else {
                ""
            };

            warn!("Keys NOT cleaned up for debugging - ID: {}", temp_cp_id);

            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create OOB invitation: {e}{hint}"))
        })?
    };

    let mut connection_point = GatewayConnectionPoint::new(
        req.gateway_id,
        req.mediator_id,
        connection_point_did,
        req.name,
        req.description,
        oob_id,
        oob_url,
        oob_message,
        expires_at,
        super::types::ConnectionPointType::User,
        req.secret,
    );

    // Override the generated ID with our temp_cp_id to match where keys were stored
    connection_point.id = temp_cp_id;
    connection_point.mediator_did = Some(mediator.did.clone());
    connection_point.awaiting_mediator_access = reserved_permanent.is_some();
    connection_point.reserved_permanent = reserved_permanent;

    // Apply DID method preference
    connection_point.did_method = did_method;

    debug!("Creating connection point with ID: {}", connection_point.id);

    let provided_lock = if mediator.provided {
        Some(crate::mediators::handlers::lock_did(&mediator.did).await)
    } else {
        None
    };
    if mediator_store
        .get(&connection_point.mediator_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .is_none()
    {
        return Err((StatusCode::NOT_FOUND, "Mediator not found".to_string()).into());
    }

    let saved = crate::event_hook::ConnectionPointPayload::from_record(&connection_point, Some(&mediator.did));
    let record = connection_point.clone();
    let store = pub_store.clone();
    creation
        .complete(
            async move {
                let _held_until_saved = provided_lock;
                let stored = store.create(&record).await;
                // Handed over on the write's own task, so a cancelled request cannot report
                // the reserved DID failed while its record is stored.
                if stored.is_ok()
                    && let Some(reservation) = reservation
                {
                    reservation.hand_over();
                }
                stored
            },
            saved,
        )
        .await
        .map_err(|e| {
            error!("Failed to create connection point: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create connection point: {}", e))
        })?;

    if connection_point.awaiting_mediator_access {
        info!("Connection point {} saved, waiting for mediator access", connection_point.id);
        let mediator_access = connection_point_access(&connection_point, &mediator.did, mediator.name.clone());
        return Ok(Json(CreateConnectionPointResponse {
            connection_point: ConnectionPointView::with_secret(connection_point),
            mediator_access: Some(mediator_access),
        }));
    }

    open_listener(&connection_point, &listener_manager, &mediator.did, &mediator_url, bootstrap_config).await;

    Ok(Json(CreateConnectionPointResponse {
        connection_point: ConnectionPointView::with_secret(connection_point),
        mediator_access: None,
    }))
}

/// Starts the listener of a connection point whose invitation is open and
/// reports its creation to the integrations.
async fn open_listener(
    connection_point: &GatewayConnectionPoint,
    listener_manager: &ConnectionPointListenerManager,
    mediator_did: &str,
    mediator_url: &str,
    bootstrap_config: Arc<crate::config::BootstrapConfig>,
) {
    info!(
        "Connection point created successfully: ID={}, Gateway={}, Mediator={}, OOB_ID={}, URL={}",
        connection_point.id,
        connection_point.gateway_id,
        connection_point.mediator_id,
        connection_point.oob_id,
        connection_point.oob_url
    );

    info!("Starting WebSocket listener for connection point '{}'", connection_point.name);
    if let Err(e) = listener_manager
        .start_listener(connection_point, mediator_did.to_string(), mediator_url.to_string(), bootstrap_config)
        .await
    {
        error!("Failed to start WebSocket listener for connection point '{}': {}", connection_point.name, e);
        warn!("Connection point created but WebSocket listener failed to start - manual intervention may be required");
    } else {
        info!("✓ WebSocket listener started successfully for connection point '{}'", connection_point.name);
    }

    crate::integrations::trigger_connection_point_created(connection_point);
}

/// The DIDs a paused connection point waits for, for the dashboard to show again.
pub async fn get_connection_point_mediator_access<S: ConnectionPointStore, M: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(mediator_store): Extension<std::sync::Arc<M>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<crate::gateways::mediator_access::MediatorAccess>, (StatusCode, String)> {
    let (connection_point, _) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, false).await?;
    if !connection_point.awaiting_mediator_access {
        return Err((StatusCode::NOT_FOUND, "Connection point is not waiting for mediator access".to_string()));
    }
    let mediator_did = connection_point
        .mediator_did
        .clone()
        .unwrap_or_default();
    let name = crate::gateways::mediator_access::mediator_name(mediator_store.as_ref(), &mediator_did).await;
    Ok(Json(connection_point_access(&connection_point, &mediator_did, name)))
}

/// Continues a connection point paused for mediator access: once the mediator
/// admits its DID and the reserved permanent DID, opens its inbox, creates its
/// invitation and starts its listener.
pub async fn continue_connection_point<P: ConnectionPointStore + 'static, M: MediatorStore + 'static>(
    Extension(store): Extension<std::sync::Arc<P>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(mediator_store): Extension<std::sync::Arc<M>>,
    Extension(bootstrap_config): Extension<std::sync::Arc<crate::config::BootstrapConfig>>,
    Extension(network_config): Extension<std::sync::Arc<crate::config::NetworkConfig>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<CreateConnectionPointResponse>, crate::gateways::mediator_access::ContinueError> {
    use crate::gateways::mediator_access::{ContinueError, require_admitted};

    load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;
    let _continuing = crate::gateways::mediator_access::lock(&id).await;
    let (mut connection_point, _) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;
    if !connection_point.awaiting_mediator_access {
        return Ok(Json(CreateConnectionPointResponse {
            connection_point: connection_point.into(),
            mediator_access: None,
        }));
    }
    let now = chrono::Utc::now();
    let expires_at = connection_point
        .recorded_expires_at()
        .unwrap_or(now);
    let lifetime = (expires_at - now)
        .to_std()
        .map_err(|_| (StatusCode::GONE, "The invitation has expired; create a new connection point".to_string()))?;

    let mediator = mediator_store
        .get(&connection_point.mediator_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    let storage_path = std::path::PathBuf::from(
        &bootstrap_config
            .storage_paths
            .connection_points,
    );

    let access = connection_point_access(&connection_point, &mediator.did, mediator.name.clone());
    let reserved_cp_id = connection_point
        .reserved_permanent
        .as_ref()
        .map(|reserved| reserved.cp_id.clone());
    for awaited in &access.dids {
        let key_id = match awaited.role {
            crate::gateways::mediator_access::DidRole::Permanent => reserved_cp_id
                .clone()
                .unwrap_or_default(),
            _ => connection_point.id.clone(),
        };
        let secrets = load_connection_point_secrets(&key_id, &storage_path)
            .await
            .map_err(|e| {
                ContinueError::Failed(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load keys: {e}"))
            })?;
        require_admitted(awaited, secrets, mediator.did_document.clone(), &network_config.did.domain).await?;
    }
    info!("✓ The mediator admits every DID of connection point {}", connection_point.id);

    let mediator_url = resolve_mediator_endpoint(&mediator.did, mediator.did_document.as_ref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to extract mediator URL: {}", e)))?;
    let secrets = load_connection_point_secrets(&connection_point.id, &storage_path)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load keys: {e}")))?;
    let did_document =
        load_connection_point_did_document(&connection_point.id, &storage_path, &connection_point.did_method).await;
    let (oob_id, oob_url, oob_message) = create_oob_invitation(
        &mediator_url,
        &mediator.did,
        &connection_point.connection_point_did,
        &connection_point.name,
        &connection_point.description,
        secrets,
        did_document,
        mediator.did_document.clone(),
        Some(lifetime),
        None,
    )
    .await
    .map_err(|e| {
        error!("Failed to create OOB invitation: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create OOB invitation: {e}"))
    })?;

    connection_point.oob_id = oob_id;
    connection_point.oob_url = oob_url;
    connection_point.oob_message = oob_message;
    connection_point.awaiting_mediator_access = false;
    store
        .update(&connection_point)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;

    open_listener(&connection_point, &listener_manager, &mediator.did, &mediator_url, bootstrap_config).await;

    Ok(Json(CreateConnectionPointResponse {
        connection_point: ConnectionPointView::with_secret(connection_point),
        mediator_access: None,
    }))
}

/// Extract mediator URL from did:web DID
/// Example: did:web:apse1.mediator.affinidi.io:.well-known -> https://apse1.mediator.affinidi.io
/// Resolve the mediator's base HTTP(S) endpoint, preferring the DID document's
/// service endpoint (the authoritative source of scheme/host/port) over the URL
/// derived from the DID string. The DID-derived URL always assumes `https`,
/// which is wrong for locally-hosted mediators that serve plaintext HTTP on a
/// custom port — their DID document carries the real `http://host:port`.
/// Falls back to [`extract_mediator_url`] when the document has no usable
/// HTTP(S) endpoint (the normal production case, where both agree on https).
pub fn resolve_mediator_endpoint(
    mediator_did: &str,
    did_document: Option<&serde_json::Value>,
) -> Result<String, String> {
    if let Some(doc) = did_document
        && let Some(uri) = mediator_http_endpoint_from_document(doc)
    {
        return Ok(uri);
    }
    extract_mediator_url(mediator_did)
}

/// Return the origin (`scheme://host[:port]`) of the first `http(s)` service
/// endpoint found in a mediator DID document, or `None` when absent.
fn mediator_http_endpoint_from_document(doc: &serde_json::Value) -> Option<String> {
    let services = doc
        .get("service")?
        .as_array()?;
    for service in services {
        let Some(endpoints) = service.get("serviceEndpoint") else {
            continue;
        };
        let uris: Vec<&str> = match endpoints {
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|e| {
                    e.get("uri")
                        .and_then(|u| u.as_str())
                })
                .collect(),
            serde_json::Value::String(s) => vec![s.as_str()],
            serde_json::Value::Object(_) => endpoints
                .get("uri")
                .and_then(|u| u.as_str())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        for uri in uris {
            if uri.starts_with("http://") || uri.starts_with("https://") {
                return Some(
                    uri.trim_end_matches('/')
                        .to_string(),
                );
            }
        }
    }
    None
}

pub fn extract_mediator_url(did: &str) -> Result<String, String> {
    let parts: Vec<&str> = if let Some(without_prefix) = did.strip_prefix("did:web:") {
        without_prefix
            .split(':')
            .collect()
    } else if let Some(without_prefix) = did.strip_prefix("did:webvh:") {
        let raw_parts: Vec<&str> = without_prefix
            .split(':')
            .collect();
        if raw_parts.is_empty() {
            return Err(format!("Invalid did:webvh format: {}", did));
        }
        let has_scid = raw_parts.len() >= 2 && !raw_parts[0].contains('.') && !raw_parts[0].contains('%');
        if has_scid {
            raw_parts[1..].to_vec()
        } else {
            raw_parts
        }
    } else {
        return Err(format!("DID must start with 'did:web:' or 'did:webvh:', got: {}", did));
    };

    if parts.is_empty() {
        return Err(format!("Invalid DID format: {}", did));
    }

    // Per the did:web spec the colon separating host and port is percent-encoded
    // as `%3A` inside the DID (e.g. `did:web:127.0.0.1%3A7037`). Decode it back
    // to `:` so the resulting URL has a syntactically valid host:port authority.
    // Production mediators are hosted on the default port with no `%3A`, so this
    // is a no-op for them and only affects ported (local/test) mediators.
    let domain = parts[0]
        .replace("%3A", ":")
        .replace("%3a", ":");

    // Build path from remaining parts (if any), excluding trailing ".well-known"
    let path_parts: Vec<&str> = parts[1..]
        .iter()
        .filter(|&&part| part != ".well-known")
        .copied()
        .collect();

    if path_parts.is_empty() {
        Ok(format!("https://{}", domain))
    } else {
        Ok(format!("https://{}/{}", domain, path_parts.join("/")))
    }
}

/// Create OOB invitation using Affinidi Messaging SDK with proper DID authentication
/// This creates the invitation via the mediator endpoint with authentication
async fn create_oob_invitation(
    mediator_url: &str,
    mediator_did: &str,
    from_did: &str,
    label: &str,
    goal: &str,
    secrets: Vec<Secret>,
    did_document: Option<serde_json::Value>,
    mediator_did_document: Option<serde_json::Value>,
    expiry: Option<std::time::Duration>,
    first_call_retry: Option<super::first_call_retry::FirstCallRetry>,
) -> Result<(String, String, serde_json::Value), String> {
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    info!("Creating OOB invitation via SDK");
    info!("  Mediator URL: {}", mediator_url);
    info!("  Mediator DID: {}", mediator_did);
    info!("  From DID: {}", from_did);
    info!("  Label: {}", label);
    info!("  Goal: {}", goal);
    info!("  Expiry: {:?}", expiry);
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    #[cfg(test)]
    if let Some(outcome) = super::test_mediator::oob_invitation(mediator_did, first_call_retry.is_some()).await {
        return outcome;
    }

    // Initialize TDK Shared State with default configuration
    // Note: In production, this should be initialized once at startup and reused
    debug!("Initializing TDK Shared State...");
    let tdk_config = crate::gateways::did_cache::headless_tdk_config()
        .map_err(|e| format!("Failed to build TDK config: {:?}", e))?;
    let tdk_state = Arc::new(
        TDKSharedState::new(tdk_config)
            .await
            .map_err(|e| format!("Failed to create TDK shared state: {:?}", e))?,
    );

    debug!("TDK Shared State initialized");

    // Add the DID document to the resolver cache to avoid needing to fetch it over HTTPS
    // This prevents SSL certificate issues with self-signed certs
    if let Some(did_document) = did_document {
        debug!("Adding DID document to resolver cache for {}", from_did);
        crate::comm::didcomm::mediator::cache_did_document_in_tdk_state(&tdk_state, from_did, did_document).await?;
        info!("✓ DID document cached in resolver for {}", from_did);
    }

    if let Some(mediator_did_document) = mediator_did_document {
        debug!("Adding mediator DID document to resolver cache for {}", mediator_did);
        crate::comm::didcomm::mediator::cache_did_document_in_tdk_state(
            &tdk_state,
            mediator_did,
            mediator_did_document,
        )
        .await?;
        info!("✓ Mediator DID document cached in resolver for {}", mediator_did);
    }

    // Create TDK Profile with secrets
    let alias = format!("gateway-{}", uuid::Uuid::new_v4());
    let tdk_profile = TDKProfile::new(&alias, from_did, Some(mediator_did), secrets);

    // Add profile (secrets) to TDK shared state
    info!("Adding gateway DID profile with secrets to TDK shared state...");
    info!("  DID: {}", from_did);
    info!("  Number of secrets: {}", tdk_profile.secrets().len());
    for (i, secret) in tdk_profile
        .secrets()
        .iter()
        .enumerate()
    {
        info!("  Secret {}: id={}", i, secret.id);
    }
    tdk_state
        .add_profile(&tdk_profile)
        .await;
    info!("✓ Profile and secrets loaded into TDK shared state");

    // Create ATM configuration
    let config = crate::comm::didcomm::client::atm_config(None)?;

    // Initialize ATM SDK
    let atm = ATM::new(config, tdk_state.clone())
        .await
        .map_err(|e| format!("Failed to initialize ATM: {}", e))?;

    info!("ATM SDK initialized successfully");

    info!("Creating ATM Profile with mediator:");
    info!("  Mediator DID: {}", mediator_did);
    info!("  Profile DID: {}", from_did);

    // Create ATM Profile with mediator
    let profile = match affinidi_messaging_sdk::profiles::ATMProfile::from_tdk_profile(&atm, &tdk_profile).await {
        Ok(profile) => profile,
        Err(e) => {
            atm.graceful_shutdown().await;
            return Err(format!("Failed to create ATM profile: {:?}", e));
        }
    };
    if let Err(e) = crate::comm::didcomm::client::sign_login(&atm, &profile, from_did, tdk_profile.secrets()) {
        atm.graceful_shutdown().await;
        return Err(e);
    }

    info!("ATM Profile created for DID: {}", from_did);
    // Add profile to ATM (this returns Arc<ATMProfile> and registers it properly)
    // IMPORTANT: Use live_stream=true so we can query and update ACL mode
    let profile = match super::first_call_retry::profile_add(
        &atm,
        &profile,
        true,
        first_call_retry.unwrap_or_else(super::first_call_retry::FirstCallRetry::never),
    )
    .await
    {
        Ok(profile) => profile,
        Err(e) => {
            atm.graceful_shutdown().await;
            return Err(format!("Failed to add profile to ATM: {}", e));
        }
    };

    info!("Profile added to ATM successfully");

    // CRITICAL: Set ACL to allow ANYONE to send to this OOB connection point
    // Mediator is in ExplicitAllow mode, so we need to set ACL flags to OOB_ACL_FLAGS (allow all)
    info!("🔐 Setting ACL to allow anyone to send connection-setup messages...");
    set_acl_to_allow_everything_and_more(&atm, profile.clone())
        .await
        .map_err(|e| {
            warn!(
                "  ⚠️  Could not open this connection point's inbox on the mediator: {}. \
                 Until it can, the mediator refuses connection-setup from other gateways \
                 (e.p.delivery.refused) unless its default admits them.",
                e
            );
        })
        .ok();

    // Create OOB Discovery instance
    let oob_discovery = OOBDiscovery::default();

    // Create the invitation with DID authentication
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    info!("Calling OOBDiscovery::create_invite...");
    info!("  This will POST to: {}/oob", mediator_url);
    info!("  With authentication as: {}", from_did);
    info!("  To mediator: {}", mediator_did);
    info!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    let oob_result = match oob_discovery
        .create_invite(&atm, &profile, expiry)
        .await
    {
        Ok(oobid) => {
            let oob_url = format!("{}/oob?_oobid={}", mediator_url, oobid);
            oob_discovery
                .retrieve_invite(&atm, &oob_url)
                .await
                .map(|invitation| (oobid, oob_url, invitation.id))
        }
        Err(e) => Err(e),
    };

    // Cleanup: Graceful shutdown of ATM
    atm.graceful_shutdown().await;

    match oob_result {
        Ok((oobid, oob_url, invitation_message_id)) => {
            info!("✓ OOB invitation created successfully with ID: {}", oobid);

            // Create the message structure for storage
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let expiry_secs = expiry
                .map(|d| d.as_secs())
                .unwrap_or(86400);
            let expires_time = now + expiry_secs;

            let oob_message = json!({
                "@type": MessageType::OOBInvitation.to_string(),
                "@id": invitation_message_id,
                "label": label,
                "goal_code": "gateway-connection",
                "goal": goal,
                "from": from_did,
                "created_time": now,
                "expires_time": expires_time,
                "_oobid": oobid.clone(),
            });

            info!("OOB URL: {}", oob_url);

            Ok((oobid, oob_url, oob_message))
        }
        Err(e) => {
            error!("✗ Failed to create OOB invitation via SDK: {:?}", e);
            Err(format!("OOB creation failed: {:?}", e))
        }
    }
}

/// Delete a connection point
pub async fn delete_connection_point<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    info!("Deleting connection point: {}", id);
    // Waits for a Continue of this connection point, so that Continue cannot store it
    // again after it is deleted.
    let _continuing = crate::gateways::mediator_access::lock(&id).await;

    // Get connection point before deletion for trigger
    let (connection_point, _) =
        load_accessible_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;

    // Stop the WebSocket listener first
    if let Err(e) = listener_manager
        .stop_listener(&id)
        .await
    {
        warn!("Failed to stop WebSocket listener for connection point '{}': {}", id, e);
        // Continue with deletion even if listener stop fails
    } else {
        info!("✓ WebSocket listener stopped for connection point '{}'", id);
    }

    // Delete from storage
    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete connection point: {}", e)))?;

    crate::integrations::trigger_connection_point_deleted(&connection_point);

    info!("Connection point '{}' deleted successfully", id);
    Ok(StatusCode::NO_CONTENT)
}

/// Increment use count for a connection point
pub async fn use_connection_point<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<ConnectionPointView>, (StatusCode, String)> {
    // Waits for a Continue of this connection point, which rewrites the whole record,
    // so neither change is lost.
    let _continuing = crate::gateways::mediator_access::lock(&id).await;
    let (mut connection_point, _) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;

    connection_point.use_count += 1;
    connection_point.last_used_at = Some(chrono::Utc::now());

    store
        .update(&connection_point)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;

    Ok(Json(connection_point.into()))
}

/// Request body for updating connection point basic information
#[derive(Debug, Deserialize)]
pub struct UpdateConnectionPointRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

/// Update basic information for a connection point
pub async fn update_connection_point<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateConnectionPointRequest>,
) -> Result<Json<ConnectionPointView>, (StatusCode, String)> {
    info!("Updating connection point: {}", id);

    // Waits for a Continue of this connection point, which rewrites the whole record,
    // so neither change is lost.
    let _continuing = crate::gateways::mediator_access::lock(&id).await;
    let (old_connection_point, _gateway) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;

    let mut connection_point = old_connection_point.clone();

    // Track if name changed to update listener
    let name_changed = req
        .name
        .as_ref()
        .map(|n| n != &connection_point.name)
        .unwrap_or(false);

    // Update fields if provided
    if let Some(name) = req.name {
        connection_point.name = name;
    }
    if let Some(description) = req.description {
        connection_point.description = description;
    }
    if let Some(enabled) = req.enabled {
        connection_point.enabled = enabled;
    }

    store
        .update(&connection_point)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;

    // Update listener name if it changed
    if name_changed
        && let Err(e) = listener_manager
            .update_listener_name(&id, connection_point.name.clone())
            .await
    {
        warn!("Failed to update listener name: {}", e);
        // Don't fail the update if listener name update fails
    }

    crate::integrations::trigger_connection_point_updated(&old_connection_point, &connection_point);

    info!("✓ Connection point '{}' updated successfully", connection_point.name);

    Ok(Json(connection_point.into()))
}

/// Request body for updating connection point exposed channels
#[derive(Debug, Deserialize)]
pub struct UpdateExposedChannelsRequest {
    pub exposed_channels: Vec<String>,
}

/// Update exposed channels configuration for a connection point
pub async fn update_connection_point_exposed_channels<S: ConnectionPointStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(surface_store): Extension<Option<Arc<crate::surfaces::FileSystemAgentSurfaceStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateExposedChannelsRequest>,
) -> Result<Json<ConnectionPointView>, (StatusCode, String)> {
    info!("Updating exposed channels for connection point: {}", id);

    // Waits for a Continue of this connection point, which rewrites the whole record,
    // so neither change is lost.
    let _continuing = crate::gateways::mediator_access::lock(&id).await;
    let (mut connection_point, gateway) =
        load_user_connection_point(store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;

    if !req
        .exposed_channels
        .is_empty()
    {
        let surface_store = surface_store
            .as_ref()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Surface store not configured".to_string()))?;
        for surface_id in &req.exposed_channels {
            let surface = surface_store
                .get(surface_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get surface: {}", e)))?
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "Surface reference is not accessible".to_string()))?;
            if !can_reference(gateway.tenant_id.as_deref(), surface.tenant_id.as_deref())
                || !scope_allows_resource(
                    resource_scope(&scope),
                    tenant_context(&context),
                    ResourceKind::Surfaces,
                    &surface.surface_id,
                )
            {
                return Err((StatusCode::BAD_REQUEST, "Surface reference is not accessible".to_string()));
            }
        }
    }

    let old_connection_point = connection_point.clone();
    connection_point.exposed_channels = req.exposed_channels.clone();

    store
        .update(&connection_point)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;

    crate::integrations::trigger_connection_point_updated(&old_connection_point, &connection_point);

    if connection_point
        .exposed_channels
        .is_empty()
    {
        info!("✓ Connection point '{}' now exposes all channels (no filter)", connection_point.name);
    } else {
        info!(
            "✓ Connection point '{}' now exposes {} specific channels",
            connection_point.name,
            connection_point
                .exposed_channels
                .len()
        );
    }

    Ok(Json(connection_point.into()))
}

/// Get messages for a connection point
pub async fn get_connection_point_messages(
    Extension(message_store): Extension<std::sync::Arc<crate::gateways::MessageStore>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<crate::gateways::ReceivedMessage>>, (StatusCode, String)> {
    load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, false).await?;
    info!("Retrieving messages for connection point: {}", id);

    let messages = message_store
        .list_by_connection_point(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to retrieve messages: {}", e)))?;

    info!("Found {} messages for connection point '{}'", messages.len(), id);
    Ok(Json(messages))
}

/// Get a specific message by ID
pub async fn get_connection_point_message(
    Extension(message_store): Extension<std::sync::Arc<crate::gateways::MessageStore>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path((cp_id, msg_id)): Path<(String, String)>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<crate::gateways::ReceivedMessage>, (StatusCode, String)> {
    load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &cp_id, &context, &scope, false)
        .await?;
    info!("Retrieving message {} for connection point: {}", msg_id, cp_id);

    let message = message_store
        .get(&cp_id, &msg_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to retrieve message: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Message not found".to_string()))?;

    Ok(Json(message))
}

/// Mark a message as read
pub async fn mark_message_read(
    Extension(message_store): Extension<std::sync::Arc<crate::gateways::MessageStore>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path((cp_id, msg_id)): Path<(String, String)>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &cp_id, &context, &scope, true).await?;
    info!("Marking message {} as read for connection point: {}", msg_id, cp_id);

    message_store
        .mark_read(&cp_id, &msg_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to mark message as read: {}", e)))?;

    Ok(StatusCode::NO_CONTENT)
}

/// Delete a message
pub async fn delete_message(
    Extension(message_store): Extension<std::sync::Arc<crate::gateways::MessageStore>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path((cp_id, msg_id)): Path<(String, String)>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &cp_id, &context, &scope, true).await?;
    info!("Deleting message {} for connection point: {}", msg_id, cp_id);

    message_store
        .delete(&cp_id, &msg_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete message: {}", e)))?;

    Ok(StatusCode::NO_CONTENT)
}

/// Get unread message count for a connection point
pub async fn get_unread_message_count(
    Extension(message_store): Extension<std::sync::Arc<crate::gateways::MessageStore>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, false).await?;
    let count = message_store
        .get_unread_count(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get unread count: {}", e)))?;

    Ok(Json(json!({ "unread_count": count })))
}

/// Get metrics for a connection point's WebSocket listener
pub async fn get_connection_point_metrics(
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Extension(cp_store): Extension<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<super::ws_listener::ConnectionPointMetrics>, (StatusCode, String)> {
    info!("Getting metrics for connection point: {}", id);

    let (connection_point, _) =
        load_accessible_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, false)
            .await?;

    let listeners = listener_manager
        .get_active_listeners()
        .await;

    if let Some(listener) = listeners
        .iter()
        .find(|l| l.id == id)
    {
        let metrics = listener.metrics.read().await;
        return Ok(Json(metrics.clone()));
    }

    // No active listener (the connection is down, or this node holds none):
    // synthesize metrics from the persisted runtime status so the endpoint does
    // not 404 and the UI can still show why the connection is not up.
    let runtime = connection_point
        .runtime_status
        .unwrap_or_default();
    let metrics = super::ws_listener::ConnectionPointMetrics {
        status: runtime.status,
        started_at: runtime
            .last_active_at
            .unwrap_or_else(chrono::Utc::now),
        last_activity: runtime.last_active_at,
        peer_last_seen: None,
        message_count: 0,
        error_count: 0,
        reconnect_attempts: runtime.consecutive_failures,
        in_flight_dispatches: 0,
        max_in_flight_dispatches: 0,
    };
    Ok(Json(metrics))
}

/// Response for a manual connection point reconnect.
#[derive(Debug, Serialize)]
pub struct ReconnectConnectionPointResponse {
    pub connection_point: ConnectionPointView,
}

/// Manually retry (reconnect) a connection point's DIDComm link.
///
/// Resets the reconnect backoff and clears the scheduled next retry so the
/// listener attempts immediately, persists that, then restarts the listener on
/// this node. Restarting only takes effect on the Active node; a Standby node
/// holds no listeners and picks up the persisted reset when promoted.
pub async fn reconnect_connection_point<P: ConnectionPointStore, M: MediatorStore>(
    Extension(cp_store): Extension<std::sync::Arc<P>>,
    Extension(gateway_store): Extension<std::sync::Arc<crate::gateways::FileSystemGatewayStore>>,
    Extension(mediator_store): Extension<std::sync::Arc<M>>,
    Extension(listener_manager): Extension<std::sync::Arc<ConnectionPointListenerManager>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<ReconnectConnectionPointResponse>, (StatusCode, String)> {
    info!("Manual reconnect requested for connection point: {}", id);

    let (mut connection_point, _) =
        load_user_connection_point(cp_store.as_ref(), gateway_store.as_ref(), &id, &context, &scope, true).await?;

    // Resolve the mediator DID + URL (mediator_id may be a DID or a stored UUID).
    let (mediator_did, mediator_url) = if connection_point
        .mediator_id
        .starts_with("did:")
    {
        let url = extract_mediator_url(&connection_point.mediator_id)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid mediator DID: {}", e)))?;
        (
            connection_point
                .mediator_id
                .clone(),
            url,
        )
    } else {
        let mediator = mediator_store
            .get(&connection_point.mediator_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
            .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
        let url = extract_mediator_url(&mediator.did)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid mediator DID: {}", e)))?;
        (mediator.did.clone(), url)
    };

    // Reset the backoff so the fresh listener attempts immediately.
    let mut runtime = connection_point
        .runtime_status
        .clone()
        .unwrap_or_default();
    runtime.status = crate::comm::connection_health::ConnectionStatus::Reconnecting;
    runtime.consecutive_failures = 0;
    runtime.next_retry_at = None;
    runtime.current_backoff_seconds = None;
    connection_point.runtime_status = Some(runtime);
    cp_store
        .update(&connection_point)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update connection point: {}", e)))?;

    // Restart the listener on this node (safe if it is not currently running).
    let _ = listener_manager
        .stop_listener(&id)
        .await;
    if let Err(e) = listener_manager.request_start_listener(connection_point.clone(), mediator_did, mediator_url) {
        warn!("Failed to request listener restart for connection point '{}': {}", id, e);
    }

    Ok(Json(ReconnectConnectionPointResponse {
        connection_point: connection_point.into(),
    }))
}

/// The directory holding the DID artifacts of connection point `cp_id`, refusing
/// an id that is not a single path segment inside `base`.
fn connection_point_artifact_dir(
    base: &std::path::Path,
    cp_id: &str,
) -> anyhow::Result<std::path::PathBuf> {
    crate::storage::validate_storage_id(cp_id)?;
    let cp_dir = base.join(cp_id);
    crate::storage::assert_within_storage_dir(base, &cp_dir)?;
    Ok(cp_dir)
}

/// Serves the DID document for a connection point (did:web resolution)
/// Route: /.well-known/connection-points/{cp_id}/did.json
pub async fn serve_connection_point_did_document<P: ConnectionPointStore>(
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<std::sync::Arc<P>>,
    Path(cp_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    debug!("Serving DID document for connection point: {}", cp_id);

    let base = std::path::Path::new(
        &config
            .storage_paths
            .connection_points,
    );
    let cp_dir = match connection_point_artifact_dir(base, &cp_id) {
        Ok(dir) => dir,
        Err(e) => {
            warn!(error = %e, connection_point_id = %cp_id, "Rejected connection point DID document request");
            return Err((StatusCode::BAD_REQUEST, "Invalid connection point id".to_string()));
        }
    };

    // If a did.jsonl log exists for this connection point, serve the
    // parallel did:web document derived from the latest log entry.
    #[cfg(feature = "didwebvh")]
    {
        if let Some(state_doc) = load_latest_cp_log_state(&cp_dir).await {
            // Extract the DID from the document to build the parallel form
            let webvh_did = state_doc
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let scid = extract_scid_from_webvh_did(&webvh_did);
            if !scid.is_empty() {
                let parallel = crate::identity::didwebvh::generate_parallel_did_web(&state_doc, &webvh_did, &scid);
                return Ok(Json(parallel));
            }
        }
    }

    // Legacy fallback: read did.json from storage
    let did_doc_content = match crate::storage::did_artifacts::read_did_document(&cp_dir).await {
        Ok(Some(content)) => content,
        Ok(None) => {
            return Err((StatusCode::NOT_FOUND, format!("DID document not found for connection point: {}", cp_id)));
        }
        Err(e) => {
            warn!("Failed to read DID document for {}: {}", cp_id, e);
            return Err((StatusCode::NOT_FOUND, format!("DID document not found for connection point: {}", cp_id)));
        }
    };

    let did_document: serde_json::Value = serde_json::from_str(&did_doc_content).map_err(|e| {
        error!("Failed to parse DID document for {}: {}", cp_id, e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Invalid DID document".to_string())
    })?;

    Ok(Json(did_document))
}

/// Extract the SCID from a `did:webvh:<SCID>:...` DID string.
fn extract_scid_from_webvh_did(did: &str) -> String {
    let parts: Vec<&str> = did.splitn(4, ':').collect();
    if parts.len() >= 3 {
        parts[2].to_string()
    } else {
        String::new()
    }
}

/// Read the latest log entry state from a `did.jsonl` file, returning it as JSON.
#[cfg(feature = "didwebvh")]
async fn load_latest_cp_log_state(dir: &std::path::Path) -> Option<serde_json::Value> {
    use crate::identity::didwebvh::types::LogEntry;

    let content = crate::storage::did_artifacts::read_did_log_raw(dir)
        .await
        .ok()
        .flatten()?;
    let latest: LogEntry = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .next_back()?;
    serde_json::to_value(&latest.state).ok()
}

/// Handler for `GET /connection-points/{cp_id}/did.jsonl` (and the `.well-known` variant).
///
/// Serves the connection point's verifiable DID log for did:webvh resolution.
/// Returns 404 (RFC 9457 problem-details) when the log has not been created yet.
///
pub async fn serve_connection_point_did_jsonl<P: ConnectionPointStore>(
    Extension(config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<std::sync::Arc<P>>,
    Path(cp_id): Path<String>,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let base = std::path::Path::new(
        &config
            .storage_paths
            .connection_points,
    );
    let cp_dir = match connection_point_artifact_dir(base, &cp_id) {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!(error = %e, connection_point_id = %cp_id, "Rejected connection point DID log request");
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "invalidDid",
                "status": 400,
                "detail": "Invalid connection point id"
            });
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/problem+json")],
                problem.to_string(),
            )
                .into_response();
        }
    };

    match crate::storage::did_artifacts::read_did_log_raw(&cp_dir).await {
        Ok(Some(content)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/jsonl"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            content,
        )
            .into_response(),
        Ok(None) => {
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "notFound",
                "status": 404,
                "detail": format!("DID log not found for connection point: {}", cp_id)
            });
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "application/problem+json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                problem.to_string(),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, cp_id = %cp_id, "Failed to read connection point did.jsonl");
            let problem = serde_json::json!({
                "type": "https://identity.foundation/didwebvh/v1.0/#problem-details",
                "title": "internalError",
                "status": 500,
                "detail": "Failed to read DID log"
            });
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "application/problem+json")],
                problem.to_string(),
            )
                .into_response()
        }
    }
}

pub async fn serve_connection_point_did_witness<P: ConnectionPointStore>(
    Extension(_config): Extension<Arc<crate::config::BootstrapConfig>>,
    Extension(_store): Extension<std::sync::Arc<P>>,
    Path(_cp_id): Path<String>,
) -> axum::response::Response {
    use axum::http::header;
    use axum::response::IntoResponse;

    (
        axum::http::StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        "[]",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        generate_connection_point_identity_web_with, generate_connection_point_identity_webvh,
        load_connection_point_secrets,
    };
    use axum::http::StatusCode;
    use std::sync::Arc;

    #[test]
    fn connection_point_artifact_dir_rejects_traversal_and_stays_within_base() {
        let base = tempfile::tempdir().unwrap();
        for cp_id in ["../../etc", "../did.json", "..", ".", "", "/etc/passwd", "a/b", "./x"] {
            assert!(super::connection_point_artifact_dir(base.path(), cp_id).is_err(), "{cp_id:?} must be rejected");
        }
        let cp_id = "123e4567-e89b-12d3-a456-426614174000";
        assert_eq!(super::connection_point_artifact_dir(base.path(), cp_id).unwrap(), base.path().join(cp_id));
    }

    #[tokio::test]
    async fn connection_point_did_routes_serve_only_files_inside_the_connection_points_directory() {
        use axum::Extension;
        use axum::extract::Path;

        let root = tempfile::tempdir().unwrap();
        let base = root
            .path()
            .join("connection_points");
        let cp_id = "123e4567-e89b-12d3-a456-426614174000";
        std::fs::create_dir_all(base.join(cp_id)).unwrap();
        std::fs::write(
            base.join(cp_id)
                .join("did.jsonl"),
            "{\"inside\":true}\n",
        )
        .unwrap();
        std::fs::write(
            base.join(cp_id)
                .join("did.json"),
            r#"{"id":"did:web:inside"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("outside")).unwrap();
        std::fs::write(
            root.path()
                .join("outside")
                .join("did.jsonl"),
            "{\"outside\":true}\n",
        )
        .unwrap();
        std::fs::write(
            root.path()
                .join("outside")
                .join("did.json"),
            r#"{"id":"did:web:outside"}"#,
        )
        .unwrap();

        let config: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"unused\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = \"{}\"\n",
            base.display()
        ))
        .unwrap();
        let config = Extension(Arc::new(config));
        let store = Extension(Arc::new(
            crate::gateways::connection_points::filesystem::FileSystemConnectionPointStore::new(
                root.path().join("store"),
            )
            .await
            .unwrap(),
        ));
        let log =
            |id: &str| super::serve_connection_point_did_jsonl(config.clone(), store.clone(), Path(id.to_string()));

        let served = log(cp_id).await;
        assert_eq!(served.status(), StatusCode::OK);
        let body = axum::body::to_bytes(served.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"{\"inside\":true}\n");

        let refused = log("../outside").await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(refused.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["title"], "invalidDid");

        let document =
            super::serve_connection_point_did_document(config.clone(), store.clone(), Path(cp_id.to_string()))
                .await
                .unwrap();
        assert_eq!(document.0, serde_json::json!({"id": "did:web:inside"}));
        let refused =
            super::serve_connection_point_did_document(config.clone(), store.clone(), Path("../outside".to_string()))
                .await
                .unwrap_err();
        assert_eq!(refused, (StatusCode::BAD_REQUEST, "Invalid connection point id".to_string()));
    }

    // === Connection Point Identity Tests ===
    /// key_0.json, key_1.json, key_2.json must be written to the storage directory.
    #[tokio::test]
    async fn generate_connection_point_creates_key_files() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        for i in 0..3 {
            let key_path = tmp
                .path()
                .join(&cp_id)
                .join(format!("key_{}.json", i));
            assert!(key_path.exists(), "key_{}.json must exist after identity generation", i);
        }
    }

    /// did.json must be written alongside did.jsonl.
    #[tokio::test]
    async fn generate_connection_point_creates_did_json() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let did_json_path = tmp
            .path()
            .join(&cp_id)
            .join("did.json");
        assert!(did_json_path.exists(), "did.json must be written after identity generation");

        let did_jsonl_path = tmp
            .path()
            .join(&cp_id)
            .join("did.jsonl");
        assert!(did_jsonl_path.exists(), "did.jsonl must also be written for did:webvh");

        let content = tokio::fs::read_to_string(&did_json_path)
            .await
            .unwrap();
        let _: serde_json::Value = serde_json::from_str(&content).expect("did.json must be valid JSON");
    }

    /// Loading secrets from disk must yield the same key material as was generated.
    #[tokio::test]
    async fn load_connection_point_secrets_round_trips_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (_, original_secrets, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let loaded_secrets = load_connection_point_secrets(&cp_id, tmp.path())
            .await
            .unwrap();

        assert_eq!(loaded_secrets.len(), original_secrets.len(), "Loaded secrets count must match original");

        for (i, (orig, loaded)) in original_secrets
            .iter()
            .zip(loaded_secrets.iter())
            .enumerate()
        {
            assert_eq!(orig.id, loaded.id, "Secret {} ID must round-trip through disk", i);
            let orig_material = serde_json::to_string(&orig.secret_material).unwrap();
            let loaded_material = serde_json::to_string(&loaded.secret_material).unwrap();
            assert_eq!(orig_material, loaded_material, "Secret {} material must round-trip through disk", i);
        }
    }

    #[tokio::test]
    async fn an_ml_kem_did_web_connection_point_publishes_and_reloads_its_ml_kem_keys() {
        use crate::identity::key_agreement::{KeyAgreementAlgorithm, PQ_HYBRID_PROFILE};

        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (did, secrets, doc) = generate_connection_point_identity_web_with(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            KeyAgreementAlgorithm::Mlkem1024,
        )
        .await
        .unwrap();

        assert_eq!(
            doc["keyAgreement"],
            serde_json::json!([format!("{did}#key-2"), format!("{did}#key-3"), format!("{did}#key-4")])
        );
        assert_eq!(doc["service"][0]["serviceEndpoint"][0]["accept"][0], PQ_HYBRID_PROFILE);
        let loaded = load_connection_point_secrets(&cp_id, tmp.path())
            .await
            .unwrap();
        assert_eq!(loaded.len(), 4);
        for (stored, reloaded) in secrets.iter().zip(&loaded) {
            assert_eq!(stored.id, reloaded.id);
            assert_eq!(stored.get_public_bytes(), reloaded.get_public_bytes());
        }
    }

    /// With encryption at rest active, private key material must be persisted as
    /// `.enc` envelopes (never plaintext), the public did.json must stay
    /// plaintext, and the loader must transparently decrypt on read.
    #[tokio::test]
    async fn connection_point_keys_are_encrypted_at_rest() {
        crate::encryption::global::set_test_encryption(
            crate::config::EncryptionConfig {
                enabled: true,
                ..Default::default()
            },
            crate::encryption::EncryptionService::new(crate::encryption::KeySource::Raw { key: [9u8; 32] }).unwrap(),
        );

        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (_, original_secrets, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let cp_dir = tmp.path().join(&cp_id);

        for i in 0..original_secrets.len() {
            let plaintext = cp_dir.join(format!("key_{}.json", i));
            let encrypted = cp_dir.join(format!("key_{}.json.enc", i));
            assert!(!plaintext.exists(), "plaintext key_{}.json must not remain when encryption is active", i);
            assert!(encrypted.exists(), "encrypted key_{}.json.enc must be written", i);
            let on_disk = std::fs::read_to_string(&encrypted).unwrap();
            assert!(on_disk.starts_with("ENC["), "key_{}.json.enc must be an ENC[...] envelope", i);
            assert!(
                serde_json::from_str::<serde_json::Value>(&on_disk).is_err(),
                "encrypted key material must not be readable as JSON"
            );
        }

        // The public DID document must stay plaintext (it is served over HTTP).
        let did_json = cp_dir.join("did.json");
        assert!(did_json.exists(), "did.json must remain plaintext");
        let did_content = std::fs::read_to_string(&did_json).unwrap();
        serde_json::from_str::<serde_json::Value>(&did_content).expect("did.json must be readable JSON");

        // The loader transparently decrypts and round-trips the key material.
        let loaded = load_connection_point_secrets(&cp_id, tmp.path())
            .await
            .unwrap();
        assert_eq!(loaded.len(), original_secrets.len());
        for (i, (orig, loaded)) in original_secrets
            .iter()
            .zip(loaded.iter())
            .enumerate()
        {
            assert_eq!(orig.id, loaded.id, "Secret {} ID must round-trip through the encrypted store", i);
            let orig_material = serde_json::to_string(&orig.secret_material).unwrap();
            let loaded_material = serde_json::to_string(&loaded.secret_material).unwrap();
            assert_eq!(
                orig_material, loaded_material,
                "Secret {} material must round-trip through the encrypted store",
                i
            );
        }
    }

    /// Each call must produce a unique DID.
    #[tokio::test]
    async fn each_connection_point_gets_unique_did() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id_1 = uuid::Uuid::new_v4().to_string();
        let cp_id_2 = uuid::Uuid::new_v4().to_string();

        let (did_1, _, _) = generate_connection_point_identity_webvh(
            &cp_id_1,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();
        let (did_2, _, _) = generate_connection_point_identity_webvh(
            &cp_id_2,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        assert_ne!(did_1, did_2, "Each connection point must receive a unique DID");
    }

    // === Connection Point Migration Tests ===
    /// A did:webvh connection point must write did.jsonl alongside did.json.
    #[tokio::test]
    async fn connection_point_didwebvh_log_written_to_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let did_jsonl_path = tmp
            .path()
            .join(&cp_id)
            .join("did.jsonl");
        assert!(did_jsonl_path.exists(), "did.jsonl must be written for a did:webvh connection point");
    }

    /// The DID for a did:webvh connection point must contain a valid SCID (Qm... raw base58btc multihash)
    #[tokio::test]
    async fn connection_point_didwebvh_scid_in_did_string() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (did, _, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        assert!(
            did.starts_with("did:webvh:Q") || did.starts_with("did:webvh:z"),
            "did:webvh connection point DID must contain a raw base58btc SCID, got: {}",
            did
        );
    }

    /// The UUID must still be extractable from a did:webvh connection point DID string.
    #[tokio::test]
    async fn connection_point_uuid_extractable_from_didwebvh_string() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        // DID format: did:webvh:<SCID>:<domain>:connection-points:<UUID>
        let (did, _, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let extracted_uuid = did
            .split(':')
            .next_back()
            .unwrap();
        assert_eq!(extracted_uuid, cp_id, "UUID must be extractable from a did:webvh connection point DID string");
    }

    #[test]
    fn extract_mediator_url_supports_didwebvh() {
        let did = "did:webvh:z6MkScid123:apse1.mediator.affinidi.io:.well-known";
        let url = super::extract_mediator_url(did).unwrap();
        assert_eq!(url, "https://apse1.mediator.affinidi.io");
    }

    #[test]
    fn extract_mediator_url_supports_didwebvh_with_path() {
        let did = "did:webvh:z6MkScid123:apse1.mediator.affinidi.io:mediator:v1:.well-known";
        let url = super::extract_mediator_url(did).unwrap();
        assert_eq!(url, "https://apse1.mediator.affinidi.io/mediator/v1");
    }

    /// The did.jsonl log produced for a did:webvh connection point must pass the library validator.
    #[tokio::test]
    async fn connection_point_didwebvh_log_passes_verifier() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (did, _, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        let jsonl_path = tmp
            .path()
            .join(&cp_id)
            .join("did.jsonl");
        let jsonl_content = tokio::fs::read_to_string(&jsonl_path)
            .await
            .unwrap();

        let mut lib_state = didwebvh_rs::DIDWebVHState::default();
        lib_state
            .resolve_log(&did, &jsonl_content, None)
            .await
            .expect("connection point did:webvh log must pass library validator");
    }

    /// Authentication and assertionMethod kids, every reloaded secret's key type and the last
    /// reloaded secret's id, of a connection point minted under `algorithm` with `did_method`.
    async fn minted_signing_layout(
        algorithm: crate::identity::didcomm_signing::ControlKeyAlgorithm,
        did_method: super::ConnectionPointDidMethod,
    ) -> (String, serde_json::Value, Vec<affinidi_tdk_common::secrets_resolver::secrets::KeyType>, String) {
        let _override = crate::identity::didcomm_signing::test_override::set(algorithm);
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();
        let (did, secrets, doc) = super::generate_connection_point_identity(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            &did_method,
            None,
            None,
        )
        .await
        .unwrap();
        let loaded = load_connection_point_secrets(&cp_id, tmp.path())
            .await
            .unwrap();
        assert_eq!(loaded.len(), secrets.len());
        for (stored, reloaded) in secrets.iter().zip(&loaded) {
            assert_eq!(stored.id, reloaded.id);
            assert_eq!(stored.get_public_bytes(), reloaded.get_public_bytes());
        }
        let relationships = serde_json::json!({
            "authentication": doc["authentication"],
            "assertionMethod": doc["assertionMethod"],
        });
        (
            did,
            relationships,
            loaded
                .iter()
                .map(|s| s.get_key_type())
                .collect(),
            loaded
                .last()
                .map(|s| s.id.clone())
                .unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn an_ml_dsa_87_gateway_mints_web_and_webvh_connection_points_with_an_ml_dsa_87_key() {
        use crate::identity::didcomm_signing::{ControlKeyAlgorithm, ML_DSA_87_FRAGMENT};
        use affinidi_tdk_common::secrets_resolver::secrets::KeyType;

        for method in [super::ConnectionPointDidMethod::Web, super::ConnectionPointDidMethod::Webvh] {
            let (did, relationships, key_types, last_id) =
                minted_signing_layout(ControlKeyAlgorithm::MlDsa87, method).await;
            assert_eq!(last_id, format!("{did}#{ML_DSA_87_FRAGMENT}"));
            let listed = serde_json::json!([format!("{did}#key-1"), format!("{did}#{ML_DSA_87_FRAGMENT}")]);
            assert_eq!(relationships, serde_json::json!({ "authentication": listed, "assertionMethod": listed }));
            assert_eq!(key_types.last(), Some(&KeyType::MlDsa87), "{did}");
            assert_eq!(key_types[0], KeyType::Ed25519, "{did}");
        }
    }

    #[tokio::test]
    async fn an_ed25519_gateway_mints_connection_points_with_ed25519_signing_keys_only() {
        use crate::identity::didcomm_signing::ControlKeyAlgorithm;
        use affinidi_tdk_common::secrets_resolver::secrets::KeyType;

        for (method, expected) in [
            (super::ConnectionPointDidMethod::Web, vec![KeyType::Ed25519, KeyType::X25519]),
            (super::ConnectionPointDidMethod::Webvh, vec![KeyType::Ed25519, KeyType::X25519, KeyType::P256]),
        ] {
            let (did, relationships, key_types, _) = minted_signing_layout(ControlKeyAlgorithm::Ed25519, method).await;
            let listed = serde_json::json!([format!("{did}#key-1")]);
            assert_eq!(relationships, serde_json::json!({ "authentication": listed, "assertionMethod": listed }));
            assert_eq!(key_types, expected, "{did}");
        }
    }

    /// did:peer encodes its keys in the DID itself and stays Ed25519 on an ML-DSA-87 gateway.
    #[tokio::test]
    async fn an_ml_dsa_87_gateway_keeps_did_peer_connection_points_ed25519() {
        use crate::identity::didcomm_signing::ControlKeyAlgorithm;
        use affinidi_tdk_common::secrets_resolver::secrets::KeyType;

        let (did, _, key_types, _) =
            minted_signing_layout(ControlKeyAlgorithm::MlDsa87, super::ConnectionPointDidMethod::Peer).await;
        assert_eq!(key_types, vec![KeyType::Ed25519, KeyType::X25519], "{did}");
    }

    /// A did:webvh connection point must also write did.json so that legacy did:web consumers
    /// can still resolve the document without did:webvh support.
    #[tokio::test]
    async fn existing_did_web_connection_point_not_broken_by_migration() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let (did, _, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            None,
            None,
        )
        .await
        .unwrap();

        // did.json must exist alongside did.jsonl so did:web document consumers still resolve correctly
        let did_json_path = tmp
            .path()
            .join(&cp_id)
            .join("did.json");
        assert!(
            did_json_path.exists(),
            "did.json must exist alongside did.jsonl for backward compat with did:web consumers"
        );

        // did.json must be valid JSON with verificationMethod
        let content = tokio::fs::read_to_string(&did_json_path)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert!(doc["verificationMethod"].is_array(), "did.json must contain verificationMethod");

        // did.json must reference the did:webvh DID in alsoKnownAs so consumers can cross-resolve
        let also_known_as = doc["alsoKnownAs"]
            .as_array()
            .expect("did.json must have alsoKnownAs array");
        assert!(
            also_known_as
                .iter()
                .any(|v| v.as_str() == Some(&did)),
            "did.json alsoKnownAs must include the did:webvh DID '{}', got: {:?}",
            did,
            also_known_as
        );
    }

    /// When DidLogStorage is provided, the birth log must be registered so /v1/resolve works.
    #[tokio::test]
    async fn webvh_identity_registers_with_did_log_storage() {
        let tmp = tempfile::tempdir().unwrap();
        let cp_id = uuid::Uuid::new_v4().to_string();

        let log_storage: std::sync::Arc<dyn crate::storage::DidLogStorage> =
            std::sync::Arc::new(crate::storage::FileDidLogStorage::new(tmp.path().join("logs")));

        let (did, _, _) = generate_connection_point_identity_webvh(
            &cp_id,
            "example.com",
            tmp.path(),
            "https://mediator.example.com",
            Some(log_storage.clone()),
            None,
        )
        .await
        .unwrap();

        let raw_entries = log_storage
            .load_all_raw(&did)
            .await
            .expect("load_all_raw must succeed");
        assert_eq!(raw_entries.len(), 1, "Exactly one birth log entry must be registered in DidLogStorage");
    }

    fn connection_point_for(gateway_id: &str) -> crate::gateways::connection_points::types::GatewayConnectionPoint {
        crate::gateways::connection_points::types::GatewayConnectionPoint::new(
            gateway_id.to_string(),
            "did:example:mediator".to_string(),
            "did:example:cp".to_string(),
            "CP".to_string(),
            "desc".to_string(),
            "oob-1".to_string(),
            "https://oob.example".to_string(),
            serde_json::json!({}),
            None,
            crate::gateways::connection_points::ConnectionPointType::User,
            "secret".to_string(),
        )
    }

    #[tokio::test]
    async fn the_read_and_reconnect_routes_never_return_the_connection_point_secret() {
        use crate::auth_manager::pat::PatResourceScope;
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayType};
        use crate::tenancy::PatTenantContext;
        use axum::Extension;
        use axum::extract::Path;

        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let gateway = Gateway::new("Partner".into(), String::new(), "did:peer:2.partner".into(), GatewayType::Remote);
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let points = Arc::new(
            crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let point = connection_point_for(&gateway.id);
        points
            .create(&point)
            .await
            .unwrap();
        assert_eq!(serde_json::to_value(&point).unwrap()["secret"], "secret");

        let no_context: Option<Extension<PatTenantContext>> = None;
        let no_scope: Option<Extension<PatResourceScope>> = None;
        let listed = super::list_connection_points(
            Extension(points.clone()),
            Extension(gateways.clone()),
            no_context.clone(),
            no_scope.clone(),
        )
        .await
        .unwrap();
        let listed_for_gateway = super::list_gateway_connection_points(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Path(gateway.id.clone()),
            no_context.clone(),
            no_scope.clone(),
        )
        .await
        .unwrap();
        let fetched = super::get_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Path(point.id.clone()),
            no_context.clone(),
            no_scope.clone(),
        )
        .await
        .unwrap();
        let used = super::use_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Path(point.id.clone()),
            no_context.clone(),
            no_scope.clone(),
        )
        .await
        .unwrap();

        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let updated = super::update_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(Arc::new(listener_manager)),
            Path(point.id.clone()),
            no_context.clone(),
            no_scope.clone(),
            axum::Json(super::UpdateConnectionPointRequest {
                name: Some("Renamed".into()),
                description: None,
                enabled: None,
            }),
        )
        .await
        .unwrap();

        let bodies = [
            serde_json::to_string(&listed.0).unwrap(),
            serde_json::to_string(&listed_for_gateway.0).unwrap(),
            serde_json::to_string(&fetched.0).unwrap(),
            serde_json::to_string(&used.0).unwrap(),
            serde_json::to_string(&updated.0).unwrap(),
        ];
        for body in bodies {
            assert!(body.contains(&point.id), "the point is still served: {body}");
            assert!(!body.contains("\"secret\""), "no secret field: {body}");
        }
    }

    #[tokio::test]
    async fn a_user_role_caller_reads_a_connection_point_without_its_secret() {
        use crate::auth_manager::middleware::{AuthGuardOk, require_feature};
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayType};
        use axum::Extension;
        use axum::routing::get;

        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            crate::auth::storage::PasskeyStorage::new(
                dir.path()
                    .join("users")
                    .to_string_lossy()
                    .into_owned(),
                dir.path()
                    .join("avatars")
                    .to_string_lossy()
                    .into_owned(),
            )
            .await
            .unwrap(),
        );
        let now = chrono::Utc::now();
        storage
            .save_user(&crate::auth::storage::UserData {
                user_id: "reader".into(),
                username: "reader".into(),
                passkeys: Vec::new(),
                role: crate::auth::types::UserRole::User,
                status: crate::auth::types::UserStatus::Approved,
                is_primary: false,
                first_name: None,
                last_name: None,
                email: None,
                department: None,
                job_title: None,
                avatar_path: None,
                created_at: now,
                updated_at: now,
                last_logged_in: None,
                saml_id: None,
                oidc: None,
                deleted_at: None,
            })
            .await
            .unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let gateway = Gateway::new("Partner".into(), String::new(), "did:peer:2.partner".into(), GatewayType::Remote);
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let points = Arc::new(
            crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let point = connection_point_for(&gateway.id);
        points
            .create(&point)
            .await
            .unwrap();

        let gate = || {
            require_feature(
                storage.clone(),
                Arc::new(crate::rbac::RbacConfig::default()),
                crate::rbac::Feature::GatewaysView,
            )
        };
        let router = axum::Router::new()
            .route(
                "/v1/connection-points",
                get(super::list_connection_points::<crate::gateways::FileSystemConnectionPointStore>).layer(gate()),
            )
            .route(
                "/v1/connection-points/{id}",
                get(super::get_connection_point::<crate::gateways::FileSystemConnectionPointStore>).layer(gate()),
            )
            .layer(Extension(points))
            .layer(Extension(gateways))
            .layer(Extension(AuthGuardOk("reader".into())));

        let (status, listed) = call(&router, "GET", "/v1/connection-points", None).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert_eq!(listed[0]["id"], point.id.as_str());
        assert!(
            listed[0]
                .get("secret")
                .is_none(),
            "the list must not carry the secret: {listed}"
        );

        let (status, fetched) = call(&router, "GET", &format!("/v1/connection-points/{}", point.id), None).await;
        assert_eq!(status, StatusCode::OK, "{fetched}");
        assert_eq!(fetched["id"], point.id.as_str());
        assert!(
            fetched
                .get("secret")
                .is_none(),
            "the point must not carry the secret: {fetched}"
        );
    }

    #[tokio::test]
    async fn the_by_id_routes_neither_return_nor_change_a_system_connection_point() {
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::connection_points::types::{ConnectionPointType, GatewayConnectionPoint};
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayType};
        use axum::Extension;
        use axum::extract::Path;

        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let gateway = Gateway::new("Partner".into(), String::new(), "did:peer:2.partner".into(), GatewayType::Remote);
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let points = Arc::new(
            crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let point = |cp_type| {
            GatewayConnectionPoint::new(
                gateway.id.clone(),
                "mediator-1".into(),
                "did:peer:2.point".into(),
                "Point".into(),
                String::new(),
                "oob-1".into(),
                "https://mediator.example/oob?_oobid=oob-1".into(),
                serde_json::json!({}),
                None,
                cp_type,
                "inviter-secret".into(),
            )
        };
        // A paused acceptance's temporary point holds the inviter's invitation secret.
        let system = point(ConnectionPointType::System);
        let user = point(ConnectionPointType::User);
        points
            .create(&system)
            .await
            .unwrap();
        points
            .create(&user)
            .await
            .unwrap();
        let get = |id: &str| {
            super::get_connection_point(
                Extension(points.clone()),
                Extension(gateways.clone()),
                Path(id.to_string()),
                None,
                None,
            )
        };

        let err = get(&system.id)
            .await
            .expect_err("a viewer must not read a System point");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::to_value(
                get(&user.id)
                    .await
                    .expect("a User point is still served")
                    .0
            )
            .unwrap()["id"],
            user.id
        );

        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let used = super::use_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Path(system.id.clone()),
            None,
            None,
        )
        .await
        .expect_err("use");
        let updated = super::update_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(Arc::new(listener_manager)),
            Path(system.id.clone()),
            None,
            None,
            axum::Json(super::UpdateConnectionPointRequest {
                name: Some("Renamed".into()),
                description: None,
                enabled: None,
            }),
        )
        .await
        .expect_err("update");
        let exposed = super::update_connection_point_exposed_channels(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(None),
            Path(system.id.clone()),
            None,
            None,
            axum::Json(super::UpdateExposedChannelsRequest { exposed_channels: Vec::new() }),
        )
        .await
        .expect_err("exposed surfaces");
        let mediators = Arc::new(
            crate::mediators::FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let (reconnect_listeners, _reconnect_dir) =
            crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let reconnected = super::reconnect_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(mediators),
            Extension(Arc::new(reconnect_listeners)),
            Path(system.id.clone()),
            None,
            None,
        )
        .await
        .expect_err("reconnect");
        for err in [used, updated, exposed, reconnected] {
            assert_eq!(err.0, StatusCode::NOT_FOUND);
        }
        let stored = points
            .get(&system.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((stored.name.as_str(), stored.use_count), ("Point", 0));
    }

    #[tokio::test]
    async fn an_edit_waits_for_a_continue_of_the_same_connection_point() {
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayType};
        use axum::Extension;
        use axum::extract::Path;

        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
                .await
                .unwrap(),
        );
        let gateway = Gateway::new("Partner".into(), String::new(), "did:peer:2.partner".into(), GatewayType::Remote);
        gateways
            .create(&gateway)
            .await
            .unwrap();
        let points = Arc::new(
            crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let paused = connection_point_for(&gateway.id);
        points
            .create(&paused)
            .await
            .unwrap();
        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let listener_manager = Arc::new(listener_manager);

        let continuing = crate::gateways::mediator_access::lock(&paused.id).await;
        let used = tokio::spawn(super::use_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Path(paused.id.clone()),
            None,
            None,
        ));
        let updated = tokio::spawn(super::update_connection_point(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(listener_manager),
            Path(paused.id.clone()),
            None,
            None,
            axum::Json(super::UpdateConnectionPointRequest {
                name: Some("Renamed".into()),
                description: None,
                enabled: None,
            }),
        ));
        let exposed = tokio::spawn(super::update_connection_point_exposed_channels(
            Extension(points.clone()),
            Extension(gateways.clone()),
            Extension(None),
            Path(paused.id.clone()),
            None,
            None,
            axum::Json(super::UpdateExposedChannelsRequest { exposed_channels: Vec::new() }),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        assert!(!used.is_finished() && !updated.is_finished() && !exposed.is_finished());
        let stored = points
            .get(&paused.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((stored.name.as_str(), stored.use_count), ("CP", 0));

        drop(continuing);
        let _ = used
            .await
            .unwrap()
            .expect("use after Continue");
        let _ = updated
            .await
            .unwrap()
            .expect("update after Continue");
        let _ = exposed
            .await
            .unwrap()
            .expect("exposed surfaces after Continue");
        let stored = points
            .get(&paused.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((stored.name.as_str(), stored.use_count), ("Renamed", 1));
    }

    #[tokio::test]
    async fn a_tenant_token_reads_but_cannot_change_a_connection_point_of_the_appliance_gateway() {
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayCreationType, GatewayType};
        use crate::tenancy::PatTenantContext;
        use axum::Extension;

        let dir = tempfile::tempdir().unwrap();
        let gateways = crate::gateways::FileSystemGatewayStore::new(
            dir.path().join("gateways"),
            Some("did:web:self.example".to_string()),
        )
        .await
        .unwrap();
        let appliance = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .expect("the store creates the appliance gateway on first boot");
        assert_eq!(appliance.tenant_id, None);
        let mut tenant_gateway = Gateway::new_with_creation_type(
            "Tenant gateway".to_string(),
            String::new(),
            "did:web:tenant.example".to_string(),
            GatewayType::Remote,
            GatewayCreationType::User,
        );
        tenant_gateway.tenant_id = Some("tenant-a".to_string());
        gateways
            .create(&tenant_gateway)
            .await
            .unwrap();

        let points = crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
            .await
            .unwrap();
        let appliance_point = connection_point_for(&appliance.id);
        let tenant_point = connection_point_for(&tenant_gateway.id);
        points
            .create(&appliance_point)
            .await
            .unwrap();
        points
            .create(&tenant_point)
            .await
            .unwrap();

        let tenant = Some(Extension(PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        }));
        let load = |id: String, context: Option<Extension<PatTenantContext>>, mutation: bool| {
            let (points, gateways) = (&points, &gateways);
            async move { super::load_accessible_connection_point(points, gateways, &id, &context, &None, mutation).await }
        };

        assert!(
            load(appliance_point.id.clone(), tenant.clone(), false)
                .await
                .is_ok()
        );
        let refused = load(appliance_point.id.clone(), tenant.clone(), true).await;
        assert_eq!(
            refused
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::FORBIDDEN)
        );
        assert!(
            load(appliance_point.id.clone(), None, true)
                .await
                .is_ok()
        );
        assert!(
            load(tenant_point.id.clone(), tenant, true)
                .await
                .is_ok()
        );
        let other_tenant = Some(Extension(PatTenantContext {
            token_id: "token-b".into(),
            tenant_id: "tenant-b".into(),
        }));
        for mutation in [false, true] {
            let hidden = load(tenant_point.id.clone(), other_tenant.clone(), mutation)
                .await
                .err();
            assert_eq!(
                hidden
                    .as_ref()
                    .map(|(status, _)| *status),
                Some(StatusCode::NOT_FOUND),
                "another tenant's connection point is hidden (mutation: {mutation})"
            );
            assert_eq!(
                hidden,
                load("no-such-connection-point".into(), other_tenant.clone(), mutation)
                    .await
                    .err(),
                "a hidden connection point answers exactly like a missing one (mutation: {mutation})"
            );
        }
    }

    #[tokio::test]
    async fn connection_point_routes_never_reach_a_payment_gateway() {
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::{Gateway, GatewayCreationType, GatewayRole, GatewayType};

        let dir = tempfile::tempdir().unwrap();
        let gateways = crate::gateways::FileSystemGatewayStore::new(dir.path().join("gateways"), None)
            .await
            .unwrap();
        let points = crate::gateways::connection_points::FileSystemConnectionPointStore::new(dir.path().join("points"))
            .await
            .unwrap();
        let mut ids = Vec::new();
        for role in [GatewayRole::Peer, GatewayRole::Payment] {
            let mut gateway = Gateway::new_with_creation_type(
                format!("{role:?}"),
                String::new(),
                format!("did:web:{role:?}.example").to_lowercase(),
                GatewayType::Remote,
                GatewayCreationType::User,
            );
            gateway.role = role;
            gateways
                .create(&gateway)
                .await
                .unwrap();
            let point = connection_point_for(&gateway.id);
            points
                .create(&point)
                .await
                .unwrap();
            ids.push(point.id);
        }

        let peer = super::load_accessible_connection_point(&points, &gateways, &ids[0], &None, &None, true).await;
        assert_eq!(
            peer.map(|(point, _)| point.id)
                .ok(),
            Some(ids[0].clone())
        );
        for mutation in [false, true] {
            let refused = super::load_accessible_connection_point(&points, &gateways, &ids[1], &None, &None, mutation)
                .await
                .err();
            assert_eq!(
                refused,
                Some((StatusCode::NOT_FOUND, "Connection point not found".to_string())),
                "mutation: {mutation}"
            );
        }

        let listed = super::list_connection_points(
            axum::Extension(Arc::new(points)),
            axum::Extension(Arc::new(gateways)),
            None,
            None,
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            listed
                .into_iter()
                .map(|point| serde_json::to_value(point).unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_string())
                .collect::<Vec<_>>(),
            vec![ids[0].clone()]
        );
    }

    async fn create_on_appliance_gateway(tenant: Option<crate::tenancy::PatTenantContext>) -> (StatusCode, usize) {
        use crate::gateways::connection_points::{ConnectionPointStore, FileSystemConnectionPointStore};
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::GatewayType;
        use crate::mediators::FileSystemMediatorStore;
        use axum::Extension;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().join("gateways"),
                Some("did:web:self.example".to_string()),
            )
            .await
            .unwrap(),
        );
        let appliance = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .expect("the store creates the appliance gateway on first boot");
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n",
        )
        .unwrap();
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap();

        let mut router = axum::Router::new()
            .route(
                "/v1/connection-points",
                axum::routing::post(
                    super::create_connection_point::<
                        FileSystemConnectionPointStore,
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(points.clone()))
            .layer(Extension(gateways))
            .layer(Extension(mediators))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(crate::config::GatewayConfig::default_config())))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network)))
            .layer(Extension(Arc::new(listener_manager)))
            .layer(Extension(None::<Arc<crate::integrations::FileSystemNotificationStore>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>))
            .layer(Extension(None::<Arc<crate::event_hook::EventHook>>))
            .layer(Extension(None::<Arc<crate::event_hook::MediatorDirectory>>));
        if let Some(tenant) = tenant {
            router = router.layer(Extension(tenant));
        }
        let body = serde_json::json!({
            "gateway_id": appliance.id,
            "mediator_id": "missing-mediator",
            "name": "Tenant point",
            "description": "",
            "expiry_seconds": null,
            "integration_id": null,
            "secret": "secret",
        });
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/connection-points")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let stored = points
            .list_all()
            .await
            .unwrap()
            .len();
        (response.status(), stored)
    }

    #[tokio::test]
    async fn a_tenant_token_cannot_create_a_connection_point_on_the_appliance_gateway() {
        let tenant = crate::tenancy::PatTenantContext {
            token_id: "token-a".into(),
            tenant_id: "tenant-a".into(),
        };
        assert_eq!(create_on_appliance_gateway(Some(tenant)).await, (StatusCode::FORBIDDEN, 0));
        assert_eq!(
            create_on_appliance_gateway(None).await,
            (StatusCode::NOT_FOUND, 0),
            "an appliance-wide caller passes the ownership check and stops at the missing mediator"
        );
    }

    /// What `POST /v1/connection-points` answered, and what it left behind.
    struct CreateOutcome {
        status: StatusCode,
        body: serde_json::Value,
        stored_points: usize,
        key_files: usize,
    }

    /// Creates a paused Connection Point (no mediator call) on a gateway whose DID
    /// domain is `did_domain`, through a stored mediator served at `mediator_endpoint`.
    async fn create_through_mediator(
        did_domain: &str,
        mediator_endpoint: &str,
        did_method: &str,
    ) -> CreateOutcome {
        use crate::gateways::connection_points::{ConnectionPointStore, FileSystemConnectionPointStore};
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::GatewayType;
        use crate::mediators::{FileSystemMediatorStore, MediatorStore};
        use axum::Extension;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().join("gateways"),
                Some("did:web:self.example".to_string()),
            )
            .await
            .unwrap(),
        );
        let appliance = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .unwrap();
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let host = url::Url::parse(mediator_endpoint)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        let mediator_did = format!("did:web:{host}");
        let mediator = crate::mediators::types::Mediator::new(
            "Mediator".to_string(),
            String::new(),
            mediator_did.clone(),
            Some(serde_json::json!({
                "id": mediator_did,
                "service": [{"serviceEndpoint": [{"uri": mediator_endpoint}]}],
            })),
        );
        mediators
            .create(&mediator)
            .await
            .unwrap();
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = {:?}\n",
            keys.to_string_lossy()
        ))
        .unwrap();
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": did_domain },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap();

        let router = axum::Router::new()
            .route(
                "/v1/connection-points",
                axum::routing::post(
                    super::create_connection_point::<
                        FileSystemConnectionPointStore,
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(points.clone()))
            .layer(Extension(gateways))
            .layer(Extension(mediators))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(crate::config::GatewayConfig::default_config())))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network)))
            .layer(Extension(Arc::new(listener_manager)))
            .layer(Extension(None::<Arc<crate::integrations::FileSystemNotificationStore>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>))
            .layer(Extension(None::<Arc<crate::event_hook::EventHook>>))
            .layer(Extension(None::<Arc<crate::event_hook::MediatorDirectory>>));
        let request = serde_json::json!({
            "gateway_id": appliance.id,
            "mediator_id": mediator.id,
            "name": "Local point",
            "description": "",
            "secret": "secret",
            "did_method": did_method,
            "await_mediator_access": true,
        });
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/connection-points")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        let stored_points = points
            .list_all()
            .await
            .unwrap()
            .len();
        let key_files = std::fs::read_dir(&keys).map_or(0, |entries| entries.count());
        CreateOutcome {
            status,
            body,
            stored_points,
            key_files,
        }
    }

    #[tokio::test]
    async fn a_did_web_on_a_localhost_gateway_is_refused_for_a_hosted_mediator_before_anything_is_written() {
        let refused = create_through_mediator("localhost:8451", "https://mediator.example.com", "web").await;

        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["code"], "did_method_unreachable");
        assert_eq!(refused.body["did_method"], "web");
        assert_eq!(refused.body["did_host"], "localhost:8451");
        assert_eq!(refused.body["mediator_host"], "mediator.example.com");
        assert_eq!(refused.stored_points, 0, "no connection point is stored");
        assert_eq!(refused.key_files, 0, "no DID or key is written");
    }

    /// Resolvers fetch a did:web over HTTPS, and a `localhost` DID domain names the
    /// gateway's HTTP listener, so even a local mediator can't resolve it.
    #[tokio::test]
    async fn a_did_web_on_a_localhost_gateway_is_refused_through_a_local_mediator() {
        let refused = create_through_mediator("localhost:8451", "http://localhost:7037", "web").await;

        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["code"], "did_method_unreachable");
        assert_eq!(refused.body["mediator_host"], serde_json::Value::Null);
        assert_eq!(refused.stored_points, 0, "no connection point is stored");
        assert_eq!(refused.key_files, 0, "no DID or key is written");
    }

    #[cfg(feature = "didwebvh")]
    #[tokio::test]
    async fn a_did_webvh_on_a_localhost_gateway_is_created_through_a_local_mediator() {
        let created = create_through_mediator("localhost:8451", "http://localhost:7037", "webvh").await;

        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        assert_eq!(created.body["connection_point"]["did_method"], "webvh");
        assert_eq!(created.stored_points, 1);
    }

    #[tokio::test]
    async fn a_did_peer_on_a_localhost_gateway_is_created_through_a_hosted_mediator() {
        let created = create_through_mediator("localhost:8451", "https://mediator.example.com", "peer").await;

        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        assert_eq!(created.body["connection_point"]["did_method"], "peer");
        assert_eq!(created.stored_points, 1);
    }

    /// A mediator on the same private network may fetch the DID document, so a
    /// private DID domain only defaults to did:peer and never refuses did:web.
    #[tokio::test]
    async fn a_did_web_on_a_private_gateway_is_created_through_a_hosted_mediator() {
        let created = create_through_mediator("192.168.1.2:9000", "https://mediator.example.com", "web").await;

        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        assert_eq!(created.body["connection_point"]["did_method"], "web");
        assert_eq!(created.stored_points, 1);
    }

    #[tokio::test]
    async fn a_did_web_through_a_hosted_directory_mediator_is_refused_before_its_record_is_stored() {
        use crate::gateways::FileSystemConnectionPointStore;
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::GatewayType;
        use crate::mediators::{FileSystemMediatorStore, MediatorStore};
        use axum::Extension;
        use tower::ServiceExt;

        let did = "did:web:directory-reach.example";
        crate::mediators::utils::test_documents::install(
            did,
            serde_json::json!({
                "id": did,
                "service": [{"serviceEndpoint": [{"uri": "https://mediator.example.com"}]}],
            }),
        );
        let (url, _) = crate::event_hook::tests_support::serve(
            200,
            Box::leak(
                serde_json::json!({"items": [{"did": did, "name": "Shared"}]})
                    .to_string()
                    .into_boxed_str(),
            ),
        )
        .await;
        let settings = crate::event_hook::EventHookSettings {
            directory_url: Some(url),
            ..crate::event_hook::EventHookSettings::default()
        };
        let directory = crate::event_hook::MediatorDirectory::new(&settings)
            .await
            .unwrap();
        directory.entries().await;
        let directory_id = crate::event_hook::DirectoryEntry {
            did: did.into(),
            name: "Shared".into(),
        }
        .id();

        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().join("gateways"),
                Some("did:web:self.example".to_string()),
            )
            .await
            .unwrap(),
        );
        let appliance = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .unwrap();
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = {:?}\n",
            keys.to_string_lossy()
        ))
        .unwrap();
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "localhost:8451" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap();

        let router = axum::Router::new()
            .route(
                "/v1/connection-points",
                axum::routing::post(
                    super::create_connection_point::<
                        FileSystemConnectionPointStore,
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(points.clone()))
            .layer(Extension(gateways))
            .layer(Extension(mediators.clone()))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(crate::config::GatewayConfig::default_config())))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network)))
            .layer(Extension(Arc::new(listener_manager)))
            .layer(Extension(None::<Arc<crate::integrations::FileSystemNotificationStore>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>))
            .layer(Extension(None::<Arc<crate::event_hook::EventHook>>))
            .layer(Extension(Some(directory)));
        let body = serde_json::json!({
            "gateway_id": appliance.id,
            "mediator_id": directory_id,
            "name": "Local point",
            "description": "",
            "secret": "secret",
            "did_method": "web",
            "await_mediator_access": true,
        });
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/connection-points")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&bytes));
        let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(refused["code"], "did_method_unreachable");
        assert_eq!(refused["mediator_host"], "mediator.example.com");
        assert!(
            mediators
                .list_all()
                .await
                .unwrap()
                .is_empty(),
            "a refused request stores no directory mediator record"
        );
        assert!(
            points
                .list_all()
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read_dir(&keys).map_or(0, |entries| entries.count()), 0, "no DID or key is written");
    }

    #[tokio::test]
    async fn a_token_denied_the_new_connection_point_id_is_refused_before_any_mediator_record_is_stored() {
        use crate::gateways::FileSystemConnectionPointStore;
        use crate::gateways::connection_points::ConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::GatewayType;
        use crate::mediators::{FileSystemMediatorStore, MediatorStore};
        use axum::Extension;
        use tower::ServiceExt;

        let did = "did:web:scope-order.example";
        let (url, _) = crate::event_hook::tests_support::serve(
            200,
            Box::leak(
                serde_json::json!({"items": [{"did": did, "name": "Shared"}]})
                    .to_string()
                    .into_boxed_str(),
            ),
        )
        .await;
        let settings = crate::event_hook::EventHookSettings {
            directory_url: Some(url),
            ..crate::event_hook::EventHookSettings::default()
        };
        let directory = crate::event_hook::MediatorDirectory::new(&settings)
            .await
            .unwrap();
        directory.entries().await;
        let directory_id = crate::event_hook::DirectoryEntry {
            did: did.into(),
            name: "Shared".into(),
        }
        .id();

        let dir = tempfile::tempdir().unwrap();
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().join("gateways"),
                Some("did:web:self.example".to_string()),
            )
            .await
            .unwrap(),
        );
        let appliance = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .unwrap();
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, _listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n",
        )
        .unwrap();
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap();
        let scope =
            crate::auth_manager::pat::PatResourceScope(Arc::new(regex::Regex::new(r"\Adirectory:.*\z").unwrap()));

        let router = axum::Router::new()
            .route(
                "/v1/connection-points",
                axum::routing::post(
                    super::create_connection_point::<
                        FileSystemConnectionPointStore,
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(points.clone()))
            .layer(Extension(gateways))
            .layer(Extension(mediators.clone()))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(crate::config::GatewayConfig::default_config())))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network)))
            .layer(Extension(Arc::new(listener_manager)))
            .layer(Extension(None::<Arc<crate::integrations::FileSystemNotificationStore>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>))
            .layer(Extension(None::<Arc<crate::event_hook::EventHook>>))
            .layer(Extension(Some(directory)))
            .layer(Extension(scope));
        let body = serde_json::json!({
            "gateway_id": appliance.id,
            "mediator_id": directory_id,
            "name": "Scoped point",
            "description": "",
            "secret": "secret",
        });
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/connection-points")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            mediators
                .list_all()
                .await
                .unwrap()
                .is_empty(),
            "a refused request stores no mediator record, so no created notification can follow"
        );
        assert!(
            points
                .list_all()
                .await
                .unwrap()
                .is_empty()
        );
    }

    struct PauseFixture {
        router: axum::Router,
        points: Arc<crate::gateways::FileSystemConnectionPointStore>,
        gateway_id: String,
        mediator_id: String,
        keys: std::path::PathBuf,
        _dir: tempfile::TempDir,
        _listener_dir: tempfile::TempDir,
    }

    async fn pause_fixture(mediator_did: &str) -> PauseFixture {
        use crate::gateways::FileSystemConnectionPointStore;
        use crate::gateways::store::GatewayStore;
        use crate::gateways::types::GatewayType;
        use crate::mediators::{FileSystemMediatorStore, MediatorStore};
        use axum::Extension;

        super::super::test_mediator::install(
            mediator_did,
            Ok((
                "oob-paused".to_string(),
                "https://mediator.example/oob?_oobid=oob-paused".to_string(),
                serde_json::json!({"@id": "invitation-1"}),
            )),
        );
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let gateways = Arc::new(
            crate::gateways::FileSystemGatewayStore::new(
                dir.path().join("gateways"),
                Some("did:web:self.example".to_string()),
            )
            .await
            .unwrap(),
        );
        let gateway_id = gateways
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .find(|gateway| gateway.gateway_type == GatewayType::SelfGateway)
            .unwrap()
            .id;
        let points = Arc::new(
            FileSystemConnectionPointStore::new(dir.path().join("points"))
                .await
                .unwrap(),
        );
        let mediators = Arc::new(
            FileSystemMediatorStore::new(dir.path().join("mediators"))
                .await
                .unwrap(),
        );
        let mediator = crate::mediators::types::Mediator::new(
            "Mediator X".to_string(),
            String::new(),
            mediator_did.to_string(),
            Some(serde_json::json!({
                "id": mediator_did,
                "service": [{"serviceEndpoint": [{"uri": "https://mediator.example"}]}],
            })),
        );
        mediators
            .create(&mediator)
            .await
            .unwrap();
        let (vc_issuer, _issuer_dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let (listener_manager, listener_dir) = crate::gateways::test_helpers::test_listener_manager(dir.path()).await;
        let bootstrap: crate::config::BootstrapConfig = toml::from_str(&format!(
            "backup_encryption_key = \"env://UNUSED\"\n[tls]\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n[storage_paths]\nconnection_points = {:?}\n",
            keys.to_string_lossy()
        ))
        .unwrap();
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .unwrap();

        let router = axum::Router::new()
            .route(
                "/v1/connection-points",
                axum::routing::post(
                    super::create_connection_point::<
                        FileSystemConnectionPointStore,
                        crate::gateways::FileSystemGatewayStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .route(
                "/v1/connection-points/{id}/continue",
                axum::routing::post(
                    super::continue_connection_point::<FileSystemConnectionPointStore, FileSystemMediatorStore>,
                ),
            )
            .route(
                "/v1/connection-points/{id}/mediator-access",
                axum::routing::get(
                    super::get_connection_point_mediator_access::<
                        FileSystemConnectionPointStore,
                        FileSystemMediatorStore,
                    >,
                ),
            )
            .layer(Extension(points.clone()))
            .layer(Extension(gateways))
            .layer(Extension(mediators))
            .layer(Extension(Arc::new(vc_issuer)))
            .layer(Extension(Arc::new(crate::config::GatewayConfig::default_config())))
            .layer(Extension(Arc::new(bootstrap)))
            .layer(Extension(Arc::new(network)))
            .layer(Extension(Arc::new(listener_manager)))
            .layer(Extension(None::<Arc<crate::integrations::FileSystemNotificationStore>>))
            .layer(Extension(None::<Arc<dyn crate::storage::DidLogStorage>>))
            .layer(Extension(None::<Arc<dyn crate::identity::didwebvh::DidWebVhIdentityStore>>))
            .layer(Extension(None::<Arc<crate::event_hook::EventHook>>))
            .layer(Extension(None::<Arc<crate::event_hook::MediatorDirectory>>));
        PauseFixture {
            router,
            points,
            gateway_id,
            mediator_id: mediator.id,
            keys,
            _dir: dir,
            _listener_dir: listener_dir,
        }
    }

    async fn call(
        router: &axum::Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt;
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        body.map(|body| body.to_string())
                            .unwrap_or_default(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    fn create_body(
        fixture: &PauseFixture,
        await_mediator_access: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "gateway_id": fixture.gateway_id,
            "mediator_id": fixture.mediator_id,
            "name": "Partner",
            "description": "",
            "secret": "s3cret",
            "did_method": "peer",
            "await_mediator_access": await_mediator_access,
        })
    }

    #[tokio::test]
    async fn a_paused_connection_point_waits_for_both_dids_then_opens_its_invitation() {
        use crate::gateways::connection_points::ConnectionPointStore;
        let fixture = pause_fixture("did:web:paused-cp.mediator-access.example").await;

        let (status, created) =
            call(&fixture.router, "POST", "/v1/connection-points", Some(create_body(&fixture, true))).await;
        assert_eq!(status, StatusCode::OK, "{created}");
        assert_eq!(created["connection_point"]["secret"], "s3cret", "creation shows the secret once");
        let id = created["connection_point"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let access = &created["mediator_access"];
        assert_eq!(access["mediator_name"], "Mediator X");
        let roles: Vec<&str> = access["dids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|did| did["role"].as_str().unwrap())
            .collect();
        assert_eq!(roles, ["connection_point", "permanent"]);
        let permanent_did = access["dids"][1]["did"]
            .as_str()
            .unwrap()
            .to_string();

        let stored = fixture
            .points
            .get(&id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.awaiting_mediator_access);
        assert!(stored.oob_url.is_empty(), "no invitation before the mediator admits the DIDs");
        let reserved = stored
            .reserved_permanent
            .clone()
            .unwrap();
        assert_eq!(reserved.did, permanent_did);
        assert!(
            fixture
                .keys
                .join(&reserved.cp_id)
                .join("key_0.json")
                .exists(),
            "the reserved keys are on disk"
        );
        assert!(
            fixture
                .points
                .get(&reserved.cp_id)
                .await
                .unwrap()
                .is_none(),
            "the permanent connection point is stored only when the pairing completes"
        );

        let (status, resumed) =
            call(&fixture.router, "GET", &format!("/v1/connection-points/{id}/mediator-access"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resumed["dids"], access["dids"]);

        super::super::test_mediator::unresolvable(&permanent_did);
        let (status, failed) =
            call(&fixture.router, "POST", &format!("/v1/connection-points/{id}/continue"), None).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{failed}");
        assert!(
            fixture
                .points
                .get(&id)
                .await
                .unwrap()
                .unwrap()
                .awaiting_mediator_access,
            "a DID the mediator can't resolve keeps the pause"
        );

        super::super::test_mediator::admit(&permanent_did);
        super::super::test_mediator::refuse(&permanent_did);
        let (status, refused) =
            call(&fixture.router, "POST", &format!("/v1/connection-points/{id}/continue"), None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(refused["code"], "mediator_access_refused");
        assert_eq!(refused["role"], "permanent");
        assert_eq!(refused["did"], permanent_did.as_str());
        assert!(
            fixture
                .points
                .get(&id)
                .await
                .unwrap()
                .unwrap()
                .awaiting_mediator_access,
            "a refusal keeps the pause"
        );

        super::super::test_mediator::admit(&permanent_did);
        let (status, opened) =
            call(&fixture.router, "POST", &format!("/v1/connection-points/{id}/continue"), None).await;
        assert_eq!(status, StatusCode::OK, "{opened}");
        assert_eq!(opened["connection_point"]["oob_url"], "https://mediator.example/oob?_oobid=oob-paused");
        assert_eq!(opened["connection_point"]["secret"], "s3cret", "the continue that opens the invitation shows it");
        assert!(
            opened
                .get("mediator_access")
                .is_none()
        );
        let (status, again) =
            call(&fixture.router, "POST", &format!("/v1/connection-points/{id}/continue"), None).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["connection_point"]["id"], id.as_str());
        assert!(
            again["connection_point"]
                .get("secret")
                .is_none(),
            "a continue of a point that is no longer paused does not return the secret again"
        );
        let stored = fixture
            .points
            .get(&id)
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.awaiting_mediator_access);
        assert_eq!(stored.reserved_permanent, Some(reserved), "the reservation stays for approval");
    }

    #[tokio::test]
    async fn a_connection_point_created_without_the_pause_reserves_no_did() {
        use crate::gateways::connection_points::ConnectionPointStore;
        let fixture = pause_fixture("did:web:unpaused-cp.mediator-access.example").await;

        let (status, created) =
            call(&fixture.router, "POST", "/v1/connection-points", Some(create_body(&fixture, false))).await;
        assert_eq!(status, StatusCode::OK, "{created}");
        assert!(
            created
                .get("mediator_access")
                .is_none()
        );
        let id = created["connection_point"]["id"]
            .as_str()
            .unwrap();
        let stored = fixture
            .points
            .get(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.reserved_permanent, None);
        assert!(!stored.awaiting_mediator_access);
        assert_eq!(stored.oob_url, "https://mediator.example/oob?_oobid=oob-paused");
        assert_eq!(
            std::fs::read_dir(&fixture.keys)
                .unwrap()
                .count(),
            1,
            "only the connection point's own keys"
        );
    }

    /// A paused acceptance's temporary point is a System point holding the inviter's
    /// invitation URL and secret. Once its setup is sent it is no longer paused, and Continue
    /// would return the whole record; both pause routes must answer 404 for it instead.
    #[tokio::test]
    async fn the_pause_routes_neither_return_nor_continue_a_system_connection_point() {
        use crate::gateways::connection_points::ConnectionPointStore;
        let fixture = pause_fixture("did:web:system-cp.mediator-access.example").await;
        let mut sent = connection_point_for(&fixture.gateway_id);
        sent.cp_type = crate::gateways::connection_points::ConnectionPointType::System;
        sent.oob_url = "https://mediator.example/oob?_oobid=inviter-oob".to_string();
        sent.secret = "inviter-invitation-secret".to_string();
        let mut paused = sent.clone();
        paused.id = uuid::Uuid::new_v4().to_string();
        paused.awaiting_mediator_access = true;
        for point in [&sent, &paused] {
            fixture
                .points
                .create(point)
                .await
                .unwrap();
        }

        for point in [&sent, &paused] {
            for (method, route) in [("POST", "continue"), ("GET", "mediator-access")] {
                let (status, body) =
                    call(&fixture.router, method, &format!("/v1/connection-points/{}/{route}", point.id), None).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{method} {route}: {body}");
                let body = body.to_string();
                assert!(!body.contains("inviter-oob") && !body.contains("inviter-invitation-secret"), "{body}");
            }
        }
    }
}
