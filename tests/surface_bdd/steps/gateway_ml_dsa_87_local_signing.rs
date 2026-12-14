use base64::Engine;
use cucumber::{given, then, when};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use crate::steps::trust_agent_signing_results::{forwarded_credential, issued_token, jwt_parts};
use crate::steps::when::{ensure_gateway_running, gateway_is_running};
use crate::world::SurfaceWorld;

/// Multicodec `mldsa-87-pub`.
const ML_DSA_87_MULTICODEC: [u8; 2] = [0x92, 0x24];

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// The latest document of the gateway's published DID log.
async fn gateway_did_document(world: &mut SurfaceWorld) -> Value {
    ensure_gateway_running(world).await;
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    let log = reqwest::get(format!("http://127.0.0.1:{port}/.well-known/did.jsonl"))
        .await
        .expect("fetch the gateway DID log")
        .text()
        .await
        .expect("read the gateway DID log");
    let latest: Value = serde_json::from_str(
        log.lines()
            .rfind(|line| !line.trim().is_empty())
            .expect("the gateway DID log has a version"),
    )
    .expect("a DID log version is JSON");
    latest["state"].clone()
}

/// The raw public key of the ML-DSA-87 Multikey `method_id` the document lists under `relationship`.
fn ml_dsa_87_key(
    document: &Value,
    method_id: &str,
    relationship: &str,
) -> Vec<u8> {
    assert!(
        document[relationship]
            .as_array()
            .is_some_and(|ids| ids
                .iter()
                .any(|id| id == method_id)),
        "{method_id} is not listed under {relationship}: {document}"
    );
    let method = document["verificationMethod"]
        .as_array()
        .and_then(|methods| {
            methods
                .iter()
                .find(|method| method["id"] == method_id)
        })
        .unwrap_or_else(|| panic!("the gateway DID does not publish {method_id}: {document}"));
    assert_eq!(method["type"], "Multikey", "{method}");
    let (_, bytes) = multibase::decode(
        method["publicKeyMultibase"]
            .as_str()
            .expect("a publicKeyMultibase"),
    )
    .expect("multibase");
    bytes
        .strip_prefix(&ML_DSA_87_MULTICODEC)
        .unwrap_or_else(|| panic!("{method_id} is not an ML-DSA-87 key: {method}"))
        .to_vec()
}

fn jcs(value: &Value) -> String {
    serde_json_canonicalizer::to_string(value).expect("canonical JSON")
}

#[given(expr = "the gateway signs with its own {string} key")]
fn gateway_signs_with_its_own_key(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    assert!(!gateway_is_running(world), "the gateway reads did.signing_key_algorithm when it starts");
    world
        .surface_config
        .signing_key_algorithm = Some(match algorithm.as_str() {
        "mldsa87" => "mldsa87",
        "ed25519" => "ed25519",
        other => panic!("no signing key algorithm {other:?}"),
    });
}

#[given("the gateway has created its identity")]
async fn gateway_has_created_its_identity(world: &mut SurfaceWorld) {
    world
        .surface_config
        .keeps_gateway_log = true;
    ensure_gateway_running(world).await;
}

#[when(expr = "the gateway is started again set to sign with its own {string} key")]
async fn gateway_started_again_with_its_own_key(
    world: &mut SurfaceWorld,
    algorithm: String,
) {
    let infra = world
        .infra
        .as_mut()
        .expect("the gateway has run");
    infra.gateway.stop();
    let base = infra
        ._temp_dir
        .path()
        .to_path_buf();
    crate::bdd_support::config::single_surface_writer::set_signing_key_algorithm(&base, &algorithm);
    let mut gateway = crate::bdd_support::gateway_process::GatewayProcess::start_surface_logged_with_env(
        &base.join("config.toml"),
        &base,
        &Default::default(),
    );
    infra.startup_exit = Some(
        gateway
            .wait_for_exit(std::time::Duration::from_secs(60))
            .await
            .unwrap_or_else(|error| panic!("the gateway did not refuse to start: {error}")),
    );
    infra.gateway = gateway;
}

#[then(expr = "the credential MCP server {string} received verifies under the gateway DID's ML-DSA-87 key")]
async fn forwarded_credential_verifies_under_the_gateway_key(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let mut credential = forwarded_credential(world, &server_name);
    let credential_bytes = serde_json::to_vec(&credential)
        .expect("JSON")
        .len();
    let proof = credential
        .as_object_mut()
        .and_then(|members| members.remove("proof"))
        .expect("the credential carries a proof");
    let method_id = proof["verificationMethod"]
        .as_str()
        .expect("the proof names its verification method");
    let document = gateway_did_document(world).await;
    let did = document["id"]
        .as_str()
        .expect("the gateway DID document names its DID");
    assert_eq!(credential["issuer"], json!(did), "the gateway issued it: {credential}");
    assert_eq!(method_id, format!("{did}#key-3"), "{proof}");
    assert_eq!(proof["@context"], credential["@context"], "the proof carries the credential's context: {proof}");
    let public_key = ml_dsa_87_key(&document, method_id, "assertionMethod");

    let mut config = proof.clone();
    let proof_value = config
        .as_object_mut()
        .and_then(|members| members.remove("proofValue"))
        .expect("a proofValue");
    let proof_value = proof_value
        .as_str()
        .expect("a string proofValue");
    assert!(proof_value.starts_with('z'), "the proofValue is base58btc: {proof_value}");
    let (_, signature) = multibase::decode(proof_value).expect("multibase");
    let mut hash_data = Sha512::digest(jcs(&config).as_bytes()).to_vec();
    hash_data.extend_from_slice(&Sha512::digest(jcs(&credential).as_bytes()));
    affinidi_crypto::ml_dsa::verify_ml_dsa_87(&public_key, &hash_data, &signature)
        .expect("the proof verifies under the key the gateway DID publishes");
    println!("ML-DSA-87 local credential: {credential_bytes} bytes; proofValue {} characters", proof_value.len());
}

#[then(expr = "the issued token is signed with ML-DSA-87 by the gateway DID's key {string}")]
async fn issued_token_is_signed_with_the_gateway_ml_dsa_87_key(
    world: &mut SurfaceWorld,
    fragment: String,
) {
    let token = issued_token(world);
    let (header, claims) = jwt_parts(&token);
    let document = gateway_did_document(world).await;
    let did = document["id"]
        .as_str()
        .expect("the gateway DID document names its DID");
    let method_id = format!("{did}#{fragment}");
    assert_eq!(header["alg"], "ML-DSA-87", "{header}");
    assert_eq!(header["kid"], json!(method_id), "the kid is the gateway DID's key: {header}");
    assert_eq!(claims["iss"], json!(did), "{claims}");
    let public_key = ml_dsa_87_key(&document, &method_id, "assertionMethod");
    let (signing_input, signature) = token
        .rsplit_once('.')
        .expect("a compact JWS");
    affinidi_crypto::ml_dsa::verify_ml_dsa_87(
        &public_key,
        signing_input.as_bytes(),
        &b64()
            .decode(signature)
            .expect("base64url"),
    )
    .expect("the token verifies under the key the gateway DID publishes");
    println!("ML-DSA-87 local token: {} bytes", token.len());
}

/// The key the gateway publishes in its JWKS under `kid`.
async fn published_key(
    world: &mut SurfaceWorld,
    kid: &Value,
) -> Value {
    let port = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .gateway_port;
    let jwks: Value = reqwest::get(format!("http://127.0.0.1:{port}/api/oauth2/jwks.json"))
        .await
        .expect("the key set request completes")
        .json()
        .await
        .expect("a JSON key set");
    jwks["keys"]
        .as_array()
        .and_then(|keys| {
            keys.iter()
                .find(|key| key["kid"] == *kid)
        })
        .cloned()
        .unwrap_or_else(|| panic!("no published key {kid}: {jwks}"))
}

#[then("the issued token verifies under the ML-DSA-87 key the gateway publishes for verifiers")]
async fn issued_token_verifies_under_the_published_ml_dsa_87_key(world: &mut SurfaceWorld) {
    let token = issued_token(world);
    let (header, _) = jwt_parts(&token);
    let key = published_key(world, &header["kid"]).await;
    assert_eq!((&key["kty"], &key["alg"]), (&json!("AKP"), &json!("ML-DSA-87")), "{key}");
    let public_key = b64()
        .decode(
            key["pub"]
                .as_str()
                .expect("an AKP pub"),
        )
        .expect("base64url");
    let (signing_input, signature) = token
        .rsplit_once('.')
        .expect("a compact JWS");
    affinidi_crypto::ml_dsa::verify_ml_dsa_87(
        &public_key,
        signing_input.as_bytes(),
        &b64()
            .decode(signature)
            .expect("base64url"),
    )
    .expect("the token verifies under the published key");
}

#[then("the issued token is signed with EdDSA by the gateway's own key")]
async fn issued_token_is_signed_with_eddsa(world: &mut SurfaceWorld) {
    use ed25519_dalek::Verifier as _;

    let token = issued_token(world);
    let (header, _) = jwt_parts(&token);
    assert_eq!(header["alg"], "EdDSA", "{header}");
    assert_eq!(header["kid"], "key-1", "{header}");
    let key = published_key(world, &header["kid"]).await;
    assert_eq!((&key["kty"], &key["crv"]), (&json!("OKP"), &json!("Ed25519")), "{key}");
    let public: [u8; 32] = b64()
        .decode(
            key["x"]
                .as_str()
                .expect("an OKP x"),
        )
        .expect("base64url")
        .try_into()
        .expect("32 bytes");
    let (signing_input, signature) = token
        .rsplit_once('.')
        .expect("a compact JWS");
    let signature = ed25519_dalek::Signature::from_slice(
        &b64()
            .decode(signature)
            .expect("base64url"),
    )
    .expect("an Ed25519 signature");
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .expect("an Ed25519 key")
        .verify(signing_input.as_bytes(), &signature)
        .expect("the token verifies under the published key");
}

#[then("the published token keys are ML-DSA-87 keys only")]
async fn published_token_keys_are_ml_dsa_87_only(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("the verifier read the keys");
    assert_eq!(response.status, 200, "{}", response.body);
    let keys = response.body["keys"]
        .as_array()
        .unwrap_or_else(|| panic!("a key set: {}", response.body));
    assert!(!keys.is_empty(), "{}", response.body);
    for key in keys {
        assert_eq!((&key["kty"], &key["alg"]), (&json!("AKP"), &json!("ML-DSA-87")), "{key}");
    }
}

/// The algorithm of the key `document` publishes as `method_id`.
fn key_algorithm(
    document: &Value,
    method_id: &str,
) -> &'static str {
    let method = document["verificationMethod"]
        .as_array()
        .and_then(|methods| {
            methods
                .iter()
                .find(|method| method["id"] == method_id)
        })
        .unwrap_or_else(|| panic!("the gateway DID does not publish {method_id}: {document}"));
    if method["publicKeyJwk"]["crv"] == "Ed25519" {
        return "Ed25519";
    }
    let (_, bytes) = multibase::decode(
        method["publicKeyMultibase"]
            .as_str()
            .expect("a publicKeyMultibase"),
    )
    .expect("multibase");
    match bytes.get(..2) {
        Some([0xed, 0x01]) => "Ed25519",
        Some(prefix) if prefix == ML_DSA_87_MULTICODEC => "ML-DSA-87",
        _ => panic!("{method_id} is neither an Ed25519 nor an ML-DSA-87 key: {method}"),
    }
}

#[then(expr = "the gateway DID lists only {string} keys under {string}")]
async fn gateway_did_lists_one_algorithm_under(
    world: &mut SurfaceWorld,
    algorithm: String,
    relationship: String,
) {
    let document = gateway_did_document(world).await;
    let listed = document[relationship.as_str()]
        .as_array()
        .unwrap_or_else(|| panic!("the gateway DID has no {relationship}: {document}"));
    assert!(!listed.is_empty(), "{relationship} lists no key: {document}");
    for id in listed {
        let id = id
            .as_str()
            .expect("a verification method id");
        assert_eq!(key_algorithm(&document, id), algorithm, "{id} under {relationship}: {document}");
    }
}

#[then(expr = "the gateway DID lists its Ed25519 key {string} under {string}")]
async fn gateway_did_lists_its_ed25519_key_under(
    world: &mut SurfaceWorld,
    fragment: String,
    relationship: String,
) {
    let document = gateway_did_document(world).await;
    let did = document["id"]
        .as_str()
        .expect("the gateway DID document names its DID");
    let method_id = format!("{did}#{fragment}");
    assert!(
        document[relationship.as_str()]
            .as_array()
            .is_some_and(|ids| ids
                .iter()
                .any(|id| *id == method_id.as_str())),
        "{method_id} is not listed under {relationship}: {document}"
    );
    assert_eq!(key_algorithm(&document, &method_id), "Ed25519", "{document}");
}
