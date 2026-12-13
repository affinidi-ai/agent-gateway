use base64::Engine;
use cucumber::{given, then};
use serde_json::{Value, json};

use crate::bdd_support::signing_trust_agent::SigningTrustAgent;
use crate::steps::trust_agent_signing_results::{agent, connect_signing_trust_agent, issued_token, jwt_parts};
use crate::world::SurfaceWorld;

/// The default `[mcp_http] max_header_bytes`.
const MCP_HEADER_LIMIT_BYTES: usize = 16 * 1024;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

fn replace_id_jag(
    world: &mut SurfaceWorld,
    owner: &str,
    change: impl FnOnce(&str, &str, &str) -> String,
) {
    let id_jag = world
        .sts_id_jags
        .get(owner)
        .cloned()
        .expect("an ID-JAG was obtained");
    let parts: Vec<&str> = id_jag.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        panic!("not a compact JWT: {id_jag}");
    };
    world
        .sts_id_jags
        .insert(owner.to_string(), change(header, payload, signature));
}

#[given(
    expr = "the operator has connected, with control_key_algorithm {string}, a trust agent whose context {string} signs tokens with an ML-DSA-87 key"
)]
async fn operator_has_connected_an_ml_dsa_87_trust_agent(
    world: &mut SurfaceWorld,
    algorithm: String,
    context_id: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let agent = SigningTrustAgent::start_with_ml_dsa_87_token_key(&context_id).await;
    let control = json!({ "control_identity": "webvh", "control_key_algorithm": algorithm });
    connect_signing_trust_agent(world, agent, control).await;
}

#[given(
    "the operator has connected a trust agent that holds the update key of its did:webvh under the name of that DID's ML-DSA-87 method"
)]
async fn operator_has_connected_a_trust_agent_naming_its_update_key_as_the_ml_dsa_87_method(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_gateway_running(world).await;
    let agent = SigningTrustAgent::start_with_update_key_named_as_its_ml_dsa_87_method("orders").await;
    let control = json!({ "control_identity": "webvh", "control_key_algorithm": "ed25519" });
    connect_signing_trust_agent(world, agent, control).await;
}

#[given(
    expr = "the operator has connected a trust agent whose context {string} signs tokens with an ML-DSA-87 key it names by its record"
)]
async fn operator_has_connected_an_ml_dsa_87_trust_agent_naming_its_key_by_record(
    world: &mut SurfaceWorld,
    context_id: String,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let agent = SigningTrustAgent::start_with_ml_dsa_87_token_key_by_record(&context_id).await;
    let control = json!({ "control_identity": "webvh", "control_key_algorithm": "ed25519" });
    connect_signing_trust_agent(world, agent, control).await;
}

#[given(expr = "the signature of agent {string}'s ID-JAG is forged")]
async fn id_jag_signature_is_forged(
    world: &mut SurfaceWorld,
    owner: String,
) {
    let forger = affinidi_crypto::ml_dsa::generate_ml_dsa_87(Some(&[42u8; 32]));
    replace_id_jag(world, &owner, |header, payload, _| {
        let input = format!("{header}.{payload}");
        let signature =
            affinidi_crypto::ml_dsa::sign_ml_dsa_87(&forger.private_bytes, input.as_bytes()).expect("the forger signs");
        format!("{input}.{}", b64().encode(signature))
    });
}

#[given(expr = "the header of agent {string}'s ID-JAG names {string} as its algorithm")]
async fn id_jag_header_names_another_algorithm(
    world: &mut SurfaceWorld,
    owner: String,
    alg: String,
) {
    replace_id_jag(world, &owner, |header, payload, signature| {
        let mut header: Value = serde_json::from_slice(
            &b64()
                .decode(header)
                .expect("base64url"),
        )
        .expect("JSON");
        header["alg"] = json!(alg);
        format!("{}.{payload}.{signature}", b64().encode(serde_json::to_vec(&header).expect("header")))
    });
}

#[given(expr = "agent {string}'s ID-JAG claims issuer {string} and is re-signed by the trust agent's key")]
async fn id_jag_claims_another_issuer(
    world: &mut SurfaceWorld,
    owner: String,
    issuer: String,
) {
    let id_jag = world
        .sts_id_jags
        .get(&owner)
        .cloned()
        .expect("an ID-JAG was obtained");
    let (header, rest) = id_jag
        .split_once('.')
        .expect("a compact JWT");
    let (payload, _) = rest
        .split_once('.')
        .expect("a compact JWT");
    let mut claims: Value = serde_json::from_slice(
        &b64()
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON");
    claims["iss"] = json!(issuer);
    let input = format!("{header}.{}", b64().encode(serde_json::to_vec(&claims).expect("claims")));
    let signature = agent(world).ml_dsa_87_signature(&input);
    world
        .sts_id_jags
        .insert(owner, format!("{input}.{signature}"));
}

#[then("the issued token is signed with ML-DSA-87 by the trust agent's key")]
async fn issued_token_is_signed_with_ml_dsa_87(world: &mut SurfaceWorld) {
    let token = issued_token(world);
    let (header, _) = jwt_parts(&token);
    let agent = agent(world);
    assert_eq!(header["alg"], "ML-DSA-87", "{header}");
    assert_eq!(header["kid"], json!(agent.key_id()), "the kid is the key's verification method: {header}");
    assert!(agent.signed_ml_dsa_87_jws(&token), "the trust agent's ML-DSA-87 key did not sign {token}");
}

#[then("the issued token names the did:webvh of the trust agent's key as its issuer")]
async fn issued_token_names_the_did_webvh(world: &mut SurfaceWorld) {
    let (_, claims) = jwt_parts(&issued_token(world));
    let (did, _) = agent(world)
        .key_id()
        .split_once('#')
        .expect("the key is a verification method");
    assert!(did.starts_with("did:webvh:"), "{did}");
    assert_eq!(claims["iss"], json!(did), "{claims}");
}

#[then(
    "the issued token names its context's did:webvh as its issuer and that DID's method publishing the key as its kid"
)]
async fn issued_token_names_the_context_did_webvh_method(world: &mut SurfaceWorld) {
    let token = issued_token(world);
    let (header, claims) = jwt_parts(&token);
    let agent = agent(world);
    let (did, method) = agent.ml_dsa_87_method();
    assert_eq!(header["alg"], "ML-DSA-87", "{header}");
    assert_eq!(header["kid"], json!(method), "{header}");
    assert_eq!(claims["iss"], json!(did), "{claims}");
    assert!(agent.signed_ml_dsa_87_jws(&token), "the trust agent's ML-DSA-87 key did not sign {token}");
}

#[then("the issued token fits in a request's headers within the gateway's 16 KiB limit")]
async fn issued_token_fits_the_header_limit(world: &mut SurfaceWorld) {
    let token = issued_token(world);
    let header_bytes = "authorization".len() + "Bearer ".len() + token.len() + 4;
    assert!(
        header_bytes < MCP_HEADER_LIMIT_BYTES / 2,
        "an ML-DSA-87 token in an Authorization header takes {header_bytes} bytes, under half the {MCP_HEADER_LIMIT_BYTES} byte limit"
    );
}

#[then("the published token keys include the trust agent's ML-DSA-87 key")]
async fn published_keys_include_the_ml_dsa_87_key(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("the key set was read");
    assert_eq!(response.status, 200, "{}", response.body);
    let agent = agent(world);
    let public = b64().encode(agent.ml_dsa_87_public_key());
    let keys = response.body["keys"]
        .as_array()
        .unwrap_or_else(|| panic!("no keys in {}", response.body));
    assert!(
        keys.iter()
            .any(|key| key["kid"] == agent.key_id()
                && key["kty"] == "AKP"
                && key["alg"] == "ML-DSA-87"
                && key["pub"] == public.as_str()),
        "the trust agent's ML-DSA-87 key is not published: {}",
        response.body
    );
}
