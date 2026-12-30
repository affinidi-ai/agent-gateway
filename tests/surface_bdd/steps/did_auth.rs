//! A caller of a DID Auth surface: it asks for a challenge, answers it with the key of its
//! `did:key`, and presents the session the gateway gives it.

use base64::Engine;
use cucumber::{given, then, when};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

use crate::bdd_support::caller::post_json;
use crate::steps::when::{ensure_gateway_running, record_caller_response, send_request_to_path_and_record};
use crate::world::SurfaceWorld;

const SESSION_HEADER: &str = "X-DID-Session";

impl std::fmt::Debug for DidAuthCaller {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("DidAuthCaller")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

pub struct DidAuthCaller {
    key: SigningKey,
    did: String,
    challenge: Option<String>,
    answer: Option<String>,
    session: Option<String>,
}

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn did_key(key: &SigningKey) -> String {
    let mut multicodec = vec![0xed, 0x01];
    multicodec.extend_from_slice(&key.verifying_key().to_bytes());
    format!("did:key:z{}", bs58::encode(multicodec).into_string())
}

/// A compact JWS by `key`, naming `did`'s key, over `claims` plus the times.
fn sign(
    key: &SigningKey,
    did: &str,
    mut claims: Value,
) -> String {
    let fragment = did
        .strip_prefix("did:key:")
        .expect("a did:key");
    let now = chrono::Utc::now().timestamp();
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 300);
    let header = json!({ "alg": "EdDSA", "kid": format!("{did}#{fragment}") });
    let input = format!(
        "{}.{}",
        base64url(&serde_json::to_vec(&header).unwrap()),
        base64url(&serde_json::to_vec(&claims).unwrap())
    );
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", base64url(&signature.to_bytes()))
}

fn caller(world: &mut SurfaceWorld) -> &mut DidAuthCaller {
    world
        .did_auth_caller
        .as_mut()
        .expect("the scenario must give the caller a did:key first")
}

async fn post_to_surface(
    world: &mut SurfaceWorld,
    path: &str,
    body: Value,
) -> u16 {
    post_to_surface_from(world, path, body, &[]).await
}

async fn post_to_surface_from(
    world: &mut SurfaceWorld,
    path: &str,
    body: Value,
    headers: &[(String, String)],
) -> u16 {
    ensure_gateway_running(world).await;
    let url = format!(
        "http://127.0.0.1:{}{}{path}",
        world
            .infra
            .as_ref()
            .unwrap()
            .gateway_port,
        world.surface_config.route
    );
    let response = post_json(&reqwest::Client::new(), &url, &body, headers)
        .await
        .expect("send the DID Auth request to the gateway");
    let status = response.status;
    record_caller_response(world, response);
    status
}

async fn answer_with(
    world: &mut SurfaceWorld,
    did: String,
    jws: String,
) {
    let status = post_to_surface(world, "/authenticate", json!({ "did": did, "challenge_response": jws })).await;
    caller(world).answer = Some(jws);
    if status == 200 {
        let session = world
            .caller_response
            .as_ref()
            .unwrap()
            .body["session_id"]
            .as_str()
            .expect("a session id")
            .to_string();
        caller(world).session = Some(session);
    }
}

#[given(expr = "a caller that holds the did:key identity {string}")]
fn caller_holds_a_did_key(
    world: &mut SurfaceWorld,
    name: String,
) {
    let mut seed = [7u8; 32];
    seed[0] = name
        .bytes()
        .fold(0u8, |sum, byte| sum.wrapping_add(byte));
    let key = SigningKey::from_bytes(&seed);
    world.did_auth_caller = Some(DidAuthCaller {
        did: did_key(&key),
        key,
        challenge: None,
        answer: None,
        session: None,
    });
}

#[given("the caller has asked the surface for a DID Auth challenge")]
async fn caller_asks_for_a_challenge(world: &mut SurfaceWorld) {
    let did = caller(world).did.clone();
    let status = post_to_surface(world, "/authenticate/challenge", json!({ "did": did })).await;
    assert_eq!(status, 200, "the challenge request was refused");
    let challenge = world
        .caller_response
        .as_ref()
        .unwrap()
        .body["challenge"]
        .as_str()
        .expect("a challenge")
        .to_string();
    caller(world).challenge = Some(challenge);
}

#[given(expr = "someone else has asked the surface for {int} more DID Auth challenges for the caller's DID")]
async fn someone_else_asks_for_challenges(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let did = caller(world).did.clone();
    for _ in 0..count {
        let status = post_to_surface(world, "/authenticate/challenge", json!({ "did": did })).await;
        assert_eq!(status, 200, "a challenge request was refused");
    }
}

#[given("the caller has answered the challenge with its key")]
async fn caller_has_answered_the_challenge(world: &mut SurfaceWorld) {
    caller_answers_the_challenge(world).await;
    assert_eq!(
        world
            .caller_response
            .as_ref()
            .unwrap()
            .status,
        200,
        "the caller's answer was refused"
    );
}

#[given("someone without the caller's key has answered the challenge in the caller's name")]
async fn a_forger_has_answered_the_challenge(world: &mut SurfaceWorld) {
    a_forger_answers_the_challenge(world).await;
    assert_eq!(
        world
            .caller_response
            .as_ref()
            .unwrap()
            .status,
        401,
        "a forged answer was not refused"
    );
}

#[when("the caller answers the challenge with its key")]
async fn caller_answers_the_challenge(world: &mut SurfaceWorld) {
    let caller = caller(world);
    let did = caller.did.clone();
    let challenge = caller
        .challenge
        .clone()
        .expect("the caller must have asked for a challenge");
    let jws = sign(&caller.key, &did, json!({ "challenge": challenge }));
    answer_with(world, did, jws).await;
}

#[when("someone without the caller's key answers the challenge in the caller's name")]
async fn a_forger_answers_the_challenge(world: &mut SurfaceWorld) {
    let caller = caller(world);
    let did = caller.did.clone();
    let challenge = caller
        .challenge
        .clone()
        .expect("the caller must have asked for a challenge");
    let forger = SigningKey::from_bytes(&[99u8; 32]);
    let jws = sign(&forger, &did, json!({ "challenge": challenge }));
    post_to_surface(world, "/authenticate", json!({ "did": did, "challenge_response": jws })).await;
}

#[when("the caller answers the same challenge again")]
async fn caller_answers_again(world: &mut SurfaceWorld) {
    let caller = caller(world);
    let did = caller.did.clone();
    let jws = caller
        .answer
        .clone()
        .expect("the caller must have answered once");
    post_to_surface(world, "/authenticate", json!({ "did": did, "challenge_response": jws })).await;
}

#[when("the caller answers with a response that names no challenge")]
async fn caller_answers_without_a_challenge(world: &mut SurfaceWorld) {
    let caller = caller(world);
    let did = caller.did.clone();
    let jws = sign(&caller.key, &did, json!({}));
    post_to_surface(world, "/authenticate", json!({ "did": did, "challenge_response": jws })).await;
}

#[when("the caller sends a request to the surface with its DID Auth session")]
async fn caller_sends_a_request_with_its_session(world: &mut SurfaceWorld) {
    let session = caller(world)
        .session
        .clone()
        .expect("the caller must have a session");
    send_request_to_path_and_record(
        world,
        &format!(
            "{}/foo",
            world
                .surface_config
                .route
                .clone()
        ),
        vec![(SESSION_HEADER.to_string(), session)],
    )
    .await;
}

#[given(expr = "the gateway allows {int} DID Auth requests a minute from each client address")]
fn gateway_limits_did_auth_requests(
    world: &mut SurfaceWorld,
    requests: u32,
) {
    world
        .surface_config
        .didauth_requests_per_minute = Some(requests);
}

#[when("the caller asks the surface for another DID Auth challenge")]
async fn caller_asks_for_another_challenge(world: &mut SurfaceWorld) {
    let did = caller(world).did.clone();
    post_to_surface(world, "/authenticate/challenge", json!({ "did": did })).await;
}

#[when(expr = "the caller asks the surface for a DID Auth challenge from client address {string}")]
async fn caller_asks_from_another_address(
    world: &mut SurfaceWorld,
    address: String,
) {
    let did = caller(world).did.clone();
    post_to_surface_from(
        world,
        "/authenticate/challenge",
        json!({ "did": did }),
        &[("x-forwarded-for".to_string(), address)],
    )
    .await;
}

#[then("the response asks the caller to retry after a wait")]
fn response_asks_to_retry(world: &mut SurfaceWorld) {
    let retry_after = world
        .caller_response
        .as_ref()
        .expect("the gateway answered")
        .headers
        .get("retry-after")
        .expect("a Retry-After header");
    assert!(
        retry_after
            .parse::<u64>()
            .is_ok_and(|seconds| seconds > 0),
        "{retry_after}"
    );
}
