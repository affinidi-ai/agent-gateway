use cucumber::{given, then, when};
use serde_json::{Value, json};

use crate::bdd_support::actors::TargetActorKind;
use crate::bdd_support::json_rpc::build_mcp_tool_call_with_meta;
use crate::bdd_support::mock_server::MockResponse;
use crate::bdd_support::presentation_signer::{
    PresentationSigner, ProofTimes, add_blank_nodes_only_its_proof_tells_apart, indistinguishable_blank_nodes,
};
use crate::steps::when::send_json_request_and_record;
use crate::world::{RequestPolicyFixture, SurfaceWorld};

const AGENT_IDENTITY_CREDENTIAL_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-credential/v1";
const AGENT_IDENTITY_BINDING_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-binding/v1";
const MCP_AGENT_IDENTITY_BINDING_KEY: &str = "io.affinidi.fabric/agent-identity-binding";
const MCP_AGENT_IDENTITY_CREDENTIAL_KEY: &str = "io.affinidi.fabric/agent-identity-credential";

fn presentation_signer(world: &SurfaceWorld) -> &PresentationSigner {
    world
        .presentation_signer
        .as_ref()
        .expect("the caller must have published its DID")
}

fn message_with_presentation(
    holder: &str,
    presentation: &Value,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": "bdd-presentation",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "messageId": format!("bdd-message-{}", uuid::Uuid::new_v4()),
                "parts": [{ "kind": "text", "text": "hello" }],
                "extensions": [AGENT_IDENTITY_CREDENTIAL_URI],
                "metadata": {
                    AGENT_IDENTITY_CREDENTIAL_URI: {
                        "did": holder,
                        "verifiablePresentation": presentation.to_string(),
                    }
                }
            }
        }
    })
}

/// The receiver a caller names in its presentation: the first origin the gateway's inbound listener
/// lists in `external_urls`. Starts the gateway, so its configuration is written.
async fn access_point_origin(world: &mut SurfaceWorld) -> String {
    crate::steps::when::ensure_gateway_running(world).await;
    let config_path = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        ._temp_dir
        .path()
        .join("gateway.json");
    let gateway: Value =
        serde_json::from_slice(&std::fs::read(&config_path).expect("read gateway.json")).expect("gateway.json is JSON");
    gateway["listeners"]
        .as_array()
        .expect("gateway.json lists its listeners")
        .iter()
        .find(|listener| {
            listener["listener_type"]
                .as_str()
                .unwrap_or("inbound")
                == "inbound"
        })
        .and_then(|listener| listener["external_urls"][0].as_str())
        .expect("the inbound listener lists an external URL")
        .to_string()
}

async fn send_own_presentation_naming(
    world: &mut SurfaceWorld,
    receiver: Option<&str>,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let signer = presentation_signer(world);
    let presentation = match receiver {
        Some(receiver) => {
            signer
                .present_own_credential_addressed_to(receiver)
                .await
        }
        None => {
            signer
                .present_own_credential()
                .await
        }
    };
    send_presentation(world, presentation, vec![]).await;
}

#[when("the caller sends a request with a presentation that names another gateway")]
async fn caller_sends_presentation_naming_another_gateway(world: &mut SurfaceWorld) {
    send_own_presentation_naming(world, Some("https://another-gateway.example")).await;
}

#[when("the caller sends a request with a presentation that names another gateway and whose signature does not verify")]
async fn caller_sends_unverifiable_presentation_naming_another_gateway(world: &mut SurfaceWorld) {
    crate::steps::when::ensure_gateway_running(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to("https://another-gateway.example")
        .await;
    presentation["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000000");
    send_presentation(world, presentation, vec![]).await;
}

#[when("the caller sends a request with a presentation that names no receiver")]
async fn caller_sends_presentation_naming_no_receiver(world: &mut SurfaceWorld) {
    send_own_presentation_naming(world, None).await;
}

#[when("the caller sends a request with a presentation that names a label the gateway reserves for its answers")]
async fn caller_sends_presentation_naming_a_label(world: &mut SurfaceWorld) {
    send_own_presentation_naming(world, Some("urn:agent-gateway:label:answer")).await;
}

async fn send_presentation(
    world: &mut SurfaceWorld,
    presentation: Value,
    headers: Vec<(String, String)>,
) {
    let holder = presentation_signer(world)
        .did()
        .to_string();
    send_json_request_and_record(world, message_with_presentation(&holder, &presentation), headers).await;
}

#[given("the surface has a request policy that requires a verified caller identity")]
fn surface_requires_verified_caller_identity(world: &mut SurfaceWorld) {
    let rego = r#"package surface.policy

default allow := false

allow if input.extension_identity.verified == true

deny_reason := "the request carries no verified caller identity" if not allow
"#;
    world
        .surface_config
        .request_policy = Some(RequestPolicyFixture::new(
        format!("bdd-verified-caller-policy-{}", uuid::Uuid::new_v4()),
        "BDD verified caller identity policy",
        rego.to_string(),
    ));
}

#[given("the Access Point has a policy that admits only credentials the caller issued itself")]
fn access_point_admits_only_caller_issued_credentials(world: &mut SurfaceWorld) {
    let issuer = serde_json::to_string(presentation_signer(world).did()).expect("a DID serializes");
    let rego = format!(
        r#"package surface.policy

default allow := false

allow if input.agent.identity_issuer_did == {issuer}

deny_reason := "credential issuer not trusted" if not allow
"#
    );
    world
        .surface_config
        .inbound_policy = Some(RequestPolicyFixture::new(
        format!("bdd-inbound-issuer-policy-{}", uuid::Uuid::new_v4()),
        "BDD inbound issuer policy",
        rego,
    ));
}

#[given("the caller's DID document lists its key for authentication only")]
async fn caller_lists_key_for_authentication_only(world: &mut SurfaceWorld) {
    world.presentation_signer = Some(PresentationSigner::publish(&["authentication"]).await);
}

#[given("the caller's DID document lists its key for assertions and authentication")]
async fn caller_lists_key_for_assertions_and_authentication(world: &mut SurfaceWorld) {
    world.presentation_signer = Some(PresentationSigner::publish(&["authentication", "assertionMethod"]).await);
}

#[given("the caller has since listed its key for assertions in its DID document")]
async fn caller_lists_key_for_assertions(world: &mut SurfaceWorld) {
    presentation_signer(world)
        .republish(&["authentication", "assertionMethod"])
        .await;
}

#[given("the gateway has accepted a presentation from the caller of a credential from another issuer")]
async fn gateway_accepted_presentation_of_credential_from_another_issuer(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_credential_from_another_issuer_addressed_to(&receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
    let status = world
        .caller_response
        .as_ref()
        .map(|response| response.status);
    assert_eq!(status, Some(200), "the gateway must accept the caller's first presentation");
    world
        .infra
        .as_ref()
        .expect("the gateway runs after the first request")
        .mock
        .clear_requests()
        .await;
}

#[given("the gateway has accepted a presentation from the caller of a credential it issued itself")]
async fn gateway_accepted_presentation_of_own_credential(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_presentation(world, presentation, vec![]).await;
    let status = world
        .caller_response
        .as_ref()
        .map(|response| response.status);
    assert_eq!(status, Some(200), "the gateway must accept the caller's first presentation");
}

#[given("the caller has sent a presentation of a credential it issued itself")]
async fn caller_has_sent_presentation_of_own_credential(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_presentation(world, presentation, vec![]).await;
}

#[given("the surface retries a Target answer of 503 once")]
fn surface_retries_target_503_once(world: &mut SurfaceWorld) {
    world
        .surface_config
        .target_retry = Some(json!({
        "max_attempts": 1,
        "initial_backoff_ms": 1,
        "retryable_status_codes": [503],
    }));
}

#[given(expr = "managed agent {string} is unavailable for its first request")]
async fn managed_agent_unavailable_for_first_request(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    world
        .actors
        .expect_target_kind(&agent_name, TargetActorKind::ManagedAgent);
    crate::steps::when::ensure_gateway_running(world).await;
    let mut unavailable = MockResponse::json(json!({ "error": "unavailable" }));
    unavailable.status = 503;
    world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .mock
        .queue_response(unavailable)
        .await;
}

#[when("the caller sends that presentation again")]
async fn caller_sends_presentation_again(world: &mut SurfaceWorld) {
    let presentation = world
        .sent_presentation
        .clone()
        .expect("the caller must have sent a presentation");
    send_presentation(world, presentation, vec![]).await;
}

async fn send_mcp_tool_call_with_presentation(
    world: &mut SurfaceWorld,
    presentation: Value,
) {
    send_mcp_call_of_tool_with_presentation(world, "get_news", presentation).await;
}

async fn send_mcp_call_of_tool_with_presentation(
    world: &mut SurfaceWorld,
    tool: &str,
    presentation: Value,
) {
    let holder = presentation_signer(world)
        .did()
        .to_string();
    let body = build_mcp_tool_call_with_meta(
        tool,
        json!({
            MCP_AGENT_IDENTITY_CREDENTIAL_KEY: {
                "did": holder,
                "verifiablePresentation": presentation.to_string(),
            }
        }),
    );
    send_json_request_and_record(world, body, vec![]).await;
}

#[given("the gateway has accepted an MCP tool call with a presentation of a credential the caller issued itself")]
async fn gateway_accepted_mcp_tool_call_with_own_presentation(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_mcp_tool_call_with_presentation(world, presentation).await;
    let status = world
        .caller_response
        .as_ref()
        .map(|response| response.status);
    assert_eq!(status, Some(200), "the gateway must accept the caller's first presentation");
}

async fn send_own_mcp_presentation_naming(
    world: &mut SurfaceWorld,
    receiver: Option<&str>,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let signer = presentation_signer(world);
    let presentation = match receiver {
        Some(receiver) => {
            signer
                .present_own_credential_addressed_to(receiver)
                .await
        }
        None => {
            signer
                .present_own_credential()
                .await
        }
    };
    send_mcp_tool_call_with_presentation(world, presentation).await;
}

#[when("the caller sends an MCP tool call with a presentation that names another gateway")]
async fn caller_sends_mcp_presentation_naming_another_gateway(world: &mut SurfaceWorld) {
    send_own_mcp_presentation_naming(world, Some("https://another-gateway.example")).await;
}

#[when("the caller sends an MCP tool call with a presentation that names no receiver")]
async fn caller_sends_mcp_presentation_naming_no_receiver(world: &mut SurfaceWorld) {
    send_own_mcp_presentation_naming(world, None).await;
}

#[when("the caller sends an MCP tool call with a presentation that names a label the gateway reserves for its answers")]
async fn caller_sends_mcp_presentation_naming_a_label(world: &mut SurfaceWorld) {
    send_own_mcp_presentation_naming(world, Some("urn:agent-gateway:label:answer")).await;
}

#[when("the caller sends that presentation again in an MCP tool call")]
async fn caller_sends_presentation_again_in_mcp_tool_call(world: &mut SurfaceWorld) {
    let presentation = world
        .sent_presentation
        .clone()
        .expect("the caller must have sent a presentation");
    send_mcp_tool_call_with_presentation(world, presentation).await;
}

#[given(
    expr = "the caller has sent a presentation of a credential it issued itself in an MCP call of tool {string} without its arguments"
)]
async fn caller_sent_own_presentation_in_mcp_call_without_arguments(
    world: &mut SurfaceWorld,
    tool: String,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_mcp_call_of_tool_with_presentation(world, &tool, presentation).await;
    let status = world
        .caller_response
        .as_ref()
        .map(|response| response.status);
    assert_eq!(status, Some(200), "the MCP proxy answers the refused call with a JSON-RPC error");
}

#[when(expr = "the caller sends that presentation again in an MCP call of tool {string} without its arguments")]
async fn caller_sends_presentation_again_in_mcp_call_without_arguments(
    world: &mut SurfaceWorld,
    tool: String,
) {
    let presentation = world
        .sent_presentation
        .clone()
        .expect("the caller must have sent a presentation");
    send_mcp_call_of_tool_with_presentation(world, &tool, presentation).await;
}

#[when(
    expr = "managed agent {string} invokes MCP tool {string} through Transit Point {string} with a presentation the gateway cannot verify"
)]
async fn managed_agent_invokes_tool_through_transit_point_with_unverifiable_presentation(
    world: &mut SurfaceWorld,
    agent_name: String,
    tool_name: String,
    transit_point: String,
) {
    let holder = format!("did:example:{agent_name}");
    let presentation = json!({ "type": ["VerifiablePresentation"], "holder": holder });
    let body = build_mcp_tool_call_with_meta(
        &tool_name,
        json!({
            MCP_AGENT_IDENTITY_CREDENTIAL_KEY: {
                "did": holder,
                "verifiablePresentation": presentation.to_string(),
            }
        }),
    );
    crate::steps::when::send_mcp_request_through_transit_point(world, &agent_name, &transit_point, body).await;
}

#[then(expr = "MCP server {string} received the managed agent's presentation unchanged")]
fn mcp_server_received_the_managed_agents_presentation_unchanged(
    world: &mut SurfaceWorld,
    server_name: String,
) {
    let sent = world
        .sent_body
        .as_ref()
        .expect("the managed agent must have sent a request")["params"]["_meta"][MCP_AGENT_IDENTITY_CREDENTIAL_KEY]
        .clone();
    assert!(!sent.is_null(), "the request sent must carry a presentation");
    let received = crate::steps::then::get_mcp_request_for_actor(world, &server_name).json_body()["params"]["_meta"]
        [MCP_AGENT_IDENTITY_CREDENTIAL_KEY]
        .clone();
    assert_eq!(received, sent, "MCP server '{server_name}' must receive the presentation as it was sent");
}

#[then("the response says only that the MCP identity presentation is invalid")]
fn response_says_only_the_mcp_identity_presentation_is_invalid(world: &mut SurfaceWorld) {
    let expected = json!({
        "type": "https://a2a-protocol.org/errors/proxy-error",
        "title": "Unprocessable Entity",
        "status": 422,
        "detail": "Invalid MCP identity presentation"
    });
    assert_eq!(
        crate::steps::then::get_response_body_value(world),
        &expected,
        "expected the MCP identity presentation refusal"
    );
}

#[when("the caller sends a request with a presentation of a credential it issued itself")]
async fn caller_sends_presentation_of_own_credential(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    send_own_presentation_naming(world, Some(&receiver)).await;
}

#[when(
    expr = "the caller sends a request with a presentation of a credential it issued itself, asserting DID {string}"
)]
async fn caller_sends_presentation_of_own_credential_asserting_did(
    world: &mut SurfaceWorld,
    asserted_did: String,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    send_json_request_and_record(world, message_with_presentation(&asserted_did, &presentation), vec![]).await;
}

#[when("the caller sends a request with a presentation in a proof format the gateway does not accept")]
async fn caller_sends_presentation_in_unkeyed_format(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_eddsa_2022_addressed_to(&receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[then(expr = "the gateway counts {int} presentation(s) refused at the Access Point for reason {string}")]
async fn gateway_counts_access_point_refusals(
    world: &mut SurfaceWorld,
    expected: u64,
    reason: String,
) {
    let exposition = crate::steps::then::scrape_prometheus(world).await;
    let counted = crate::steps::then::sum_labeled_counter(
        &exposition,
        "agent_gateway_vp_presentation_refused_total",
        &[("flow", "access_point"), ("reason", reason.as_str())],
    );
    assert_eq!(counted, expected, "agent_gateway_vp_presentation_refused_total for access_point {reason}");
}

#[given("the caller's DID document lists its key for assertions")]
async fn caller_lists_key_for_assertions_from_the_start(world: &mut SurfaceWorld) {
    world.presentation_signer = Some(PresentationSigner::publish(&["authentication", "assertionMethod"]).await);
}

#[when(
    "the caller sends a request to the surface with a valid API key and a presentation of a credential it issued itself"
)]
async fn caller_with_api_key_sends_presentation_of_own_credential(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let header = crate::steps::when::build_valid_api_key_source_auth_header(world);
    let presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    send_presentation(world, presentation, vec![header]).await;
}

#[when(
    "the caller sends a request to the surface with a valid token and a presentation of a credential it issued itself"
)]
async fn caller_with_token_sends_presentation_of_own_credential(world: &mut SurfaceWorld) {
    let header = crate::steps::when::build_valid_token_source_auth_header(world);
    let presentation = presentation_signer(world)
        .present_own_credential()
        .await;
    send_presentation(world, presentation, vec![header]).await;
}

#[when(
    expr = "the caller sends a request with a presentation of a credential it issued itself that expires in {int} minutes"
)]
async fn caller_sends_presentation_expiring_in(
    world: &mut SurfaceWorld,
    minutes: i64,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_receiver(ProofTimes::ExpiresIn(chrono::Duration::minutes(minutes)), &receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation of a credential it issued itself, created {int} minutes ahead and without an expiry"
)]
async fn caller_sends_presentation_created_ahead(
    world: &mut SurfaceWorld,
    minutes: i64,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_receiver(
            ProofTimes::CreatedInWithoutExpiry(chrono::Duration::minutes(minutes)),
            &receiver,
        )
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying {int} unsigned blank nodes that cannot be told apart, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_indistinguishable_blank_nodes(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    presentation["https://vocab.example/nodes"] = indistinguishable_blank_nodes(count);
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying {int} unsigned blank nodes that only its proof tells apart, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_blank_nodes_told_apart_by_its_proof(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    add_blank_nodes_only_its_proof_tells_apart(&mut presentation, count);
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation signed over {int} blank nodes that cannot be told apart, of a credential it issued itself"
)]
async fn caller_sends_signed_presentation_with_indistinguishable_blank_nodes(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_property_addressed_to(
            &receiver,
            ("https://vocab.example/nodes", indistinguishable_blank_nodes(count)),
        )
        .await;
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation signed over a blank node named like a canonical label, of a credential it issued itself"
)]
async fn caller_sends_signed_presentation_naming_a_canonical_label(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_property_addressed_to(
            &receiver,
            ("https://vocab.example/node", json!({ "@id": "_:c14n0", "https://vocab.example/tag": "a" })),
        )
        .await;
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying {int} unsigned statements about a node with a {int} KiB IRI, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_statements_about_a_long_iri(
    world: &mut SurfaceWorld,
    count: usize,
    kibibytes: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    presentation["https://vocab.example/big"] = json!({
        "@id": format!("https://vocab.example/{}", "a".repeat(kibibytes * 1024)),
        "https://vocab.example/related": vec![0; count],
    });
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying {int} unsigned nodes that each name the context {string}, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_nodes_naming_a_context(
    world: &mut SurfaceWorld,
    count: usize,
    context: String,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    presentation["https://vocab.example/nodes"] = json!(vec![json!({ "@context": context }); count]);
    send_timed_presentation(world, presentation).await;
}

#[when(
    regex = r"^the caller sends a request with a presentation whose (presentation|credential) has an EIP-712 proof declaring a type of (\d+) nested arrays$"
)]
async fn caller_sends_presentation_with_nested_eip712_type(
    world: &mut SurfaceWorld,
    document: String,
    depth: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/name", json!("alpha")),
        )
        .await;
    let signed = match document.as_str() {
        "presentation" => &mut presentation,
        _ => &mut presentation["verifiableCredential"][0],
    };
    let proof = signed["proof"]
        .as_object_mut()
        .expect("a single proof");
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
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying an unsigned list of {int} entries, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_long_list(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    presentation["https://vocab.example/list"] = json!({ "@list": vec![0; count] });
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation signed over a value nested in {int} JSON-LD sets, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_nested_sets(
    world: &mut SurfaceWorld,
    levels: usize,
) {
    let receiver = access_point_origin(world).await;
    let value = (0..levels).fold(json!("a"), |inner, _| json!({ "@set": inner }));
    let presentation = presentation_signer(world)
        .present_own_credential_with_property_addressed_to(&receiver, ("https://vocab.example/nested", value))
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation of a credential it issued itself with a StatusList2021 entry"
)]
async fn caller_sends_presentation_of_credential_with_status_list_2021_entry(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_status_list_2021_entry_addressed_to(&receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation whose first proof names {int} receivers and that carries {int} later proofs"
)]
async fn caller_sends_presentation_with_many_receivers(
    world: &mut SurfaceWorld,
    receivers: usize,
    later_proofs: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    let mut first = presentation["proof"].clone();
    first["domain"] = json!(vec!["x"; receivers]);
    let mut proofs = vec![json!({ "domain": "x" }); later_proofs];
    proofs.insert(0, first);
    presentation["proof"] = json!(proofs);
    send_timed_presentation(world, presentation).await;
}

#[when(
    regex = r"^the caller sends a request with a presentation whose (presentation|credential) has a signature of (\d+) characters$"
)]
async fn caller_sends_presentation_with_a_long_signature(
    world: &mut SurfaceWorld,
    document: String,
    length: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/name", json!("alpha")),
        )
        .await;
    let signed = match document.as_str() {
        "presentation" => &mut presentation,
        _ => &mut presentation["verifiableCredential"][0],
    };
    signed["proof"]["proofValue"] = json!(format!("z{}", "2".repeat(length - 1)));
    send_timed_presentation(world, presentation).await;
}

#[when(
    regex = r"^the caller sends a request with a presentation whose (presentation|credential) has a key of (\d+) characters embedded in its proof$"
)]
async fn caller_sends_presentation_with_a_long_embedded_key(
    world: &mut SurfaceWorld,
    document: String,
    length: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/name", json!("alpha")),
        )
        .await;
    let signed = match document.as_str() {
        "presentation" => &mut presentation,
        _ => &mut presentation["verifiableCredential"][0],
    };
    let proof = signed["proof"]
        .as_object_mut()
        .expect("a single proof");
    let id = proof["verificationMethod"].clone();
    let controller = id
        .as_str()
        .and_then(|id| id.split('#').next())
        .expect("a verification method URL")
        .to_string();
    proof.remove("cryptosuite");
    proof.insert("type".to_string(), json!("Ed25519Signature2020"));
    proof.insert(
        "verificationMethod".to_string(),
        json!({
            "id": id,
            "type": "Ed25519VerificationKey2020",
            "controller": controller,
            "publicKeyMultibase": format!("z{}", "2".repeat(length - 1)),
        }),
    );
    send_timed_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with a presentation signed over {int} empty JSON-LD nodes, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_empty_nodes(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_property_addressed_to(&receiver, ("@included", json!(vec![json!({}); count])))
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation in a JCS format of {int} credentials it issued itself in an RDF-canonicalised one, each holding {int} values"
)]
async fn caller_sends_jcs_presentation_of_rdfc_credentials(
    world: &mut SurfaceWorld,
    count: usize,
    values: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_rdfc_credentials_in_jcs_addressed_to(count, values, &receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation carrying the unsigned number {word}, of a credential it issued itself"
)]
async fn caller_sends_presentation_with_a_number(
    world: &mut SurfaceWorld,
    number: String,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    presentation["https://vocab.example/number"] = serde_json::from_str(&number).expect("a JSON number");
    send_presentation(world, presentation, vec![]).await;
}

#[when(
    expr = "the caller sends a request with a presentation whose proof names its key with the query {string}, of a credential it issued itself"
)]
async fn caller_sends_presentation_naming_its_key_with_a_query(
    world: &mut SurfaceWorld,
    query: String,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credential_addressed_to(&receiver)
        .await;
    let key = presentation["proof"]["verificationMethod"]
        .as_str()
        .expect("the proof names its key")
        .replacen('#', &format!("?{query}#"), 1);
    presentation["proof"]["verificationMethod"] = json!(key);
    send_presentation(world, presentation, vec![]).await;
}

/// How long the gateway takes to answer the request `send` makes, failing the scenario when no answer comes
/// within a minute, so one that never comes does not hang the run.
pub(crate) async fn answer_time(send: impl Future<Output = ()>) -> std::time::Duration {
    let sent = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(60), send)
        .await
        .expect("the gateway answers the presentation within a minute");
    sent.elapsed()
}

async fn send_timed_presentation(
    world: &mut SurfaceWorld,
    presentation: Value,
) {
    let answered = answer_time(send_presentation(world, presentation, vec![])).await;
    world.presentation_answer_time = Some(answered);
}

#[when(
    expr = "the caller sends a request listing the identity credential extension {int} times, with a presentation of a credential it issued itself"
)]
async fn caller_sends_presentation_listing_its_extension_many_times(
    world: &mut SurfaceWorld,
    times: usize,
) {
    let receiver = access_point_origin(world).await;
    let signer = presentation_signer(world);
    let presentation = signer
        .present_own_credential_addressed_to(&receiver)
        .await;
    let mut message = message_with_presentation(signer.did(), &presentation);
    message["params"]["message"]["extensions"] = json!(vec![AGENT_IDENTITY_CREDENTIAL_URI; times]);
    let answered = answer_time(send_json_request_and_record(world, message, vec![])).await;
    world.presentation_answer_time = Some(answered);
}

#[when(expr = "the caller sends a request with a presentation larger than {int} KiB, of a credential it issued itself")]
async fn caller_sends_presentation_larger_than(
    world: &mut SurfaceWorld,
    kibibytes: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_property_addressed_to(
            &receiver,
            ("https://vocab.example/padding", json!("x".repeat(kibibytes * 1024))),
        )
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(expr = "the caller sends a request with a presentation of {int} credentials it issued itself")]
async fn caller_sends_presentation_of_own_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[when(expr = "the caller sends a request with an identity binding presentation of {int} credentials it issued itself")]
async fn caller_sends_binding_presentation_of_own_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    send_binding_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with an identity binding presentation of {int} credentials it issued itself that names another gateway"
)]
async fn caller_sends_binding_presentation_of_own_credentials_naming_another_gateway(
    world: &mut SurfaceWorld,
    count: usize,
) {
    crate::steps::when::ensure_gateway_running(world).await;
    let presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, "https://another-gateway.example")
        .await;
    send_binding_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with an identity binding presentation of {int} credentials it issued itself with a second proof that names another gateway"
)]
async fn caller_sends_binding_presentation_of_own_credentials_with_second_proof_naming_another_gateway(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    let holder_proof = presentation["proof"].clone();
    let mut second_proof = holder_proof.clone();
    second_proof["domain"] = json!("https://another-gateway.example");
    presentation["proof"] = json!([holder_proof, second_proof]);
    send_binding_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself that names the context {string}"
)]
async fn caller_sends_binding_presentation_of_credential_naming_a_context(
    world: &mut SurfaceWorld,
    context: String,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/node", json!({ "@context": context })),
        )
        .await;
    send_binding_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself larger than {int} KiB"
)]
async fn caller_sends_binding_presentation_of_large_credential(
    world: &mut SurfaceWorld,
    kibibytes: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/padding", json!("x".repeat(kibibytes * 1024))),
        )
        .await;
    send_binding_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself carrying {int} blank nodes that cannot be told apart"
)]
async fn caller_sends_binding_presentation_of_credential_with_indistinguishable_blank_nodes(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/nodes", indistinguishable_blank_nodes(count)),
        )
        .await;
    let answered = answer_time(send_binding_presentation(world, presentation)).await;
    world.presentation_answer_time = Some(answered);
}

#[when(expr = "the caller sends an MCP tool call with a presentation of {int} credentials it issued itself")]
async fn caller_sends_mcp_presentation_of_own_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    send_mcp_tool_call_with_presentation(world, presentation).await;
}

#[given(
    expr = "the gateway has accepted an MCP tool call with a presentation of {int} credentials the caller issued itself"
)]
async fn gateway_accepted_mcp_presentation_of_own_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_mcp_tool_call_with_presentation(world, presentation).await;
    assert_first_presentation_accepted(world);
}

fn assert_first_presentation_accepted(world: &SurfaceWorld) {
    let status = world
        .caller_response
        .as_ref()
        .map(|response| response.status);
    assert_eq!(status, Some(200), "the gateway must accept the caller's first presentation");
}

#[when(
    expr = "the caller sends that presentation again in an MCP tool call, beside an identity binding presentation of {int} credentials"
)]
async fn caller_sends_presentation_again_beside_binding_presentation(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let earlier = world
        .sent_presentation
        .clone()
        .expect("the caller must have sent a presentation");
    let receiver = access_point_origin(world).await;
    let signer = presentation_signer(world);
    let binding = signer
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    let holder = signer.did().to_string();
    let body = build_mcp_tool_call_with_meta(
        "get_news",
        json!({
            MCP_AGENT_IDENTITY_BINDING_KEY: { "did": holder, "verifiablePresentation": binding.to_string() },
            MCP_AGENT_IDENTITY_CREDENTIAL_KEY: { "did": holder, "verifiablePresentation": earlier.to_string() },
        }),
    );
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(
    expr = "the caller sends an MCP tool call with a presentation of {int} credentials it issued itself, changed after it was signed"
)]
async fn caller_sends_changed_mcp_presentation_of_own_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let receiver = access_point_origin(world).await;
    let mut presentation = presentation_signer(world)
        .present_own_credentials_addressed_to(count, &receiver)
        .await;
    presentation["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    send_mcp_tool_call_with_presentation(world, presentation).await;
}

#[when(
    expr = "the caller sends an MCP tool call with a presentation signed in eddsa-jcs-2022 of a credential it issued itself that names the context {string}"
)]
async fn caller_sends_mcp_presentation_of_credential_naming_a_context(
    world: &mut SurfaceWorld,
    context: String,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/node", json!({ "@context": context })),
        )
        .await;
    send_mcp_tool_call_with_presentation(world, presentation).await;
}

#[given(
    expr = "the gateway has accepted a request with an identity binding presentation of a credential the caller issued itself that names the context {string}"
)]
async fn gateway_accepted_binding_presentation_of_credential_naming_a_context(
    world: &mut SurfaceWorld,
    context: String,
) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_in_jcs_whose_subject_carries_addressed_to(
            &receiver,
            ("https://vocab.example/node", json!({ "@context": context })),
        )
        .await;
    world.sent_presentation = Some(presentation.clone());
    send_binding_presentation(world, presentation).await;
    assert_first_presentation_accepted(world);
}

#[when("the caller sends that identity binding presentation again")]
async fn caller_sends_binding_presentation_again(world: &mut SurfaceWorld) {
    let presentation = world
        .sent_presentation
        .clone()
        .expect("the caller must have sent a presentation");
    send_binding_presentation(world, presentation).await;
}

/// Sends an A2A message carrying `presentation` as the caller's identity binding presentation.
async fn send_binding_presentation(
    world: &mut SurfaceWorld,
    presentation: Value,
) {
    let message = json!({
        "jsonrpc": "2.0",
        "id": "bdd-binding-presentation",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "messageId": format!("bdd-message-{}", uuid::Uuid::new_v4()),
                "parts": [{ "kind": "text", "text": "hello" }],
                "extensions": [AGENT_IDENTITY_BINDING_URI, AGENT_IDENTITY_CREDENTIAL_URI],
                "metadata": {
                    AGENT_IDENTITY_BINDING_URI: { "verifiablePresentation": presentation.to_string() }
                }
            }
        }
    });
    send_json_request_and_record(world, message, vec![]).await;
}

#[then(expr = "the identity presentation in the response carries {int} credential(s)")]
fn response_presentation_carries_credentials(
    world: &mut SurfaceWorld,
    count: usize,
) {
    let body = crate::steps::then::get_response_body_value(world);
    let credential = &body["result"]["metadata"][AGENT_IDENTITY_CREDENTIAL_URI];
    let presentation = crate::steps::then::decode_json_or_jwt(&credential["verifiablePresentation"]);
    let carried = match &presentation["verifiableCredential"] {
        Value::Array(credentials) => credentials.len(),
        Value::Null => 0,
        _ => 1,
    };
    assert_eq!(carried, count, "the identity presentation in the response: {presentation}");
}

#[when("the caller sends a request with a presentation of a credential it issued itself whose proof has expired")]
async fn caller_sends_presentation_of_credential_with_expired_proof(world: &mut SurfaceWorld) {
    let receiver = access_point_origin(world).await;
    let presentation = presentation_signer(world)
        .present_own_credential_with_expired_proof_addressed_to(&receiver)
        .await;
    send_presentation(world, presentation, vec![]).await;
}

#[then(expr = "the gateway answered the presentation within {int} second(s)")]
fn gateway_answered_presentation_within(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    let answered = world
        .presentation_answer_time
        .expect("a request with a caller presentation was sent");
    assert!(answered <= std::time::Duration::from_secs(seconds), "the presentation was answered after {answered:?}");
}

/// The receivers named in the proof `domain` of the presentation each request carried to the Target.
fn presentation_domains_per_request(
    world: &SurfaceWorld,
    agent_name: &str,
) -> Vec<Vec<String>> {
    let target = crate::steps::then::get_observed_target_for_actor(world, agent_name, TargetActorKind::ManagedAgent);
    let context = format!("managed agent '{agent_name}'");
    crate::steps::then::get_observed_target_requests(target, &context)
        .iter()
        .map(|request| {
            let binding = crate::steps::then::get_a2a_binding_extension(request, &context);
            let presentation = crate::steps::then::decode_json_or_jwt(&binding["verifiablePresentation"]);
            match presentation.pointer("/proof/domain") {
                Some(Value::String(domain)) => vec![domain.clone()],
                Some(Value::Array(domains)) => domains
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            }
        })
        .collect()
}

#[then(expr = "every presentation managed agent {string} received is addressed to it")]
fn every_presentation_names_the_target_origin(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let origin = world
        .infra
        .as_ref()
        .expect("the gateway is running")
        .mock
        .url();
    let domains = presentation_domains_per_request(world, &agent_name);
    assert!(!domains.is_empty(), "managed agent '{agent_name}' received no request");
    for (index, request_domains) in domains.iter().enumerate() {
        assert_eq!(
            request_domains,
            &vec![origin.clone()],
            "the presentation on request {} to '{agent_name}' should name only {origin}, got {request_domains:?}",
            index + 1
        );
    }
}

#[then(expr = "the presentations managed agent {string} received are different")]
fn the_presentations_received_are_different(
    world: &mut SurfaceWorld,
    agent_name: String,
) {
    let target = crate::steps::then::get_observed_target_for_actor(world, &agent_name, TargetActorKind::ManagedAgent);
    let context = format!("managed agent '{agent_name}'");
    let proofs: Vec<Value> = crate::steps::then::get_observed_target_requests(target, &context)
        .iter()
        .map(|request| {
            let binding = crate::steps::then::get_a2a_binding_extension(request, &context);
            let presentation = crate::steps::then::decode_json_or_jwt(&binding["verifiablePresentation"]);
            presentation
                .get("proof")
                .cloned()
                .unwrap_or_else(|| panic!("the presentation carries no proof: {presentation}"))
        })
        .collect();
    assert!(proofs.len() >= 2, "{context} should receive at least 2 presentations, got {}", proofs.len());
    for (index, proof) in proofs.iter().enumerate() {
        assert!(
            !proofs[..index].contains(proof),
            "request {} to {context} repeats the proof of an earlier request: {proof}",
            index + 1
        );
    }
}
