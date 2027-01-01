use cucumber::{given, when};

use crate::bdd_support::actors::{PRIMARY_COLLABORATOR_KEY, SECONDARY_COLLABORATOR_KEY, TargetActorKind};
use crate::bdd_support::admin_client::AdminApiClient;
use crate::bdd_support::caller::{RecordedHttpResponse, post_json};
use crate::bdd_support::config;
use crate::bdd_support::config::single_surface_fixture::IdentityProviderEndpoints;
use crate::bdd_support::config::single_surface_writer::JwksFiles;
use crate::bdd_support::debug::log_to_file;
use crate::bdd_support::forwarded_requests::{the_last_access_point_request, trace_headers_of, transit_token_of};
use crate::bdd_support::gateway_process::{GatewayProcess, SURFACE_TEST_AUTH_TOKEN as TEST_AUTH_TOKEN};
use crate::bdd_support::http::collect_headers;
use crate::bdd_support::json_rpc::{
    McpVersion, build_a2a_message_send_body, build_mcp_agent_identity_payload, build_mcp_initialize_body,
    build_mcp_initialized_notification_body, build_mcp_list_tools_body_with_id, build_mcp_request_without_method_body,
    build_mcp_schema_invalid_agent_identity_tool_call_body, build_mcp_tool_call_body, build_mcp_tool_call_with_meta,
    build_mcp_tool_call_without_meta, build_modern_mcp_list_tools_body, modern_mcp_request_headers,
};
use crate::bdd_support::jwt::{self, JwksServer};
use crate::bdd_support::mock_server::{MockServer, ReceivedRequest};
use crate::bdd_support::oidc::OidcProvider;
use crate::bdd_support::temp::{TempDirGuard, create_project_temp_dir};
use crate::world::{
    JwtSourceAuthConfig, MIRROR_COLLABORATOR_KEY, RecordedResponse, ScenarioInfra, SurfaceSourceAuthConfig,
    SurfaceWorld, TargetObservations, debug_line, mcp_identity_schema_with_field,
};

/// The identity hash pepper of a gateway whose callers can sign in at their identity provider.
const IDENTITY_HASH_PEPPER: &str = "6264642d6964656e746974792d686173682d7065707065722d666f722d746573";

async fn read_mock_observation(mock: &MockServer) -> TargetObservations {
    TargetObservations::from_requests(mock.requests().await)
}

pub(crate) async fn record_mock_observation(world: &mut SurfaceWorld) {
    let observations = {
        let infra = world.infra.as_ref().unwrap();
        read_mock_observation(&infra.mock).await
    };

    world.record_primary_observations(observations);
}

pub(crate) async fn record_replacement_mock_observation(world: &mut SurfaceWorld) {
    let replacement_observation = {
        let infra = world.infra.as_ref().unwrap();
        match infra
            .replacement_mock
            .as_ref()
        {
            Some(mock) => Some(read_mock_observation(mock).await),
            None => None,
        }
    };

    if let Some(observations) = replacement_observation {
        world.record_secondary_observations(Some(observations));
    }
    record_transit_point_mock_observations(world).await;
}

async fn record_transit_point_mock_observations(world: &mut SurfaceWorld) {
    let mut observations = Vec::new();
    if let Some(infra) = world.infra.as_ref() {
        for (collaborator_key, mock) in &infra.transit_point_mocks {
            observations.push((collaborator_key.clone(), read_mock_observation(mock).await));
        }
    }
    for (collaborator_key, observation) in observations {
        world.record_observations(&collaborator_key, observation);
    }
}

pub(crate) async fn ensure_gateway_running(world: &mut SurfaceWorld) {
    start_gateway_if_needed(world).await;
}

/// Whether a scenario gateway has been started, on either setup path.
pub(crate) fn gateway_is_running(world: &SurfaceWorld) -> bool {
    world.infra.is_some()
        || !world
            .runtimes
            .gateway_instances
            .is_empty()
}

async fn start_gateway_if_needed(world: &mut SurfaceWorld) {
    let need_gateway_setup_with_actors = world
        .actors
        .gateway_instances()
        .values()
        .any(|val| val.fixture.is_some());
    let need_agent_setup_with_actors = world
        .actors
        .targets()
        .values()
        .any(|val| val.fixture.is_some());
    let need_setup_with_actors = need_gateway_setup_with_actors || need_agent_setup_with_actors;

    if need_setup_with_actors {
        let all_gateway_processes_running = world
            .actors
            .gateway_instances()
            .values()
            .all(|val| {
                world
                    .runtimes
                    .gateway_instances
                    .contains_key(&val.key)
            });
        let all_agent_processes_running = world
            .actors
            .targets()
            .values()
            .all(|val| {
                world
                    .runtimes
                    .targets
                    .contains_key(&val.key)
            });

        assert!(
            world
                .plain_http_collaborators
                .is_empty(),
            "only the single-surface harness checks that a collaborator is reached over plain http"
        );
        let need_some_starting = !all_gateway_processes_running || !all_agent_processes_running;

        if need_some_starting {
            setup_bootstrapped(world).await;
        }
        return;
    }

    if world.infra.is_some() {
        return;
    }

    let mock = if let Some(proxy) = &world
        .surface_config
        .a2a_proxy_target
    {
        if proxy.no_answer {
            MockServer::start_direct_line_without_reply().await
        } else {
            MockServer::start_direct_line(
                serde_json::json!({
                    "agent": world
                        .collaborator(PRIMARY_COLLABORATOR_KEY)
                        .name
                        .clone(),
                })
                .to_string(),
            )
            .await
        }
    } else {
        let response = world
            .collaborator_target(PRIMARY_COLLABORATOR_KEY)
            .configured_response
            .clone();
        let headers = world
            .surface_config
            .custom_response_headers
            .clone();
        match &world.managed_agent_tls {
            Some(tls) => MockServer::start_tls(response, headers, tls).await,
            None => MockServer::start_with_extra_headers(response, headers).await,
        }
    };
    let affinidi_well = if world.terms_enabled {
        let mut response = crate::bdd_support::mock_server::MockResponse::json(
            world
                .affinidi_terms_manifest
                .clone(),
        );
        if !world.affinidi_well_available {
            response.status = 503;
        }
        Some(MockServer::start(response).await)
    } else {
        None
    };
    let mut oauth_endpoint_allowlist = Vec::new();
    let oauth_mock = if matches!(
        world
            .surface_config
            .credential_delegation
            .as_ref()
            .map(|delegation| &delegation.provider_kind),
        Some(crate::world::CredentialProviderKind::OAuth2AuthorizationCode)
    ) {
        let response = crate::bdd_support::mock_server::MockResponse::json(serde_json::json!({
            "access_token": "bdd-delegated-access-token",
            "refresh_token": "bdd-delegated-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "calendar.read calendar.write"
        }));
        let mock = MockServer::start(response).await;
        let base_url = mock.url();
        oauth_endpoint_allowlist.push(format!("{base_url}/authorize"));
        oauth_endpoint_allowlist.push(format!("{base_url}/token"));
        world
            .surface_config
            .oauth_provider_base_url = Some(base_url);
        Some(mock)
    } else {
        None
    };
    let target_token_endpoint = if let Some(provider) = world
        .surface_config
        .target_auth_provider
        .as_mut()
    {
        let mut response = crate::bdd_support::mock_server::MockResponse::json(serde_json::json!({
            "access_token": crate::bdd_support::config::target_auth::TARGET_AUTH_PROVIDER_TOKEN,
            "token_type": "Bearer",
            "expires_in": provider.expires_in,
        }));
        response.status = provider.token_status;
        let mock = MockServer::start(response).await;
        let token_endpoint = format!("{}/token", mock.url());
        oauth_endpoint_allowlist.push(if provider.insecure_token_endpoint {
            mock.url()
        } else {
            token_endpoint.clone()
        });
        provider.token_endpoint = Some(token_endpoint);
        Some(mock)
    } else {
        None
    };

    let (gateway_port, mut port_reservation) = config::reserve_free_port("gateway inbound port");
    if world
        .surface_config
        .credential_delegation
        .is_some()
    {
        let callback_base_url = format!("http://127.0.0.1:{gateway_port}");
        if let Some(delegation) = &world
            .surface_config
            .credential_delegation
        {
            let segment = world
                .surface_config
                .provider_record_id(&delegation.provider_id);
            oauth_endpoint_allowlist.push(format!("{callback_base_url}/v1/identity/oauth/callback/{segment}"));
        }
        world
            .surface_config
            .oauth_callback_base_url = Some(callback_base_url);
    }
    let mut replacement_mock = None;
    let mut transit_point_mocks = std::collections::HashMap::new();
    let mut transit_target_urls = std::collections::HashMap::new();
    let mut collaborator_urls = std::collections::HashMap::from([(
        PRIMARY_COLLABORATOR_KEY.to_string(),
        config::single_surface_writer::effective_target_url(&mock.url(), &world.surface_config),
    )]);
    for transit_point in &world
        .surface_config
        .transit_points
    {
        let collaborator_key = world
            .transit_point_collaborator_key(&transit_point.alias)
            .to_string();
        let mock = MockServer::start(
            world
                .collaborator_target(&collaborator_key)
                .configured_response
                .clone(),
        )
        .await;
        let target_url = if world.target_is_unreachable(&collaborator_key) {
            "http://127.0.0.1:1".to_string()
        } else {
            format!(
                "{}{}",
                mock.url(),
                transit_point
                    .target_base_path
                    .as_deref()
                    .unwrap_or_default()
            )
        };
        collaborator_urls.insert(collaborator_key.clone(), target_url.clone());
        transit_target_urls.insert(transit_point.alias.clone(), target_url);
        if collaborator_key == SECONDARY_COLLABORATOR_KEY {
            replacement_mock = Some(mock);
        } else {
            transit_point_mocks.insert(collaborator_key, mock);
        }
    }
    if world
        .collaborators
        .contains_key(MIRROR_COLLABORATOR_KEY)
    {
        let mirror = MockServer::start(
            world
                .collaborator_target(MIRROR_COLLABORATOR_KEY)
                .configured_response
                .clone(),
        )
        .await;
        world
            .surface_config
            .mirror_endpoint = Some(mirror.url());
        transit_point_mocks.insert(MIRROR_COLLABORATOR_KEY.to_string(), mirror);
    }
    for collaborator_key in &world.plain_http_collaborators {
        let url = collaborator_urls
            .get(collaborator_key)
            .unwrap_or_else(|| panic!("collaborator '{collaborator_key}' has no endpoint on the surface"));
        assert!(
            url.starts_with("http://"),
            "collaborator '{collaborator_key}' must be reached over plain http, not {url}"
        );
    }
    let has_outbound_listener = !transit_target_urls.is_empty()
        || world
            .surface_config
            .outbound_public_origin;
    let (outbound_port, mut outbound_port_reservation) = if has_outbound_listener {
        let (port, reservation) = config::reserve_free_port("gateway outbound port");
        (port, Some(reservation))
    } else {
        (0, None)
    };
    let (second_inbound_port, mut second_inbound_port_reservation) = if world
        .surface_config
        .second_inbound_http_listener
    {
        let (port, reservation) = config::reserve_free_port("gateway second inbound port");
        (Some(port), Some(reservation))
    } else {
        (None, None)
    };
    let temp_dir = create_project_temp_dir("surface-bdd-").expect("create surface temp dir");

    let transit_point_uses_jwt = world
        .surface_config
        .transit_points
        .iter()
        .any(|point| {
            point
                .source_auth
                .as_ref()
                .is_some_and(|source_auth| source_auth["type"] == "jwt_bearer")
        });
    let (jwks_server, jwks_files) = if transit_point_uses_jwt
        || matches!(
            world
                .surface_config
                .source_auth,
            Some(SurfaceSourceAuthConfig::JwtBearer(_))
        ) {
        let jwks_server = JwksServer::start().await;
        let issuer = jwks_server.base_url.clone();

        if let Some(SurfaceSourceAuthConfig::JwtBearer(JwtSourceAuthConfig {
            jwks_url, issuer: auth_issuer, ..
        })) = &mut world
            .surface_config
            .source_auth
        {
            *jwks_url = format!("{}/.well-known/jwks.json", issuer);
            *auth_issuer = issuer.clone();
        }

        (Some(jwks_server), Some(JwksFiles { issuer }))
    } else {
        (None, None)
    };
    let identity_provider = if world
        .surface_config
        .identity_provider
    {
        let issuer = &jwks_files
            .as_ref()
            .expect("the callers' identity provider issues the tokens JWT Bearer source authentication verifies")
            .issuer;
        let provider = OidcProvider::start_with_issuer(issuer).await;
        oauth_endpoint_allowlist.push(provider.authorization_endpoint());
        oauth_endpoint_allowlist.push(provider.token_endpoint());
        world
            .surface_config
            .identity_provider_endpoints = Some(IdentityProviderEndpoints {
            authorization_endpoint: provider.authorization_endpoint(),
            token_endpoint: provider.token_endpoint(),
        });
        Some(provider)
    } else {
        None
    };

    if has_outbound_listener {
        config::single_surface_writer::write_single_surface_config_with_outbound_listener(
            temp_dir.path(),
            gateway_port,
            outbound_port,
            &mock.url(),
            &transit_target_urls,
            &world.surface_config,
            jwks_files.as_ref(),
        );
    } else if world.terms_enabled {
        config::single_surface_writer::write_single_surface_config_with_terms(
            temp_dir.path(),
            gateway_port,
            &mock.url(),
            &format!(
                "{}/terms/v1/current.json",
                affinidi_well
                    .as_ref()
                    .expect("Terms-enabled scenario requires Affinidi Well")
                    .url()
            ),
            &world.surface_config,
            jwks_files.as_ref(),
        );
    } else {
        config::single_surface_writer::write_single_surface_config(
            temp_dir.path(),
            gateway_port,
            &mock.url(),
            &world.surface_config,
            jwks_files.as_ref(),
        );
    }
    if let Some(port) = second_inbound_port {
        config::single_surface_writer::add_second_inbound_http_listener(temp_dir.path(), port);
    }

    if world.gateway_did_without_assertion_multikey {
        crate::steps::gateway_did::seed_gateway_did_without_assertion_multikey(
            &temp_dir
                .path()
                .join("_storage/vc_keys"),
        );
    }

    if let Some(seed) = world.agent_did_seed {
        world.seeded_agent_did = Some(
            crate::steps::agent_did::seed_agent_did(
                &temp_dir
                    .path()
                    .join("_storage/identities"),
                seed,
            )
            .await,
        );
    }

    crate::steps::remote_gateway_seed::seed_remote_gateways(
        &temp_dir
            .path()
            .join("_storage"),
        &world.seeded_remote_gateways,
    );

    if world.affinidi_cache_seeded {
        let cache_dir = temp_dir
            .path()
            .join("_storage/terms/affinidi");
        std::fs::create_dir_all(&cache_dir).expect("Affinidi Terms cache directory should be created");
        std::fs::write(
            cache_dir.join("current.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "id": "current",
                "manifest": world.affinidi_terms_manifest,
                "last_successful_refresh": "2026-09-02T00:00:00Z"
            }))
            .expect("Affinidi Terms cache should serialize"),
        )
        .expect("Affinidi Terms cache should be written");
    }

    let unreadable_key_folders =
        config::single_surface_writer::write_unloadable_api_keys(temp_dir.path(), &world.surface_config);
    let config_path = temp_dir
        .path()
        .join("config.toml");
    port_reservation.release_listener();
    if let Some(reservation) = &mut outbound_port_reservation {
        reservation.release_listener();
    }
    if let Some(reservation) = &mut second_inbound_port_reservation {
        reservation.release_listener();
    }
    let mut gateway_env = if oauth_endpoint_allowlist.is_empty() {
        std::collections::HashMap::new()
    } else {
        std::collections::HashMap::from([(
            "AG_BDD_OAUTH_ENDPOINT_ALLOWLIST".to_string(),
            oauth_endpoint_allowlist.join(","),
        )])
    };
    if world.terms_enabled {
        gateway_env.insert("AFFINIDI_TERMS_REFRESH_INTERVAL_SECONDS".to_string(), "1".to_string());
    }
    if identity_provider.is_some()
        && !world
            .surface_config
            .identity_hash_pepper_unset
    {
        gateway_env.insert("AG_IDENTITY_HASH_PEPPER".to_string(), IDENTITY_HASH_PEPPER.to_string());
    }
    // A credentialed MCP proxy tool call vets its REST backend like any stored
    // backend, and the JWKS fetch vets its JWKS URI; both refuse loopback unless
    // the egress allow-list names the mock.
    let mut egress_allowlist = Vec::new();
    if world
        .surface_config
        .mcp_proxy_target
        .is_some()
    {
        egress_allowlist.push(mock.url());
    }
    // A Transit Point's MCP proxy sends every tool call through Strict egress,
    // which refuses its loopback REST API fixture unless the allow-list names it.
    for transit_point in &world
        .surface_config
        .transit_points
    {
        if transit_point
            .mcp_proxy
            .is_some()
            && let Some(target_url) = transit_target_urls.get(&transit_point.alias)
        {
            egress_allowlist.push(
                url::Url::parse(target_url)
                    .expect("a Transit Point target URL is a URL")
                    .origin()
                    .ascii_serialization(),
            );
        }
    }
    if let Some(files) = &jwks_files {
        egress_allowlist.push(files.issuer.clone());
    }
    if let Some(issuer) = &world
        .surface_config
        .signs_in_with_oidc
    {
        egress_allowlist.push(issuer.clone());
    }
    // Accepting an OOB invitation fetches it and the inviter's mediator DID from a
    // loopback server, which egress refuses unless the allow-list names it.
    if let Some(invitation) = &world.served_invitation {
        egress_allowlist.push(
            invitation
                .origin()
                .to_string(),
        );
    }
    if !egress_allowlist.is_empty() {
        gateway_env.insert("AG_BDD_EGRESS_ALLOWLIST".to_string(), egress_allowlist.join(","));
    }
    // The A2A proxy dial refuses loopback targets unless the gateway's
    // dev/test hatch is on; the non-A2A managed agent is a loopback mock.
    if world
        .surface_config
        .a2a_proxy_target
        .is_some()
        && !world
            .surface_config
            .a2a_proxy_without_local_dial
    {
        gateway_env.insert("AG_ALLOW_LOCAL_A2A_PROXY".to_string(), "true".to_string());
    }
    let mut gateway = if world
        .surface_config
        .keeps_gateway_log
    {
        GatewayProcess::start_surface_logged_with_env(&config_path, temp_dir.path(), &gateway_env)
    } else {
        GatewayProcess::start_surface_with_env(&config_path, temp_dir.path(), &gateway_env)
    };
    gateway = gateway
        .with_port(gateway_port)
        .with_port_reservation(port_reservation);
    let startup_exit = if world
        .surface_config
        .refuses_to_start
    {
        Some(
            gateway
                .wait_for_exit(std::time::Duration::from_secs(60))
                .await
                .unwrap_or_else(|error| panic!("the gateway did not refuse to start: {error}")),
        )
    } else {
        gateway
            .wait_until_ready()
            .await;
        None
    };
    if has_outbound_listener && startup_exit.is_none() {
        gateway
            .wait_for_secondary_port(outbound_port, std::time::Duration::from_secs(15))
            .await
            .unwrap_or_else(|error| panic!("outbound listener did not become ready on port {outbound_port}: {error}"));
    }
    drop(outbound_port_reservation);
    if let Some(port) = second_inbound_port
        && startup_exit.is_none()
    {
        gateway
            .wait_for_secondary_port(port, std::time::Duration::from_secs(15))
            .await
            .unwrap_or_else(|error| panic!("second inbound listener did not become ready on port {port}: {error}"));
    }
    drop(second_inbound_port_reservation);

    world.infra = Some(ScenarioInfra {
        _unreadable_key_folders: unreadable_key_folders,
        _temp_dir: TempDirGuard::new(temp_dir, "surface-bdd"),
        gateway,
        mock,
        replacement_mock: replacement_mock.or(oauth_mock),
        target_token_endpoint,
        transit_point_mocks,
        affinidi_well,
        _jwks_server: jwks_server,
        identity_provider,
        gateway_port,
        outbound_port,
        second_inbound_port,
        startup_exit,
    });
}

/// The port of the scenario's one gateway declared with `Given gateway "<name>"`.
fn only_gateway_instance_port(world: &SurfaceWorld) -> u16 {
    let mut ports = world
        .actors
        .gateway_instances()
        .values()
        .filter_map(|gateway| {
            gateway
                .fixture
                .as_ref()
                .map(|fixture| fixture.gateway_port)
        });
    let port = ports
        .next()
        .expect("the scenario must start a gateway");
    assert!(ports.next().is_none(), "the operator's session needs a scenario with one gateway");
    port
}

pub async fn ensure_admin_session(world: &mut SurfaceWorld) {
    if world.admin_client.is_some() {
        return;
    }

    ensure_gateway_running(world).await;

    let gateway_port = match world.infra.as_ref() {
        Some(infra) => infra.gateway_port,
        None => only_gateway_instance_port(world),
    };
    let client = AdminApiClient::new(gateway_port, TEST_AUTH_TOKEN, "surface-bdd-admin");
    client
        .bootstrap_test_session()
        .await
        .expect("test-support auth login should succeed");
    let pending: Vec<(String, bool)> = std::mem::take(&mut world.pending_feature_flags);
    if !pending.is_empty() {
        let flags: Vec<(&str, bool)> = pending
            .iter()
            .map(|(flag, on)| (flag.as_str(), *on))
            .collect();
        client
            .set_feature_flags(&flags)
            .await
            .expect("set the feature flags a step chose before the gateway started");
    }
    world.admin_client = Some(client);
}

pub(crate) fn configure_unseeded_route(
    world: &mut SurfaceWorld,
    route: &str,
) {
    configure_unseeded_routes(world, route, &[route]);
}

pub(crate) fn configure_unseeded_routes(
    world: &mut SurfaceWorld,
    primary_route: &str,
    registered_routes: &[&str],
) {
    world.surface_config.route = primary_route.to_string();
    world
        .surface_config
        .registered_routes = registered_routes
        .iter()
        .map(|route| (*route).to_string())
        .collect();
    world
        .surface_config
        .seed_surface = false;
}

fn get_primary_target_url(world: &SurfaceWorld) -> String {
    world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        .mock
        .url()
}

pub(crate) fn get_alternate_target_url(world: &SurfaceWorld) -> String {
    world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        .replacement_mock
        .as_ref()
        .expect("alternate mock agent must exist before targeting it")
        .url()
}

pub(crate) async fn build_primary_target_surface_payload(
    world: &mut SurfaceWorld,
    route: &str,
) -> serde_json::Value {
    ensure_admin_session(world).await;
    let target_url = get_primary_target_url(world);
    build_surface_payload(world, route, &target_url)
}

pub(crate) fn build_surface_payload(
    world: &SurfaceWorld,
    route: &str,
    target_url: &str,
) -> serde_json::Value {
    let infra = world
        .infra
        .as_ref()
        .expect("scenario infra must exist");

    let surface_name = world
        .surface_config
        .surface_name
        .as_deref()
        .unwrap_or("bdd-created-surface");
    let public = world
        .surface_config
        .access_point_public
        .unwrap_or_else(|| {
            world
                .surface_config
                .source_auth
                .is_none()
                && world
                    .surface_config
                    .additional_source_auth
                    .is_empty()
                && world
                    .surface_config
                    .mcp_http
                    .as_ref()
                    .is_none_or(|mcp_http| mcp_http["authorization"].is_null())
        });

    serde_json::json!({
        "name": surface_name,
        "description": "BDD-created surface",
        "status": "active",
        "access_point": {
            "listen_address": format!("http://localhost:{}", infra.gateway_port),
            "route": route,
            "protocol": world.surface_config.protocol,
            "public": public,
        },
        "target": {
            "endpoint": target_url,
        }
    })
}

/// The payload that creates a new surface for `route`, with the scenario's
/// caller authentication. It sets `access_point.public` only when the operator
/// marks the Access Point public, so the gateway closes it otherwise.
pub(crate) async fn build_new_surface_payload(
    world: &mut SurfaceWorld,
    route: &str,
    public: bool,
) -> serde_json::Value {
    configure_unseeded_route(world, route);
    let mut payload = build_primary_target_surface_payload(world, route).await;
    let access_point = payload["access_point"]
        .as_object_mut()
        .expect("surface payload must have an access_point object");
    access_point.remove("public");
    if public {
        access_point.insert("public".to_string(), serde_json::json!(true));
    }
    insert_caller_authentication(world, access_point);
    if let Some(header) = &world
        .surface_config
        .identity_binding_header
    {
        access_point.insert(
            "header_metadata_mapping".to_string(),
            serde_json::json!({
                "extension_uri": AGENT_IDENTITY_BINDING_URI,
                "headers": [{ "header": header, "field": "verifiablePresentation" }]
            }),
        );
    }
    let inbound = if world
        .surface_config
        .jwt_claim_inbound_identity
    {
        Some(serde_json::json!({ "type": "from_jwt_claim", "claim": "sub", "namespace_claims": ["iss"] }))
    } else if world
        .surface_config
        .api_key_inbound_identity
    {
        Some(serde_json::json!({ "type": "from_api_key" }))
    } else {
        None
    };
    if let Some(inbound) = inbound {
        payload["identity_slots"] = serde_json::json!({ "inbound": inbound });
    }
    payload
}

/// Puts the scenario's caller authentication methods, if any, on `access_point`.
pub(crate) fn insert_caller_authentication(
    world: &SurfaceWorld,
    access_point: &mut serde_json::Map<String, serde_json::Value>,
) {
    if let Some(auth) = &world
        .surface_config
        .source_auth
    {
        let methods: Vec<serde_json::Value> = std::iter::once(auth)
            .chain(
                &world
                    .surface_config
                    .additional_source_auth,
            )
            .map(config::source_auth::caller_authentication_method_json)
            .collect();
        access_point.insert("caller_authentication".to_string(), serde_json::json!({ "methods": methods }));
    }
}

pub(crate) fn record_caller_response(
    world: &mut SurfaceWorld,
    response: RecordedHttpResponse,
) {
    world.caller_response = Some(RecordedResponse {
        status: response.status,
        headers: response.headers,
        body: response.body,
    });
}

pub(crate) fn record_admin_response(
    world: &mut SurfaceWorld,
    response: crate::world::RecordedResponse,
) {
    if let Some(surface_id) = response
        .body
        .get("surface_id")
        .and_then(|value| value.as_str())
    {
        world.created_surface_id = Some(surface_id.to_string());
    }

    world.admin_response = Some(response);
}

pub(crate) async fn create_surface(
    world: &mut SurfaceWorld,
    payload: serde_json::Value,
) {
    ensure_admin_session(world).await;

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let response = client
        .create_surface_recorded(&payload)
        .await
        .expect("create surface through admin API");

    record_admin_response(world, response);
}

pub(crate) async fn fetch_surface_by_id(
    world: &mut SurfaceWorld,
    surface_id: &str,
) {
    ensure_admin_session(world).await;

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let response = client
        .get_surface_recorded(surface_id)
        .await
        .expect("fetch surface by id");

    world.surface_lookup_response = Some(response);
}

pub(crate) fn get_tracked_surface_id(
    world: &SurfaceWorld,
    action: &str,
) -> String {
    world
        .surface_under_test_id
        .clone()
        .or_else(|| {
            world
                .created_surface_id
                .clone()
        })
        .unwrap_or_else(|| panic!("surface id must be set before {}", action))
}

pub(crate) fn get_current_admin_surface_body(
    world: &SurfaceWorld,
    action: &str,
) -> serde_json::Value {
    world
        .admin_response
        .as_ref()
        .unwrap_or_else(|| panic!("admin_response must contain the existing surface before {}", action))
        .body
        .clone()
}

pub(crate) async fn update_created_surface(
    world: &mut SurfaceWorld,
    payload: serde_json::Value,
    action: &str,
) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, action);

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let response = client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("{action} through admin API: {error}"));

    record_admin_response(world, response);
}

async fn fetch_created_surface(
    world: &mut SurfaceWorld,
    action: &str,
) {
    let surface_id = get_tracked_surface_id(world, action);
    fetch_surface_by_id(world, &surface_id).await;
}

pub(crate) fn build_request_body(protocol: &str) -> serde_json::Value {
    match protocol {
        "a2a" => build_a2a_message_send_body("hello"),
        "mcp" => build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha")),
        other => panic!("unsupported surface protocol for request step: {}", other),
    }
}

pub(crate) async fn send_json_request_to_path_and_record(
    world: &mut SurfaceWorld,
    path_and_query: &str,
    body: serde_json::Value,
    headers: Vec<(String, String)>,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}", infra.gateway_port, path_and_query);

    world.sent_body = Some(body.clone());
    world.sent_headers = headers.clone();

    let client = reqwest::Client::new();
    let response = post_json(&client, &url, &body, &headers)
        .await
        .expect("send request to gateway");

    record_caller_response(world, response);

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

async fn send_raw_string_request_and_record(
    world: &mut SurfaceWorld,
    raw_body: &str,
    content_type: &str,
) {
    send_raw_string_request_with_headers_and_record(world, raw_body, content_type, vec![]).await;
}

async fn send_raw_string_request_with_headers_and_record(
    world: &mut SurfaceWorld,
    raw_body: &str,
    content_type: &str,
    headers: Vec<(String, String)>,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}/foo", infra.gateway_port, world.surface_config.route);

    world.sent_body = None;

    let mut request = reqwest::Client::new()
        .post(&url)
        .header("content-type", content_type)
        .body(raw_body.to_string());
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let resp = request
        .send()
        .await
        .expect("send raw request to gateway");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);

    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

pub(crate) async fn send_request_to_path_and_record(
    world: &mut SurfaceWorld,
    path_and_query: &str,
    headers: Vec<(String, String)>,
) {
    let body = build_request_body(&world.surface_config.protocol);
    send_json_request_to_path_and_record(world, path_and_query, body, headers).await;
}

pub(crate) async fn send_json_request_and_record(
    world: &mut SurfaceWorld,
    body: serde_json::Value,
    headers: Vec<(String, String)>,
) {
    let path = format!("{}/foo", world.surface_config.route);
    send_json_request_to_path_and_record(world, &path, body, headers).await;
}

pub(crate) fn build_a2a_message_send_body_with_parts(parts: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": "bdd-a2a-proxy-request",
        "method": "message/send",
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": "bdd-message",
                "contextId": "bdd-context",
                "parts": parts,
            }
        }
    })
}

/// Send an A2A request to an A2A-proxy surface, negotiating A2A 1.0 unless the
/// scenario sets `A2A-Version` itself, so it is served whichever versions the
/// surface accepts.
pub(crate) async fn send_a2a_proxy_request_and_record(
    world: &mut SurfaceWorld,
    body: serde_json::Value,
    mut headers: Vec<(String, String)>,
) {
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("A2A-Version"))
    {
        headers.push(("A2A-Version".to_string(), "1.0".to_string()));
    }
    send_a2a_proxy_request_without_version_and_record(world, body, headers).await;
}

async fn send_a2a_proxy_request_without_version_and_record(
    world: &mut SurfaceWorld,
    body: serde_json::Value,
    headers: Vec<(String, String)>,
) {
    let path = format!("{}/rpc", world.surface_config.route);
    send_json_request_to_path_and_record(world, &path, body, headers).await;
}

#[when(expr = "the caller sends an A2A message\\/send request to surface {string} without an A2A-Version header")]
async fn caller_sends_a2a_message_send_without_version(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    send_a2a_proxy_request_without_version_and_record(world, body, Vec::new()).await;
}

#[when(expr = "the caller fetches the agent card for surface {string}")]
async fn caller_fetches_agent_card_for_surface(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    ensure_gateway_running(world).await;
    let infra = world
        .infra
        .as_ref()
        .expect("gateway infra must be running");
    let url =
        format!("http://127.0.0.1:{}{}/.well-known/agent-card.json", infra.gateway_port, world.surface_config.route);
    let response = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("fetch agent card through gateway");
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let content_type = headers
        .get("content-type")
        .cloned();
    let text = response
        .text()
        .await
        .expect("read agent card response");
    let body = serde_json::from_str(&text).expect("agent card response should be JSON");
    record_caller_response(
        world,
        RecordedHttpResponse {
            status,
            headers,
            body,
            content_type,
            text,
        },
    );
    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

#[when(regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" with mapped identity headers$"#)]
async fn caller_sends_a2a_message_send_with_mapped_identity_headers(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    send_a2a_proxy_request_and_record(
        world,
        body,
        vec![
            ("x-agent-id".to_string(), "agent-123".to_string()),
            ("x-tenant-id".to_string(), "tenant-456".to_string()),
        ],
    )
    .await;
}

#[when(
    regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" with header "([^"]+)" set to "([^"]*)"$"#
)]
async fn caller_sends_a2a_message_send_with_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    header_name: String,
    header_value: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    send_a2a_proxy_request_and_record(world, body, vec![(header_name, header_value)]).await;
}

#[when(regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" without header "([^"]+)"$"#)]
async fn caller_sends_a2a_message_send_without_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    header_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    let other_header = format!("{header_name}-other");
    send_a2a_proxy_request_and_record(world, body, vec![(other_header, "not-mapped".to_string())]).await;
}

async fn send_a2a_message_with_valid_api_key_and_headers(
    world: &mut SurfaceWorld,
    headers: Vec<(String, String)>,
) {
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    let mut all_headers = vec![build_valid_api_key_source_auth_header(world)];
    all_headers.extend(headers);
    send_a2a_proxy_request_and_record(world, body, all_headers).await;
}

async fn send_a2a_message_with_valid_api_key_and_identity_headers(
    world: &mut SurfaceWorld,
    agent_id: String,
    tenant_id: String,
) {
    send_a2a_message_with_valid_api_key_and_headers(
        world,
        vec![("x-agent-id".to_string(), agent_id), ("x-tenant-id".to_string(), tenant_id)],
    )
    .await;
}

async fn caller_sends_a2a_message_send_with_valid_api_key_and_mapped_identity_headers(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    send_a2a_message_with_valid_api_key_and_identity_headers(world, "agent-123".to_string(), "tenant-456".to_string())
        .await;
}

#[given(
    regex = r#"^the caller has sent an A2A message/send request to surface "([^"]+)" with a valid API key and mapped identity headers$"#
)]
async fn caller_has_sent_a2a_message_send_with_valid_api_key_and_mapped_identity_headers(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    caller_sends_a2a_message_send_with_valid_api_key_and_mapped_identity_headers(world, surface_name).await;
}

#[when(
    regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" with a valid API key and mapped identity headers for agent "([^"]+)" and tenant "([^"]+)"$"#
)]
async fn caller_sends_a2a_message_send_with_valid_api_key_and_named_identity_headers(
    world: &mut SurfaceWorld,
    surface_name: String,
    agent_id: String,
    tenant_id: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    send_a2a_message_with_valid_api_key_and_identity_headers(world, agent_id, tenant_id).await;
}

#[when(
    regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" with correlation header "([^"]+)"$"#
)]
async fn caller_sends_a2a_message_send_with_correlation_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    correlation: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    send_a2a_message_with_valid_api_key_and_headers(
        world,
        vec![
            ("x-agent-id".to_string(), "agent-123".to_string()),
            ("x-tenant-id".to_string(), "tenant-456".to_string()),
            ("x-correlation-id".to_string(), correlation),
        ],
    )
    .await;
}

#[given(
    regex = r#"^the caller has sent an A2A message/send request to surface "([^"]+)" with correlation header "([^"]+)"$"#
)]
async fn caller_has_sent_a2a_message_send_with_correlation_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    correlation: String,
) {
    caller_sends_a2a_message_send_with_correlation_header(world, surface_name, correlation).await;
}

#[when(
    regex = r#"^the caller sends an A2A message/send request to surface "([^"]+)" with a valid API key and header "([^"]+)" set to "([^"]+)"$"#
)]
async fn caller_sends_a2a_message_send_with_valid_api_key_and_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    header_name: String,
    header_value: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    let api_key_header = build_valid_api_key_source_auth_header(world);
    send_a2a_proxy_request_and_record(world, body, vec![api_key_header, (header_name, header_value)]).await;
}

#[when(
    expr = "the operator attempts to create an MCP Transit Point mapping managed-agent header {string} to A2A metadata field {string}"
)]
async fn operator_attempts_create_mcp_transit_point_with_header_metadata_mapping(
    world: &mut SurfaceWorld,
    header_name: String,
    field: String,
) {
    let route = world
        .surface_config
        .route
        .clone();
    world.surface_config.protocol = "a2a".to_string();
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["transit"] = serde_json::json!({
        "outbound_listen_address": format!(
            "http://localhost:{}",
            world
                .infra
                .as_ref()
                .expect("scenario infra must exist")
                .gateway_port
        ),
        "points": [{
            "name": "tr1",
            "alias": "tr1",
            "target_endpoint": "http://example.invalid/mcp",
            "protocol": "mcp",
            "require_transit_token": false,
            "allow_unauthenticated_callers": true,
            "header_metadata_mapping": {
                "extension_uri": "https://fabric.affinidi.io/extensions/header-metadata/v1",
                "headers": [{
                    "header": header_name,
                    "field": field,
                }],
            }
        }]
    });
    create_surface(world, payload).await;
}

#[when(
    expr = "the operator attempts to create an A2A surface for route {string} mapping inbound header {string} to A2A metadata field {string}"
)]
async fn operator_attempts_create_a2a_surface_with_header_metadata_mapping(
    world: &mut SurfaceWorld,
    route: String,
    header_name: String,
    field: String,
) {
    configure_unseeded_route(world, &route);
    world.surface_config.protocol = "a2a".to_string();
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["access_point"]["header_metadata_mapping"] = serde_json::json!({
        "headers": [{
            "header": header_name,
            "field": field,
        }],
    });
    create_surface(world, payload).await;
}

#[when(expr = "the caller sends an A2A message\\/send request to surface {string} with text {string}")]
async fn caller_sends_a2a_message_send_with_text(
    world: &mut SurfaceWorld,
    surface_name: String,
    text: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": text })]);
    send_a2a_proxy_request_and_record(world, body, Vec::new()).await;
}

#[when(
    expr = "the caller sends an A2A message\\/send request to surface {string} with text parts {string} and {string}"
)]
async fn caller_sends_a2a_message_send_with_text_parts(
    world: &mut SurfaceWorld,
    surface_name: String,
    first: String,
    second: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![
        serde_json::json!({ "kind": "text", "text": first }),
        serde_json::json!({ "kind": "text", "text": second }),
    ]);
    send_a2a_proxy_request_and_record(world, body, Vec::new()).await;
}

#[when(expr = "the caller sends an A2A message\\/send request to surface {string} with a non-text part")]
async fn caller_sends_a2a_message_send_with_non_text_part(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({
        "kind": "file",
        "file": { "name": "example.txt" }
    })]);
    send_a2a_proxy_request_and_record(world, body, Vec::new()).await;
}

/// Swap in the params an A2A method actually requires, so a scenario about a
/// method being refused is not tripped by request-shape validation first. The
/// task methods carry an id rather than a message; everything else keeps the
/// message body the builder produced.
fn set_params_for_method(
    body: &mut serde_json::Value,
    method: &str,
) {
    if matches!(
        method,
        "tasks/get" | "GetTask" | "tasks/cancel" | "CancelTask" | "tasks/resubscribe" | "SubscribeToTask"
    ) {
        body["params"] = serde_json::json!({ "id": "task-1" });
    }
}

#[when(expr = "the caller sends A2A method {string} to surface {string}")]
async fn caller_sends_a2a_method_to_surface(
    world: &mut SurfaceWorld,
    method: String,
    surface_name: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let mut body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    body["method"] = serde_json::json!(method);
    set_params_for_method(&mut body, &method);
    send_a2a_proxy_request_and_record(world, body, Vec::new()).await;
}

#[when(
    expr = "the caller sends an A2A message\\/send request to surface {string} with text {string} and header {string} set to {string}"
)]
async fn caller_sends_a2a_message_send_with_text_and_header(
    world: &mut SurfaceWorld,
    surface_name: String,
    text: String,
    header_name: String,
    header_value: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": text })]);
    send_a2a_proxy_request_and_record(world, body, vec![(header_name, header_value)]).await;
}

/// Sends `bodies` over one Legacy SSE session and records what the caller
/// saw: the session's status and event-stream headers, the last reply as the
/// response body, and every reply in order.
async fn send_over_legacy_sse_session_and_record(
    world: &mut SurfaceWorld,
    bodies: Vec<serde_json::Value>,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let gateway_base = format!("http://127.0.0.1:{}", infra.gateway_port);
    let route = world
        .surface_config
        .route
        .clone();

    world.sent_body = bodies.last().cloned();

    let exchange = crate::bdd_support::sse_client::legacy_sse_session(&gateway_base, &route, &bodies)
        .await
        .unwrap_or_else(|error| panic!("the caller could not reach the gateway over Legacy SSE: {error:#}"));
    if let Some(error) = &exchange.stream_error {
        eprintln!("Legacy SSE stream ended early: {error}");
    }

    world.caller_response = Some(RecordedResponse {
        status: exchange.status(),
        headers: exchange
            .stream_headers
            .clone(),
        body: exchange
            .replies
            .last()
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    });
    world.sse_endpoint_path = exchange.endpoint_path;
    world.sse_responses = exchange.replies;

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

async fn send_raw_request_and_record(
    world: &mut SurfaceWorld,
    body: serde_json::Value,
    content_type: &str,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}/foo", infra.gateway_port, world.surface_config.route);

    world.sent_body = Some(body.clone());
    let raw_body = serde_json::to_vec(&body).expect("serialize raw request body");

    let resp = reqwest::Client::new()
        .post(&url)
        .header("content-type", content_type)
        .body(raw_body)
        .send()
        .await
        .expect("send raw request to gateway");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);

    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

pub(crate) async fn send_request_and_record(
    world: &mut SurfaceWorld,
    headers: Vec<(String, String)>,
) {
    let body = build_request_body(&world.surface_config.protocol);
    send_json_request_and_record(world, body, headers).await;
}

pub(crate) async fn create_valid_surface_for_route(
    world: &mut SurfaceWorld,
    route: &str,
) {
    configure_unseeded_route(world, route);

    let payload = build_primary_target_surface_payload(world, route).await;

    create_surface(world, payload).await;
}

pub(crate) async fn attempt_invalid_surface_create_for_route(
    world: &mut SurfaceWorld,
    route: &str,
) {
    configure_unseeded_route(world, route);

    let mut payload = build_primary_target_surface_payload(world, route).await;
    payload["target"]["endpoint"] = serde_json::Value::String(String::new());

    create_surface(world, payload).await;
}

pub(crate) async fn update_surface_to_alternate_target(world: &mut SurfaceWorld) {
    let mut payload = get_current_admin_surface_body(world, "updating the surface");
    payload["target"]["endpoint"] = serde_json::Value::String(get_alternate_target_url(world));

    update_created_surface(world, payload, "updating the surface").await;
}

pub(crate) async fn disable_surface(world: &mut SurfaceWorld) {
    let mut payload = get_current_admin_surface_body(world, "disabling the surface");
    payload["status"] = serde_json::Value::String("disabled".to_string());

    update_created_surface(world, payload, "disabling the surface").await;
}

pub async fn update_transit_point_listen_path(
    world: &mut SurfaceWorld,
    transit_point: &str,
    new_path: &str,
) {
    let response = send_transit_point_edit(world, transit_point, &[("listen_path", serde_json::json!(new_path))]).await;
    assert_eq!(
        response.status, 200,
        "updating Transit Point listen_path should succeed, got status {} body {}",
        response.status, response.body
    );
    record_admin_response(world, response);
}

/// The surface saved with `transit_point`'s `listen_path` set to `new_path`,
/// whatever the appliance answered: a caller that expects the save to succeed
/// uses [`update_transit_point_listen_path`], one that expects a refusal keeps
/// the response.
async fn send_transit_point_edit(
    world: &mut SurfaceWorld,
    transit_point: &str,
    edits: &[(&str, serde_json::Value)],
) -> crate::world::RecordedResponse {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "updating the Transit Point listen_path");

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let current = client
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before updating Transit Point listen_path: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before updating Transit Point listen_path should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    let points = payload
        .get_mut("transit")
        .and_then(|transit| transit.get_mut("points"))
        .and_then(|points| points.as_array_mut())
        .unwrap_or_else(|| panic!("surface '{}' must include transit.points before updating listen_path", surface_id));
    let point = points
        .iter_mut()
        .find(|point| {
            point
                .get("alias")
                .and_then(|value| value.as_str())
                == Some(transit_point)
                || point
                    .get("name")
                    .and_then(|value| value.as_str())
                    == Some(transit_point)
        })
        .unwrap_or_else(|| {
            panic!("surface '{}' has no Transit Point named or aliased '{}'", surface_id, transit_point)
        });
    for (field, value) in edits {
        point[*field] = value.clone();
    }

    client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("update Transit Point listen_path through admin API: {error}"))
}

#[when(expr = "the operator sets Transit Point {string} listen_path to {string}")]
async fn operator_sets_transit_point_listen_path(
    world: &mut SurfaceWorld,
    transit_point: String,
    new_path: String,
) {
    let response =
        send_transit_point_edit(world, &transit_point, &[("listen_path", serde_json::json!(new_path))]).await;
    record_admin_response(world, response);
}

#[when(
    expr = "the operator sets Transit Point {string} to take a fixed identity from a transit token it does not require"
)]
async fn operator_sets_transit_token_identity_without_transit_token(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    let response = send_transit_point_edit(
        world,
        &transit_point,
        &[
            (
                "managed_identity",
                serde_json::json!({ "type": "from_transit_token", "fields": { "name": "Agent MCP Client" } }),
            ),
            ("require_transit_token", serde_json::json!(false)),
            ("allow_unauthenticated_callers", serde_json::json!(true)),
        ],
    )
    .await;
    record_admin_response(world, response);
}

#[when(expr = "the operator sets the protocol of Transit Point {string} to {string}")]
async fn operator_sets_transit_point_protocol(
    world: &mut SurfaceWorld,
    transit_point: String,
    protocol: String,
) {
    let response = send_transit_point_edit(world, &transit_point, &[("protocol", serde_json::json!(protocol))]).await;
    record_admin_response(world, response);
}

/// The surface saved with a new variant `variant` whose copy of
/// `transit_point` sets `listen_path`, whatever the appliance answered.
#[when(expr = "the operator adds variant {string} in which Transit Point {string} has listen_path {string}")]
async fn operator_adds_variant_with_transit_point_listen_path(
    world: &mut SurfaceWorld,
    variant: String,
    transit_point: String,
    listen_path: String,
) {
    let response = send_variant_with_transit_point_listen_path(world, &variant, &transit_point, &listen_path).await;
    record_admin_response(world, response);
}

/// [`operator_adds_variant_with_transit_point_listen_path`] as a precondition:
/// the save must succeed.
#[given(expr = "the operator has added variant {string} in which Transit Point {string} has listen_path {string}")]
async fn operator_has_added_variant_with_transit_point_listen_path(
    world: &mut SurfaceWorld,
    variant: String,
    transit_point: String,
    listen_path: String,
) {
    let response = send_variant_with_transit_point_listen_path(world, &variant, &transit_point, &listen_path).await;
    assert_eq!(response.status, 200, "add variant {variant}: {response:?}");
}

/// The surface saved with a new variant `variant` whose copy of
/// `transit_point` sets `listen_path`, whatever the appliance answered.
async fn send_variant_with_transit_point_listen_path(
    world: &mut SurfaceWorld,
    variant: &str,
    transit_point: &str,
    listen_path: &str,
) -> crate::world::RecordedResponse {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "adding a variant with a Transit Point listen_path");
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let current = client
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before adding a variant: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before adding a variant should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    let mut point = payload["transit"]["points"]
        .as_array()
        .and_then(|points| {
            points
                .iter()
                .find(|point| point["alias"] == transit_point)
        })
        .cloned()
        .unwrap_or_else(|| panic!("surface '{}' has no Transit Point aliased '{}'", surface_id, transit_point));
    point["listen_path"] = serde_json::json!(listen_path);
    payload["variants"] = serde_json::json!([{
        "id": format!("variant-{variant}"),
        "alias": variant,
        "name": variant,
        "enabled": true,
        "overrides": { "transit": { "points": [point] } }
    }]);

    client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("add a variant through admin API: {error}"))
}

#[when(expr = "the operator saves Transit Point {string} with no way to authenticate its callers")]
async fn operator_saves_a_transit_point_that_authenticates_no_caller(
    world: &mut SurfaceWorld,
    transit_point: String,
) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "saving a Transit Point that authenticates no caller");
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let current = client
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before saving the Transit Point: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before saving the Transit Point should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    let point = payload["transit"]["points"]
        .as_array_mut()
        .and_then(|points| {
            points
                .iter_mut()
                .find(|point| point["alias"] == transit_point.as_str())
        })
        .unwrap_or_else(|| panic!("surface '{surface_id}' has no Transit Point '{transit_point}'"));
    point["require_transit_token"] = serde_json::json!(false);
    point["allow_unauthenticated_callers"] = serde_json::json!(false);
    let response = client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("save the Transit Point through admin API: {error}"));

    record_admin_response(world, response);
}

#[when(expr = "the operator sets the surface's transit token lifetime to {int} seconds")]
async fn operator_sets_the_transit_token_lifetime(
    world: &mut SurfaceWorld,
    lifetime_secs: u64,
) {
    set_transit_token_lifetime(world, lifetime_secs).await;
}

/// Save `lifetime_secs` as the surface's transit token lifetime through the
/// admin API, and record its answer.
pub(crate) async fn set_transit_token_lifetime(
    world: &mut SurfaceWorld,
    lifetime_secs: u64,
) {
    set_surface_transit_field(world, "transit_token_lifetime_secs", serde_json::json!(lifetime_secs)).await;
}

#[when(expr = "the operator sets the surface's transit token mode to {string}")]
async fn operator_sets_the_transit_token_mode(
    world: &mut SurfaceWorld,
    mode: String,
) {
    set_surface_transit_field(world, "transit_token_mode", serde_json::json!(mode)).await;
}

/// Save the surface with `transit.<field>` set to `value` through the admin
/// API, and record its answer.
async fn set_surface_transit_field(
    world: &mut SurfaceWorld,
    field: &str,
    value: serde_json::Value,
) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "setting a transit setting");
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let current = client
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before setting transit.{field}: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before setting transit.{field} should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    payload["transit"][field] = value;
    let response = client
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("set transit.{field} through admin API: {error}"));

    record_admin_response(world, response);
}

#[when(
    expr = "the operator asks Transit Point {string} for grants of credential provider {string} by external consent"
)]
async fn operator_asks_a_transit_point_for_external_consent(
    world: &mut SurfaceWorld,
    alias: String,
    provider: String,
) {
    let (surface_id, payload) = surface_asking_for_external_consent(world, &alias, &provider).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .update_surface_recorded(&surface_id, &payload)
        .await
        .unwrap_or_else(|error| panic!("ask a Transit Point for external consent through admin API: {error}"));

    record_admin_response(world, response);
}

#[when(
    expr = "the operator creates a copy of the surface whose Transit Point {string} asks credential provider {string} for grants by external consent"
)]
async fn operator_creates_a_surface_asking_for_external_consent(
    world: &mut SurfaceWorld,
    alias: String,
    provider: String,
) {
    let (surface_id, mut payload) = surface_asking_for_external_consent(world, &alias, &provider).await;
    payload["surface_id"] = serde_json::json!(format!("{surface_id}-external-consent"));
    payload["name"] = serde_json::json!("external consent copy");
    let route = payload["access_point"]["route"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    payload["access_point"]["route"] = serde_json::json!(format!("{route}/external-consent"));
    for point in payload["transit"]["points"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        if let Some(listen_path) = point["listen_path"]
            .as_str()
            .map(str::to_string)
        {
            point["listen_path"] = serde_json::json!(format!("{listen_path}-external-consent"));
        }
    }
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .create_surface_recorded(&payload)
        .await
        .unwrap_or_else(|error| panic!("create a surface asking for external consent through admin API: {error}"));

    world.admin_response = Some(response);
}

/// The tracked surface, as the admin API returns it, with no surface-level
/// `outbound_credentials` and Transit Point `alias` binding `provider` by
/// external consent for its owner.
async fn surface_asking_for_external_consent(
    world: &mut SurfaceWorld,
    alias: &str,
    provider: &str,
) -> (String, serde_json::Value) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "asking a Transit Point for external consent");
    let current = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .get_surface_recorded(&surface_id)
        .await
        .unwrap_or_else(|error| panic!("fetch surface before asking for external consent: {error}"));
    assert_eq!(
        current.status, 200,
        "fetch surface before asking for external consent should succeed, got status {} body {}",
        current.status, current.body
    );

    let mut payload = current.body;
    payload["outbound_credentials"] = serde_json::json!([]);
    let point = payload["transit"]["points"]
        .as_array_mut()
        .and_then(|points| {
            points
                .iter_mut()
                .find(|point| point["alias"] == alias)
        })
        .unwrap_or_else(|| panic!("Transit Point {alias} must exist"));
    point["transit_credentials"] = serde_json::json!({
        "credential_provider_id": provider,
        "consent_mode": "external",
        "subject": "owner"
    });
    (surface_id, payload)
}

pub(crate) async fn delete_surface(world: &mut SurfaceWorld) {
    ensure_admin_session(world).await;
    let surface_id = get_tracked_surface_id(world, "deleting the surface");

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let response = client
        .delete_surface_recorded(&surface_id)
        .await
        .expect("delete surface through admin API");

    record_admin_response(world, response);
}

pub(crate) async fn read_surface_through_admin_api(world: &mut SurfaceWorld) {
    fetch_created_surface(world, "reading the surface through the admin API").await;
}

#[when(expr = "the operator creates a valid surface for route {string}")]
async fn valid_surface_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
) {
    create_valid_surface_for_route(world, &route).await;
}

#[when(expr = "the operator moves the surface to route {string}")]
async fn surface_moved_to_route(
    world: &mut SurfaceWorld,
    route: String,
) {
    let mut payload = get_current_admin_surface_body(world, "moving the surface");
    payload["access_point"]["route"] = serde_json::json!(route);

    update_created_surface(world, payload, "moving the surface").await;
}

pub(crate) async fn mark_surface_public(world: &mut SurfaceWorld) {
    let mut payload = get_current_admin_surface_body(world, "marking the surface public");
    payload["access_point"]["public"] = serde_json::json!(true);

    update_created_surface(world, payload, "marking the surface public").await;
}

/// Save the scenario's source authentication on the created surface.
pub(crate) async fn add_source_authentication(world: &mut SurfaceWorld) {
    let mut payload = get_current_admin_surface_body(world, "adding source authentication");
    let auth = world
        .surface_config
        .source_auth
        .as_ref()
        .expect("the scenario's source authentication must be configured");
    payload["access_point"]["caller_authentication"] =
        serde_json::json!({ "methods": [config::source_auth::caller_authentication_method_json(auth)] });

    update_created_surface(world, payload, "adding source authentication").await;
}

pub(crate) async fn remove_source_authentication(world: &mut SurfaceWorld) {
    let mut payload = get_current_admin_surface_body(world, "removing source authentication");
    payload["access_point"]
        .as_object_mut()
        .expect("surface body must have an access_point object")
        .remove("caller_authentication");

    update_created_surface(world, payload, "removing source authentication").await;
}

pub(crate) async fn add_complete_variant_without_source_authentication(
    world: &mut SurfaceWorld,
    alias: &str,
) {
    let mut payload = get_current_admin_surface_body(world, "adding a variant");
    let target_endpoint = payload["target"]["endpoint"].clone();
    payload["variants"] = serde_json::json!([{
        "id": format!("variant-{alias}"),
        "alias": alias,
        "name": alias,
        "enabled": true,
        "overrides": {
            "complete": true,
            "access_point": {},
            "target": { "endpoint": target_endpoint }
        }
    }]);

    update_created_surface(world, payload, "adding a variant").await;
}

#[when(expr = "the operator attempts to create an A2A surface for route {string} that accepts no A2A versions")]
async fn surface_without_a2a_versions_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
) {
    configure_unseeded_route(world, &route);
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["access_point"]["a2a"] = serde_json::json!({ "accepted_versions": [] });
    create_surface(world, payload).await;
}

#[when(expr = "the operator attempts to create an MCP surface for route {string} that carries A2A settings")]
async fn mcp_surface_with_a2a_settings_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
) {
    configure_unseeded_route(world, &route);
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["access_point"]["protocol"] = serde_json::json!("mcp");
    payload["access_point"]["a2a"] = serde_json::json!({ "accepted_versions": ["1.0"] });
    create_surface(world, payload).await;
}

#[when(expr = "the operator attempts to create a surface for route {string} that allows browser origins {string}")]
async fn surface_with_browser_origins_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
    origins: String,
) {
    configure_unseeded_route(world, &route);
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["browser_origins"] = serde_json::json!(
        origins
            .split(", ")
            .collect::<Vec<_>>()
    );
    create_surface(world, payload).await;
}

#[when(expr = "the operator attempts to create a surface for route {string} that allows {int} browser origins")]
async fn surface_with_many_browser_origins_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
    count: usize,
) {
    configure_unseeded_route(world, &route);
    let mut payload = build_primary_target_surface_payload(world, &route).await;
    payload["browser_origins"] = serde_json::json!(
        (0..count)
            .map(|index| format!("https://page{index}.example.com"))
            .collect::<Vec<_>>()
    );
    create_surface(world, payload).await;
}

#[when(expr = "a web page at origin {string} sends a preflight for a POST to the surface")]
async fn web_page_sends_preflight_to_surface(
    world: &mut SurfaceWorld,
    origin: String,
) {
    let path = format!("{}/foo", world.surface_config.route);
    send_preflight_for_post(world, &origin, &path).await;
}

#[when(expr = "a web page at origin {string} sends a preflight for a POST to path {string}")]
async fn web_page_sends_preflight_to_path(
    world: &mut SurfaceWorld,
    origin: String,
    path: String,
) {
    send_preflight_for_post(world, &origin, &path).await;
}

async fn send_preflight_for_post(
    world: &mut SurfaceWorld,
    origin: &str,
    path: &str,
) {
    ensure_gateway_running(world).await;
    let url = format!(
        "http://127.0.0.1:{}{path}",
        world
            .infra
            .as_ref()
            .unwrap()
            .gateway_port
    );
    let response = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, &url)
        .header("origin", origin)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .send()
        .await
        .expect("send preflight to gateway");
    world.caller_response = Some(RecordedResponse {
        status: response.status().as_u16(),
        headers: collect_headers(response.headers()),
        body: serde_json::Value::Null,
    });
}

#[when(expr = "the operator attempts to create the surface for route {string}")]
async fn operator_tries_to_create_the_surface(
    world: &mut SurfaceWorld,
    route: String,
) {
    let payload = build_new_surface_payload(world, &route, false).await;
    create_surface(world, payload).await;
}

#[when(expr = "the operator attempts to create a surface for route {string} with invalid configuration")]
async fn invalid_surface_create_request_submitted(
    world: &mut SurfaceWorld,
    route: String,
) {
    attempt_invalid_surface_create_for_route(world, &route).await;
}

#[when("the operator reads the delegation audit trail")]
async fn operator_reads_delegation_audit_trail(world: &mut SurfaceWorld) {
    read_delegation_audit_trail(world).await;
}

#[when(expr = "operator {string} reads the VP Audit Log")]
async fn operator_reads_vp_audit_log(
    world: &mut SurfaceWorld,
    operator: String,
) {
    read_audit_log_as_operator(world, &operator, "/v1/audit?limit=100").await;
}

#[when(expr = "administrator {string} reads the VP Audit Log")]
async fn administrator_reads_vp_audit_log(
    world: &mut SurfaceWorld,
    operator: String,
) {
    read_audit_log_as_operator(world, &operator, "/v1/audit?limit=100").await;
}

#[when(expr = "operator {string} reads the Credential Delegation Audit Log")]
async fn operator_reads_credential_delegation_audit_log(
    world: &mut SurfaceWorld,
    operator: String,
) {
    read_audit_log_as_operator(world, &operator, "/v1/delegation-audit?page_size=100").await;
}

#[when(expr = "administrator {string} reads the Credential Delegation Audit Log")]
async fn administrator_reads_credential_delegation_audit_log(
    world: &mut SurfaceWorld,
    operator: String,
) {
    read_audit_log_as_operator(world, &operator, "/v1/delegation-audit?page_size=100").await;
}

#[when(expr = "operator {string} asks for their permissions")]
async fn operator_asks_for_permissions(
    world: &mut SurfaceWorld,
    operator: String,
) {
    read_audit_log_as_operator(world, &operator, "/v1/permissions").await;
}

async fn read_audit_log_as_operator(
    world: &mut SurfaceWorld,
    operator: &str,
    path: &str,
) {
    let client = world
        .operator_clients
        .get(operator)
        .unwrap_or_else(|| panic!("operator '{operator}' must have an authenticated role before reading {path}"))
        .clone();
    let response = client
        .send_recorded_json::<serde_json::Value>(reqwest::Method::GET, path, None)
        .await
        .expect("audit or permissions read should return an HTTP response");

    record_admin_response(world, response);
}

/// The delegated credentials an administrator sees in the delegation vault.
pub(crate) async fn list_delegation_vault(world: &mut SurfaceWorld) -> Vec<serde_json::Value> {
    ensure_admin_session(world).await;
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json::<serde_json::Value>(reqwest::Method::GET, "/v1/delegation-vault", None)
        .await
        .expect("list the delegation vault through the admin API");
    assert_eq!(response.status, 200, "listing the delegation vault: {}", response.body);
    response
        .body
        .as_array()
        .cloned()
        .unwrap_or_else(|| panic!("the delegation vault is listed as an array, got {}", response.body))
}

#[when(expr = "the operator asks what a consent time limit of {int} seconds on OAuth provider {string} would end")]
async fn operator_asks_what_a_consent_time_limit_would_end(
    world: &mut SurfaceWorld,
    seconds: u64,
    provider: String,
) {
    ensure_admin_session(world).await;
    let id = world
        .surface_config
        .provider_record_id(&provider);
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json::<serde_json::Value>(
            reqwest::Method::GET,
            &format!("/v1/credential-providers/{id}/consent-impact?max_consent_age_secs={seconds}"),
            None,
        )
        .await
        .expect("ask the admin API what a consent time limit would end");
    record_admin_response(world, response);
}

/// Sets the consent time limit of the surface's one binding to `seconds`, as
/// an operator does through the admin API, and returns the answer.
pub(crate) async fn limit_the_surfaces_binding(
    world: &mut SurfaceWorld,
    seconds: u64,
) -> crate::world::RecordedResponse {
    use crate::bdd_support::config::single_surface_fixture::SEEDED_SURFACE_ID;
    ensure_admin_session(world).await;
    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let stored = client
        .get_surface_recorded(SEEDED_SURFACE_ID)
        .await
        .expect("read the surface through the admin API");
    assert_eq!(stored.status, 200, "reading the surface: {}", stored.body);
    let mut surface = stored.body;
    let bindings = surface["outbound_credentials"]
        .as_array_mut()
        .unwrap_or_else(|| panic!("the surface has no outbound_credentials"));
    assert_eq!(bindings.len(), 1, "the surface has one binding to limit: {bindings:?}");
    bindings[0]["max_consent_age_secs"] = serde_json::json!(seconds);
    client
        .update_surface_recorded(SEEDED_SURFACE_ID, &surface)
        .await
        .expect("save the surface through the admin API")
}

#[when(expr = "the operator limits a consent used through the surface's binding to {int} seconds")]
async fn operator_limits_the_surfaces_binding(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    let saved = limit_the_surfaces_binding(world, seconds).await;
    world.admin_response = Some(saved);
}

/// Limits the consent of the one delegated credential the vault holds to
/// `seconds` after it was given, as an operator does through the admin API,
/// and records the answer.
pub(crate) async fn limit_the_callers_consent(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    let held = list_delegation_vault(world).await;
    assert_eq!(held.len(), 1, "expected one delegated credential to limit, got {held:?}");
    let id = held[0]["id"]
        .as_str()
        .expect("a listed delegated credential has an id");
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(
            reqwest::Method::PUT,
            &format!("/v1/delegation-vault/{id}/consent-limit"),
            Some(&serde_json::json!({ "max_consent_age_secs": seconds })),
        )
        .await
        .expect("limit a consent through the admin API");
    record_admin_response(world, response);
}

#[when(expr = "the operator limits the caller's consent to {int} seconds")]
async fn operator_limits_the_callers_consent(
    world: &mut SurfaceWorld,
    seconds: u64,
) {
    limit_the_callers_consent(world, seconds).await;
}

/// Sets the consent time limit of credential provider `provider` to `seconds`,
/// as an operator does through the admin API.
pub(crate) async fn change_provider_consent_limit(
    world: &mut SurfaceWorld,
    provider: &str,
    seconds: u64,
) {
    ensure_admin_session(world).await;
    let id = world
        .surface_config
        .provider_record_id(provider);
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json(
            reqwest::Method::PUT,
            &format!("/v1/credential-providers/{id}"),
            Some(&serde_json::json!({ "max_consent_age_secs": seconds })),
        )
        .await
        .expect("change the provider's consent time limit through the admin API");
    assert_eq!(response.status, 200, "limiting consents to OAuth provider '{provider}': {}", response.body);
    assert_eq!(response.body["max_consent_age_secs"], serde_json::json!(seconds), "{}", response.body);
}

#[when(expr = "the operator changes the consent time limit of OAuth provider {string} to {int} seconds")]
async fn operator_changes_the_providers_consent_limit(
    world: &mut SurfaceWorld,
    provider: String,
    seconds: u64,
) {
    change_provider_consent_limit(world, &provider, seconds).await;
}

/// Asks the admin API to deactivate the credential provider the surface
/// binds, whatever its type, and keeps the answer.
#[when("the operator deactivates the credential provider the surface binds")]
async fn operator_deactivates_the_surfaces_credential_provider(world: &mut SurfaceWorld) {
    ensure_admin_session(world).await;
    let id = world
        .surface_config
        .credential_delegation
        .as_ref()
        .expect("the surface binds a credential provider")
        .record_id()
        .to_string();
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json::<serde_json::Value>(
            reqwest::Method::POST,
            &format!("/v1/credential-providers/{id}/deactivate"),
            None,
        )
        .await
        .expect("ask the admin API to deactivate the provider");
    record_admin_response(world, response);
}

/// Deactivates credential provider `provider`, or activates it again, as an
/// operator does through the admin API.
pub(crate) async fn set_oauth_provider_active(
    world: &mut SurfaceWorld,
    provider: &str,
    active: bool,
) {
    ensure_admin_session(world).await;
    let id = world
        .surface_config
        .provider_record_id(provider);
    let action = if active {
        "activate"
    } else {
        "deactivate"
    };
    let response = world
        .admin_client
        .as_ref()
        .expect("admin client must exist")
        .send_recorded_json::<serde_json::Value>(
            reqwest::Method::POST,
            &format!("/v1/credential-providers/{id}/{action}"),
            None,
        )
        .await
        .expect("change the provider's activation through the admin API");
    assert_eq!(response.status, 200, "{action} OAuth provider '{provider}': {}", response.body);
    assert_eq!(
        response
            .body
            .get("deactivated_at")
            .is_some(),
        !active,
        "{}",
        response.body
    );
}

pub(crate) async fn read_delegation_audit_trail(world: &mut SurfaceWorld) {
    record_delegation_audit_trail(world).await;
    let response = world
        .delegation_audit_trail
        .clone()
        .expect("the delegation audit trail was just recorded");
    record_admin_response(world, response);
}

/// Records the delegation audit trail alongside the caller's observations.
/// Audit events may be written after the gateway answers, and earlier steps
/// may already have written some, so the read is retried briefly until the
/// trail has events and two reads in a row agree on how many.
async fn record_delegation_audit_trail(world: &mut SurfaceWorld) {
    ensure_admin_session(world).await;

    let client = world
        .admin_client
        .as_ref()
        .expect("admin client must exist");
    let event_count = |response: &RecordedResponse| {
        response
            .body
            .get("events")
            .and_then(|events| events.as_array())
            .map_or(0, Vec::len)
    };
    let mut response = client
        .send_recorded_json::<serde_json::Value>(reqwest::Method::GET, "/v1/delegation-audit?page_size=100", None)
        .await
        .expect("read delegation audit trail through admin API");

    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let next = client
            .send_recorded_json::<serde_json::Value>(reqwest::Method::GET, "/v1/delegation-audit?page_size=100", None)
            .await
            .expect("read delegation audit trail through admin API");
        let settled = event_count(&next) > 0 && event_count(&next) == event_count(&response);
        response = next;
        if settled {
            break;
        }
    }

    world.delegation_audit_trail = Some(response);
}

#[when("the operator reads the surface through the admin API")]
async fn operator_reads_surface_through_admin_api(world: &mut SurfaceWorld) {
    read_surface_through_admin_api(world).await;
}

#[when(expr = "the caller sends a request to the surface path {string}")]
async fn request_sent_to_surface_path(
    world: &mut SurfaceWorld,
    path: String,
) {
    send_request_to_path_and_record(world, &path, vec![]).await;
}

#[when("the caller fetches the gateway DID document")]
async fn gateway_did_document_fetched(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;

    let infra = world
        .infra
        .as_ref()
        .expect("scenario infra must exist");
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{}/.well-known/did.json", infra.gateway_port))
        .send()
        .await
        .expect("fetch gateway DID document");

    world.sent_body = None;
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let body = response
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

#[when("the caller sends a request to the surface")]
async fn request_sent_to_surface(world: &mut SurfaceWorld) {
    send_request_and_record(world, vec![]).await;
}

#[when("the caller sends a streaming message to the surface")]
async fn caller_sends_streaming_message(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let url = format!(
        "http://127.0.0.1:{}{}/foo",
        world
            .infra
            .as_ref()
            .unwrap()
            .gateway_port,
        world.surface_config.route
    );
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "bdd-stream",
        "method": "SendStreamingMessage",
        "params": { "message": { "messageId": "bdd-message", "role": "ROLE_USER", "parts": [{ "text": "hello" }] } }
    });
    world.sent_body = Some(body.clone());
    let response = reqwest::Client::new()
        .post(&url)
        .header("accept", "text/event-stream")
        .header("A2A-Version", "1.0")
        .json(&body)
        .send()
        .await
        .expect("send a streaming message to the gateway");
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let raw = tokio::time::timeout(std::time::Duration::from_secs(30), response.text())
        .await
        .expect("the event stream ends");
    world.a2a_stream_ended = raw.is_ok();
    let raw = raw.unwrap_or_default();
    // A refusal the gateway answers instead of a stream is one JSON body.
    let refusal = (!headers
        .get("content-type")
        .is_some_and(|value| value.starts_with("text/event-stream")))
    .then(|| serde_json::from_str::<serde_json::Value>(&raw).ok())
    .flatten();
    world.a2a_stream_events = raw
        .split("\n\n")
        .map(crate::bdd_support::sse_client::parse_sse_frame)
        .filter(|(_, data)| !data.is_empty())
        .map(|(_, data)| serde_json::from_str(&data).expect("every stream event is JSON"))
        .collect();
    world.caller_response = Some(RecordedResponse {
        status,
        headers,
        body: refusal.unwrap_or_else(|| {
            world
                .a2a_stream_events
                .first()
                .cloned()
                .unwrap_or_default()
        }),
    });
    record_mock_observation(world).await;
}

#[when("the caller sends a request to the surface without a token")]
async fn request_without_token(world: &mut SurfaceWorld) {
    send_request_and_record(world, vec![]).await;
}

pub(crate) fn get_jwt_source_auth_issuer(world: &SurfaceWorld) -> String {
    world
        .surface_config
        .source_auth
        .as_ref()
        .and_then(|auth| match auth {
            SurfaceSourceAuthConfig::JwtBearer(JwtSourceAuthConfig { issuer, .. }) => Some(issuer.clone()),
            _ => None,
        })
        .expect("jwt source_auth must be configured")
}

/// The audience a caller's token names: the resource of the surface's route
/// when it publishes protected resource metadata, so a test token fails only
/// for the flaw it was made with, and none otherwise.
/// When neither exists, uses the configured JWT Bearer audiences.
fn caller_token_audience(world: &SurfaceWorld) -> serde_json::Value {
    match world
        .surface_config
        .protected_resource
    {
        Some(_) => serde_json::json!(format!(
            "{}{}",
            crate::bdd_support::config::single_surface_fixture::PROTECTED_RESOURCE_PUBLIC_ORIGIN,
            world.surface_config.route
        )),
        None => {
            // Check if JWT Bearer configured with audiences
            if let Some(SurfaceSourceAuthConfig::JwtBearer(JwtSourceAuthConfig { audiences, .. })) = &world
                .surface_config
                .source_auth
                && !audiences.is_empty()
            {
                return serde_json::json!(audiences);
            }
            serde_json::json!([])
        }
    }
}

fn create_expired_jwt_for_issuer(
    issuer: String,
    audience: serde_json::Value,
) -> String {
    let now = jwt::now_secs();
    let claims = serde_json::json!({
        "iss": issuer,
        "sub": "test-user",
        "aud": audience,
        "iat": now - 7200,
        "exp": now - 3600
    });
    jwt::sign_jwt(claims)
}

fn create_valid_jwt_for_issuer(issuer: String) -> String {
    create_valid_jwt_for_subject(issuer, "test-user", serde_json::json!({}))
}

fn create_valid_jwt_for_subject(
    issuer: String,
    subject: &str,
    extra_claims: serde_json::Value,
) -> String {
    let now = jwt::now_secs();
    let mut claims = serde_json::json!({
        "iss": issuer,
        "sub": subject,
        "aud": [],
        "iat": now,
        "exp": now + 3600
    });
    if let Some(extra) = extra_claims.as_object()
        && let Some(target) = claims.as_object_mut()
    {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    jwt::sign_jwt(claims)
}

pub(crate) fn create_valid_jwt_for_subject_with_world_claims(
    world: &SurfaceWorld,
    subject: &str,
    extra_claims: serde_json::Value,
) -> String {
    let mut merged = world
        .caller_claims
        .get(subject)
        .cloned()
        .unwrap_or_default();
    if let Some(extra) = extra_claims.as_object() {
        for (key, value) in extra {
            merged.insert(key.clone(), value.clone());
        }
    }
    create_valid_jwt_for_subject(get_jwt_source_auth_issuer(world), subject, serde_json::Value::Object(merged))
}

fn create_valid_jwt_for_issuer_with_audience(
    issuer: String,
    audience: serde_json::Value,
) -> String {
    let now = jwt::now_secs();
    let claims = serde_json::json!({
        "iss": issuer,
        "sub": "test-user",
        "aud": audience,
        "iat": now,
        "exp": now + 3600
    });
    jwt::sign_jwt(claims)
}

fn create_tampered_jwt_for_issuer(issuer: String) -> String {
    let mut token = create_valid_jwt_for_issuer(issuer);
    let replacement = if token.ends_with('A') {
        'B'
    } else {
        'A'
    };
    token.pop();
    token.push(replacement);
    token
}

async fn send_request_with_bearer_token(
    world: &mut SurfaceWorld,
    token: String,
) {
    send_request_and_record(world, vec![("authorization".to_string(), format!("Bearer {}", token))]).await;
}

#[when("the caller sends a request to the surface with an expired token")]
async fn request_with_expired_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_expired_jwt_for_issuer(get_jwt_source_auth_issuer(world), caller_token_audience(world));
    send_request_with_bearer_token(world, token).await;
}

#[when("the caller sends a request to the surface with a valid token and a valid API key")]
async fn request_with_valid_token_and_valid_api_key(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_issuer(get_jwt_source_auth_issuer(world));
    let api_key = build_valid_api_key_source_auth_header(world);
    send_request_and_record(world, vec![("authorization".to_string(), format!("Bearer {token}")), api_key]).await;
}

#[when("the caller sends a request to the surface with a malformed token")]
async fn request_with_malformed_token(world: &mut SurfaceWorld) {
    send_request_with_bearer_token(world, "not-a-jwt".to_string()).await;
}

#[when("the caller sends a request to the surface with a tampered token")]
async fn request_with_tampered_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_tampered_jwt_for_issuer(get_jwt_source_auth_issuer(world));
    send_request_with_bearer_token(world, token).await;
}

#[given("the caller has sent a request to the surface with a valid token")]
#[when("the caller sends a request to the surface with a valid token")]
async fn request_with_valid_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = valid_caller_token(world);
    send_request_with_bearer_token(world, token).await;
}

/// A JWT the surface's JWT Bearer source authentication accepts.
pub(crate) fn valid_caller_token(world: &SurfaceWorld) -> String {
    create_valid_jwt_for_issuer_with_audience(get_jwt_source_auth_issuer(world), caller_token_audience(world))
}

#[when(expr = "the caller sends a request to the surface with a valid token and header {string} set to {string}")]
async fn request_with_valid_token_and_header(
    world: &mut SurfaceWorld,
    name: String,
    value: String,
) {
    ensure_gateway_running(world).await;
    let issuer = get_jwt_source_auth_issuer(world);
    let audience = caller_token_audience(world);
    let token = create_valid_jwt_for_issuer_with_audience(issuer, audience);
    send_request_and_record(world, vec![("authorization".to_string(), format!("Bearer {token}")), (name, value)]).await;
}

#[when(expr = "the caller sends a request to the surface with a valid API key and header {string} set to {string}")]
async fn request_with_valid_api_key_and_header(
    world: &mut SurfaceWorld,
    name: String,
    value: String,
) {
    let api_key = build_valid_api_key_source_auth_header(world);
    send_request_and_record(world, vec![api_key, (name, value)]).await;
}

#[when(expr = "the caller sends a request to the surface with a token for audience {string}")]
async fn request_with_token_for_audience(
    world: &mut SurfaceWorld,
    audience: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject(
        get_jwt_source_auth_issuer(world),
        "test-user",
        serde_json::json!({ "aud": audience }),
    );
    send_request_with_bearer_token(world, token).await;
}

#[when(expr = "the caller sends a request to the surface with a token issued to client {string}")]
async fn request_with_token_issued_to_client(
    world: &mut SurfaceWorld,
    client: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject(
        get_jwt_source_auth_issuer(world),
        "test-user",
        serde_json::json!({ "client_id": client }),
    );
    send_request_with_bearer_token(world, token).await;
}

#[when(expr = "the caller sends a request to the surface with the token issued to agent {string}")]
async fn request_with_token_issued_to_agent(
    world: &mut SurfaceWorld,
    agent: String,
) {
    let token = world
        .sts_issued_tokens
        .get(&agent)
        .cloned()
        .unwrap_or_else(|| panic!("agent '{agent}' must have been issued a token"));
    send_request_with_bearer_token(world, token).await;
}

const AGENT_IDENTITY_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity/v1";
const AGENT_IDENTITY_CREDENTIAL_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-credential/v1";

#[when("the caller sends a request to the surface without an API key")]
async fn request_without_api_key(world: &mut SurfaceWorld) {
    send_request_and_record(world, vec![]).await;
}

/// The API key method among the surface's source authentication methods:
/// its header and the key the fixture stores as valid.
fn api_key_source_auth(world: &SurfaceWorld) -> (String, String) {
    world
        .surface_config
        .source_auth
        .iter()
        .chain(
            &world
                .surface_config
                .additional_source_auth,
        )
        .find_map(|auth| match auth {
            SurfaceSourceAuthConfig::ApiKey(config) => Some((config.header_name.clone(), config.valid_key.clone())),
            SurfaceSourceAuthConfig::ApiKeyProvider(config) => {
                Some((config.header_name.clone(), config.valid_key.clone()))
            }
            SurfaceSourceAuthConfig::JwtBearer(_) | SurfaceSourceAuthConfig::DidAuth(_) => None,
        })
        .expect("api key source_auth must be configured")
}

fn build_api_key_source_auth_header(
    world: &SurfaceWorld,
    key_value: String,
) -> (String, String) {
    (api_key_source_auth(world).0, key_value)
}

pub(crate) fn build_valid_api_key_source_auth_header(world: &SurfaceWorld) -> (String, String) {
    api_key_source_auth(world)
}

pub(crate) fn build_valid_token_source_auth_header(world: &SurfaceWorld) -> (String, String) {
    let token =
        create_valid_jwt_for_issuer_with_audience(get_jwt_source_auth_issuer(world), caller_token_audience(world));
    ("Authorization".to_string(), format!("Bearer {token}"))
}

#[when("the caller sends a request to the surface with an invalid API key")]
async fn request_with_invalid_api_key(world: &mut SurfaceWorld) {
    let header = build_api_key_source_auth_header(world, "bdd-invalid-api-key".to_string());
    send_request_and_record(world, vec![header]).await;
}

#[given("the caller has sent a request to the surface with a valid API key")]
async fn caller_has_sent_request_with_valid_api_key(world: &mut SurfaceWorld) {
    request_with_valid_api_key(world).await;
}

#[when("the caller sends a request to the surface with a valid API key")]
async fn request_with_valid_api_key(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    send_request_and_record(world, vec![header]).await;
}

#[when(expr = "the caller sends a request to the surface with a valid API key in the {string} scheme")]
async fn request_with_valid_api_key_in_scheme(
    world: &mut SurfaceWorld,
    scheme: String,
) {
    let (header, key) = build_valid_api_key_source_auth_header(world);
    send_request_and_record(world, vec![(header, format!("{scheme} {key}"))]).await;
}

const AGENT_IDENTITY_BINDING_URI: &str = "https://fabric.affinidi.io/extensions/agent-identity-binding/v1";
const TRUST_REGISTRY_EXTENSION_URI: &str = "https://fabric.affinidi.io/extensions/trust-registry";

/// `body`, an A2A message, carrying the caller's own identity proofs (an
/// identity binding VP and an identity credential naming a DID it asserts) and
/// a trust-registry `agent_did` asserting the same DID.
fn with_caller_identity_proof(mut body: serde_json::Value) -> serde_json::Value {
    let message = body
        .pointer_mut("/params/message")
        .and_then(serde_json::Value::as_object_mut)
        .expect("an A2A message/send request");
    message.insert(
        "extensions".to_string(),
        serde_json::json!([AGENT_IDENTITY_URI, AGENT_IDENTITY_BINDING_URI, AGENT_IDENTITY_CREDENTIAL_URI]),
    );
    message.insert(
        "metadata".to_string(),
        serde_json::json!({
            AGENT_IDENTITY_URI: {"did": "did:web:asserted.example"},
            AGENT_IDENTITY_BINDING_URI: {"verifiablePresentation": "caller-made-presentation"},
            AGENT_IDENTITY_CREDENTIAL_URI: {"did": "did:web:asserted.example", "verifiablePresentation": "caller-made-presentation"},
            TRUST_REGISTRY_EXTENSION_URI: {"agent_did": "did:web:asserted.example"}
        }),
    );
    body
}

#[when(expr = "the caller sends a request to the surface with a valid API key and a trust-registry agent DID {string}")]
async fn request_with_valid_api_key_and_trust_registry_agent_did(
    world: &mut SurfaceWorld,
    agent_did: String,
) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = build_request_body(&world.surface_config.protocol);
    body["params"]["message"]["metadata"] =
        serde_json::json!({ TRUST_REGISTRY_EXTENSION_URI: { "agent_did": agent_did } });
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when("the caller asks the MCP surface for available tools with a valid API key and an identity proof of its own")]
async fn caller_asks_mcp_surface_with_valid_api_key_and_own_identity_proof(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    body["params"]["_meta"] = serde_json::json!({
        AGENT_IDENTITY_BINDING_URI: {"verifiablePresentation": "caller-made-presentation"},
        "agentIdentity": {"did": "did:web:asserted.example"},
        "didwebvhIdentity": "did:web:asserted.example"
    });
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(
    "the caller asks the MCP surface for available tools with a valid API key and an identity proof of its own under a differently cased key"
)]
async fn caller_asks_mcp_surface_with_valid_api_key_and_own_identity_proof_under_differently_cased_key(
    world: &mut SurfaceWorld
) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    body["params"]["_meta"] = serde_json::json!({
        AGENT_IDENTITY_BINDING_URI.replace("agent-identity-binding", "AGENT-IDENTITY-BINDING"):
            {"verifiablePresentation": "caller-made-presentation"}
    });
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when("the caller asks the MCP surface for available tools with a valid token and an identity credential of its own")]
async fn caller_asks_mcp_surface_with_valid_token_and_own_identity_credential(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let header = build_valid_token_source_auth_header(world);
    let mut body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    body["params"]["_meta"] = serde_json::json!({
        AGENT_IDENTITY_CREDENTIAL_URI: {"did": "did:web:asserted.example", "verifiablePresentation": "caller-made-presentation"}
    });
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when("the caller sends a request to the surface with a valid API key and an identity proof of its own")]
async fn request_with_valid_api_key_and_own_identity_proof(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    let body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(
    "the caller sends a request to the surface with a valid API key and an identity proof of its own beside a value nested too deeply to read"
)]
async fn request_with_valid_api_key_and_own_identity_proof_nested_too_deeply(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    let mut nested = serde_json::json!(1);
    for _ in 0..200 {
        nested = serde_json::json!([nested]);
    }
    body["params"]["message"]["metadata"]["nested"] = nested;
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(
    "the caller sends a request to the surface with a valid API key and an identity proof of its own beside a duplicate metadata member"
)]
async fn request_with_valid_api_key_and_own_identity_proof_beside_duplicate_metadata(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    let body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    let proofs = body["params"]["message"]["metadata"].to_string();
    let mut placeholder = body;
    placeholder["params"]["message"]["metadata"] = serde_json::json!("duplicated-below");
    let raw_body = placeholder
        .to_string()
        .replacen("\"metadata\":\"duplicated-below\"", &format!("\"metadata\":{proofs},\"metadata\":{{}}"), 1);
    assert!(raw_body.contains(&proofs), "the raw body must carry the proofs in its first metadata member");
    send_raw_string_request_with_headers_and_record(world, &raw_body, "application/json", vec![header]).await;
}

#[when(
    "the caller sends a request to the surface with a valid API key and an identity proof of its own under a differently cased metadata member"
)]
async fn request_with_valid_api_key_and_own_identity_proof_under_differently_cased_metadata(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    let message = body["params"]["message"]
        .as_object_mut()
        .expect("an A2A message");
    let proofs = message
        .remove("metadata")
        .expect("the message carries the proofs");
    message.insert("Metadata".to_string(), proofs);
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(
    expr = "the caller invokes MCP tool {string} using protocol version {string} with a valid API key and an identity proof of its own"
)]
async fn caller_invokes_mcp_tool_using_protocol_version_with_valid_api_key_and_own_identity_proof(
    world: &mut SurfaceWorld,
    tool_name: String,
    protocol_version: String,
) {
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let mut body = crate::bdd_support::json_rpc::build_modern_mcp_tool_call_body(
        serde_json::json!("bdd-modern-call"),
        &tool_name,
        &protocol_version,
    );
    body["params"]["_meta"][AGENT_IDENTITY_BINDING_URI] =
        serde_json::json!({"verifiablePresentation": "caller-made-presentation"});
    body["params"]["_meta"][TRUST_REGISTRY_EXTENSION_URI] =
        serde_json::json!({"agent_did": "did:web:asserted.example"});
    body["params"]["_meta"]["agentIdentity"] = serde_json::json!({"did": "did:web:asserted.example"});
    body["params"]["_meta"]["didwebvhIdentity"] = serde_json::json!("did:web:asserted.example");
    let mut headers = modern_mcp_request_headers(&protocol_version, "tools/call");
    headers.push(("Mcp-Name".to_string(), tool_name));
    headers.push(build_valid_api_key_source_auth_header(world));
    send_json_request_and_record(world, body, headers).await;
}

#[when(expr = "the caller invokes MCP tool {string} with a valid API key and an identity proof of its own")]
async fn caller_invokes_mcp_tool_with_valid_api_key_and_own_identity_proof(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let header = build_valid_api_key_source_auth_header(world);
    let mut body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    body["params"]["_meta"] = serde_json::json!({
        AGENT_IDENTITY_BINDING_URI: {"verifiablePresentation": "caller-made-presentation"},
        TRUST_REGISTRY_EXTENSION_URI: {"agent_did": "did:web:asserted.example"},
        "agentIdentity": {"did": "did:web:asserted.example"},
        "didwebvhIdentity": "did:web:asserted.example"
    });
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when("the caller sends a request to the surface with an invalid API key and an identity proof of its own")]
async fn request_with_invalid_api_key_and_own_identity_proof(world: &mut SurfaceWorld) {
    let header = build_api_key_source_auth_header(world, "bdd-invalid-api-key".to_string());
    let body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when("the caller sends a request to the surface with a valid token and an identity proof of its own")]
async fn request_with_valid_token_and_own_identity_proof(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let issuer = get_jwt_source_auth_issuer(world);
    let audience = caller_token_audience(world);
    let token = create_valid_jwt_for_issuer_with_audience(issuer, audience);
    let body = with_caller_identity_proof(build_request_body(&world.surface_config.protocol));
    send_json_request_and_record(world, body, vec![("authorization".to_string(), format!("Bearer {token}"))]).await;
}

#[when(expr = "the caller sends a request to the surface path {string} with a valid alternate variant API key")]
async fn request_to_path_with_alternate_variant_api_key(
    world: &mut SurfaceWorld,
    path: String,
) {
    let (header_name, valid_key) = match world
        .surface_config
        .alternate_variant_source_auth
        .as_ref()
    {
        Some(SurfaceSourceAuthConfig::ApiKey(cfg)) => (cfg.header_name.clone(), cfg.valid_key.clone()),
        _ => panic!("alternate variant must have an API Key source auth configured"),
    };
    send_request_to_path_and_record(world, &path, vec![(header_name, valid_key)]).await;
}

#[when("the caller fetches the protected resource metadata of the surface")]
async fn fetch_protected_resource_metadata(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!(
        "http://127.0.0.1:{}/.well-known/oauth-protected-resource{}",
        infra.gateway_port, world.surface_config.route
    );
    let resp = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("protected resource metadata request failed");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });
}

#[when("the caller fetches the agent card")]
async fn fetch_agent_card(world: &mut SurfaceWorld) {
    fetch_agent_card_with_headers(world, vec![]).await;
}

#[when("the caller fetches the agent card with extra headers")]
async fn fetch_agent_card_with_extra_headers(
    world: &mut SurfaceWorld,
    step: &cucumber::gherkin::Step,
) {
    let headers = step
        .table
        .as_ref()
        .expect("step must have a table of headers")
        .rows
        .iter()
        .map(|row| {
            (
                row.first()
                    .expect("header row must have a name column")
                    .clone(),
                row.get(1)
                    .expect("header row must have a value column")
                    .clone(),
            )
        })
        .collect();
    fetch_agent_card_with_headers(world, headers).await;
}

#[when(expr = "the caller reads the surface path {string}")]
async fn caller_reads_surface_path(
    world: &mut SurfaceWorld,
    path: String,
) {
    get_path_and_record(world, &path, vec![]).await;
}

pub(crate) async fn fetch_agent_card_with_headers(
    world: &mut SurfaceWorld,
    headers: Vec<(String, String)>,
) {
    let path = format!("{}/.well-known/agent-card.json", world.surface_config.route);
    get_path_and_record(world, &path, headers).await;
}

async fn get_path_and_record(
    world: &mut SurfaceWorld,
    path: &str,
    headers: Vec<(String, String)>,
) {
    request_path_and_record(world, reqwest::Method::GET, path, headers).await;
}

#[when(expr = "the caller sends a {word} request to the surface route path {string}")]
async fn caller_sends_method_request_to_route_path(
    world: &mut SurfaceWorld,
    method: String,
    path: String,
) {
    let full_path = format!("{}{}", world.surface_config.route, path);
    if method.eq_ignore_ascii_case("POST") {
        send_request_to_path_and_record(world, &full_path, vec![]).await;
        return;
    }
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("step method must be a valid HTTP method");
    request_path_and_record(world, method, &full_path, vec![]).await;
}

#[when(expr = "the caller sends a {word} request to the surface route path {string} with a valid token")]
async fn caller_sends_method_request_to_route_path_with_valid_token(
    world: &mut SurfaceWorld,
    method: String,
    path: String,
) {
    let full_path = format!("{}{}", world.surface_config.route, path);
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("step method must be a valid HTTP method");
    ensure_gateway_running(world).await;
    let token = valid_caller_token(world);
    request_path_and_record(world, method, &full_path, vec![("authorization".to_string(), format!("Bearer {token}"))])
        .await;
}

async fn request_path_and_record(
    world: &mut SurfaceWorld,
    method: reqwest::Method,
    path: &str,
    headers: Vec<(String, String)>,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}", infra.gateway_port, path);

    let mut req = reqwest::Client::new().request(method, &url);
    for (name, value) in &headers {
        req = req.header(name.as_str(), value.as_str());
    }
    let resp = req
        .send()
        .await
        .expect("agent card request failed");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

/// Fetch the agent card with a caller-supplied request header.
///
/// Needed for A2A 1.0 negotiation, where the served media type depends on whether
/// the caller signals 1.0 (`A2A-Version: 1.0` or an `Accept` asking for
/// `application/a2a+json`).
#[when(expr = "the caller fetches the agent card with header {string} set to {string}")]
async fn fetch_agent_card_with_header(
    world: &mut SurfaceWorld,
    header_name: String,
    header_value: String,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url =
        format!("http://127.0.0.1:{}{}/.well-known/agent-card.json", infra.gateway_port, world.surface_config.route);

    let resp = reqwest::Client::new()
        .get(&url)
        .header(header_name, header_value)
        .send()
        .await
        .expect("agent card request failed");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

/// Send an arbitrary A2A method with a caller-supplied request header, so the
/// `A2A-Version` negotiation path can be driven from a scenario.
#[when(expr = "the caller sends A2A method {string} to surface {string} with header {string} set to {string}")]
async fn caller_sends_a2a_method_with_header(
    world: &mut SurfaceWorld,
    method: String,
    surface_name: String,
    header_name: String,
    header_value: String,
) {
    assert!(
        world
            .actors
            .surface(&surface_name)
            .is_some(),
        "unknown surface '{surface_name}'"
    );
    let mut body = build_a2a_message_send_body_with_parts(vec![serde_json::json!({ "kind": "text", "text": "hello" })]);
    body["method"] = serde_json::json!(method);
    set_params_for_method(&mut body, &method);
    send_a2a_proxy_request_and_record(world, body, vec![(header_name, header_value)]).await;
}

#[when("the caller sends two requests that differ only in non-identity fields")]
async fn two_requests_with_different_non_identity_fields(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();

    // First response: region = eu-west-1
    let response_a = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-001",
            "role": "agent",
            "parts": [{"kind": "text", "text": "response"}],
            "extensions": [AGENT_IDENTITY_URI],
            "metadata": {
                AGENT_IDENTITY_URI: {
                    "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                    "cloudProvider": "local",
                    "region": "eu-west-1"
                }
            }
        }
    });
    infra
        .mock
        .set_response(response_a)
        .await;

    let url = format!("http://127.0.0.1:{}{}/foo", infra.gateway_port, world.surface_config.route);
    let body = build_a2a_message_send_body("hello");
    world.sent_body = Some(body.clone());
    let client = reqwest::Client::new();

    // Send first request
    let response1 = post_json(&client, &url, &body, &[])
        .await
        .expect("first request failed");
    assert_eq!(response1.status, 200, "first request should succeed");
    let body1 = response1.body;
    let did1 = body1["result"]["metadata"][AGENT_IDENTITY_CREDENTIAL_URI]["did"]
        .as_str()
        .expect("did1 should be present")
        .to_string();
    world
        .collected_dids
        .push(did1);

    // Second response: region = us-east-1 (different non-identity field)
    let response_b = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "kind": "message",
            "messageId": "msg-002",
            "role": "agent",
            "parts": [{"kind": "text", "text": "response"}],
            "extensions": [AGENT_IDENTITY_URI],
            "metadata": {
                AGENT_IDENTITY_URI: {
                    "softwareInfo": { "name": "managed-agent", "version": "2.0" },
                    "cloudProvider": "local",
                    "region": "us-east-1"
                }
            }
        }
    });
    infra
        .mock
        .set_response(response_b)
        .await;

    // Send second request
    let response2 = post_json(&client, &url, &body, &[])
        .await
        .expect("second request failed");
    assert_eq!(response2.status, 200, "second request should succeed");
    let body2 = response2.body.clone();
    let did2 = body2["result"]["metadata"][AGENT_IDENTITY_CREDENTIAL_URI]["did"]
        .as_str()
        .expect("did2 should be present")
        .to_string();
    world
        .collected_dids
        .push(did2);

    record_caller_response(world, response2);
    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

#[when("the caller sends a request to the surface with a mismatched identity extension")]
async fn request_sent_with_mismatched_identity_extension(world: &mut SurfaceWorld) {
    // The caller declares agent-identity/v1 and carries a payload that does NOT
    // satisfy the protected (MA→AP) Server Identity schema — the `cloudProvider`
    // x-identity field is misspelt as `cloudPrvider`. A surface with only a
    // protected identity slot (and no inbound identity element) must NOT validate
    // the caller against the protected schema, so the request must be forwarded.
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "messageId": "bdd-message",
                "parts": [{ "kind": "text", "text": "hello" }],
                "extensions": [AGENT_IDENTITY_URI],
                "metadata": {
                    AGENT_IDENTITY_URI: {
                        "softwareInfo": { "name": "caller-agent", "version": "1.0" },
                        "cloudPrvider": "local"
                    }
                }
            }
        }
    });
    send_json_request_and_record(world, body, vec![]).await;
}

async fn ask_mcp_surface_for_available_tools_with_headers(
    world: &mut SurfaceWorld,
    headers: Vec<(String, String)>,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_and_record(world, body, headers).await;
}

#[when("the caller asks the MCP surface for available tools")]
async fn caller_asks_mcp_surface_for_available_tools(world: &mut SurfaceWorld) {
    ask_mcp_surface_for_available_tools_with_headers(world, vec![]).await;
}

#[when(expr = "the caller asks the MCP surface for available tools using protocol version {string}")]
async fn caller_asks_mcp_surface_using_protocol_version(
    world: &mut SurfaceWorld,
    protocol_version: String,
) {
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let body = build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-tools-list"), &protocol_version, true);
    send_json_request_and_record(world, body, modern_mcp_request_headers(&protocol_version, "tools/list")).await;
}

#[when(
    expr = "the caller asks the MCP surface for available tools using protocol version {string} without per-request capabilities"
)]
async fn caller_asks_mcp_surface_without_modern_capabilities(
    world: &mut SurfaceWorld,
    protocol_version: String,
) {
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let body = build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-tools-list"), &protocol_version, false);
    send_json_request_and_record(world, body, modern_mcp_request_headers(&protocol_version, "tools/list")).await;
}

#[when(expr = "the caller sends a modern MCP tool catalog request with mirrored method {string}")]
async fn caller_sends_modern_mcp_list_with_mirrored_method(
    world: &mut SurfaceWorld,
    mirrored_method: String,
) {
    let body = build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-tools-list"), &McpVersion::Modern, true);
    send_json_request_and_record(world, body, modern_mcp_request_headers(&McpVersion::Modern, &mirrored_method)).await;
}

pub(crate) async fn send_mcp_request_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
    body: serde_json::Value,
) {
    let path = transit_point_path(world, transit_point);
    send_mcp_request_through_transit_point_path(world, agent_name, &path, body).await;
}

async fn send_mcp_request_through_transit_point_path(
    world: &mut SurfaceWorld,
    agent_name: &str,
    path: &str,
    body: serde_json::Value,
) {
    send_mcp_request_through_transit_point_path_with_headers(world, agent_name, path, body, Vec::new()).await;
}

/// Every request the managed agent received so far; none before the gateway
/// starts.
async fn managed_agent_requests(world: &SurfaceWorld) -> Vec<ReceivedRequest> {
    match world.infra.as_ref() {
        Some(infra) => infra.mock.requests().await,
        None => Vec::new(),
    }
}

/// The transit token the Access Point gave the managed agent with the last
/// request it forwarded to it in this scenario. When it forwarded none yet,
/// the caller first sends a request to the surface.
pub(crate) async fn transit_token_from_the_access_point(world: &mut SurfaceWorld) -> String {
    if the_last_access_point_request(&managed_agent_requests(world).await).is_none() {
        send_request_and_record(world, Vec::new()).await;
    }
    let requests = managed_agent_requests(world).await;
    let forwarded = the_last_access_point_request(&requests).unwrap_or_else(|| {
        panic!("the Access Point must hand the managed agent a transit token, the managed agent received {requests:?}")
    });
    transit_token_of(forwarded)
}

/// The transit token the Access Point hands the managed agent for a caller's
/// request sent with `headers`.
pub(crate) async fn transit_token_from_the_access_point_with_headers(
    world: &mut SurfaceWorld,
    headers: Vec<(String, String)>,
) -> String {
    send_request_and_record(world, headers).await;
    let requests = managed_agent_requests(world).await;
    let forwarded = the_last_access_point_request(&requests).unwrap_or_else(|| {
        let answer = world
            .caller_response
            .as_ref()
            .map(|response| format!("status {} body {}", response.status, response.body));
        panic!("the Access Point must hand the managed agent a transit token; the Access Point answered {answer:?}")
    });
    transit_token_of(forwarded)
}

/// The claims a transit token carries.
pub(crate) fn transit_token_claims(token: &str) -> serde_json::Value {
    use base64::Engine as _;

    let payload = token
        .split('.')
        .nth(1)
        .expect("a transit token is a JWT");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("a transit token's claims are base64url"),
    )
    .expect("a transit token's claims are JSON")
}

/// `token` with the claims in `changes` replaced, signed with the gateway's
/// transit token key and naming it, as the gateway itself would issue it.
pub(crate) fn reissued_transit_token(
    world: &SurfaceWorld,
    token: &str,
    changes: serde_json::Value,
) -> String {
    let key_file = world
        .infra
        .as_ref()
        .expect("scenario infra must exist")
        ._temp_dir
        .path()
        .join("_storage/vc_keys/transit_token_key.json");
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key_file).expect("read the gateway's transit token key"))
            .expect("the transit token key file is JSON");
    let secret = hex::decode(
        stored["key"]
            .as_str()
            .expect("the transit token key file names its key"),
    )
    .expect("the transit token key is hexadecimal");
    let mut claims = transit_token_claims(token);
    for (name, value) in changes
        .as_object()
        .expect("claim changes are a JSON object")
    {
        claims[name] = value.clone();
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = stored["kid"]
        .as_str()
        .map(str::to_string);
    jsonwebtoken::encode(&header, &claims, &jsonwebtoken::EncodingKey::from_secret(&secret))
        .expect("sign the transit token")
}

/// The headers a managed agent's Transit Point call carries: its transit token,
/// and `extra`.
pub(crate) fn with_transit_token(
    world: &SurfaceWorld,
    extra: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let token = world
        .transit_token
        .clone()
        .expect("the managed agent must hold a transit token");
    std::iter::once(("x-transit-token".to_string(), token))
        .chain(extra)
        .collect()
}

#[when(expr = "managed agent {string} asks for available tools through Transit Point {string} with its transit token")]
async fn managed_agent_asks_for_tools_through_transit_point_with_its_token(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    ask_for_tools_through_transit_point_with_its_token(world, &agent_name, &transit_point).await;
}

/// Repeats the request every 100 ms while the Transit Point answers 401, for up to 10 seconds, and
/// leaves the first other answer in `world.caller_response`.
#[when(
    expr = "managed agent {string} asks for available tools through Transit Point {string} with its transit token until it is no longer refused"
)]
async fn managed_agent_asks_for_tools_through_transit_point_with_its_token_until_no_longer_refused(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        tokio::time::timeout_at(
            deadline,
            ask_for_tools_through_transit_point_with_its_token(world, &agent_name, &transit_point),
        )
        .await
        .unwrap_or_else(|_| panic!("Transit Point {transit_point:?} must answer within 10 seconds"));
        let status = world
            .caller_response
            .as_ref()
            .expect("the Transit Point must answer")
            .status;
        if status != 401 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Transit Point {transit_point:?} must stop refusing the transit token within 10 seconds; last status {status}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Managed agent `agent_name` asks for available tools through
/// `transit_point` with the transit token it holds.
pub(crate) async fn ask_for_tools_through_transit_point_with_its_token(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
) {
    ask_for_tools_through_transit_point_with_its_token_and_headers(world, agent_name, transit_point, Vec::new()).await;
}

#[when(
    expr = "managed agent {string} asks for available tools through Transit Point {string} with its transit token and the trace headers it received"
)]
async fn managed_agent_asks_for_tools_through_transit_point_with_its_token_and_the_trace_headers_it_received(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let requests = managed_agent_requests(world).await;
    let received = the_last_access_point_request(&requests)
        .map(trace_headers_of)
        .unwrap_or_else(|| {
            panic!("managed agent '{agent_name}' must have received a request from the Access Point: {requests:?}")
        });
    ask_for_tools_through_transit_point_with_its_token_and_headers(world, &agent_name, &transit_point, received).await;
}

#[when(
    expr = "managed agent {string} asks for available tools through Transit Point {string} with its transit token and no trace header"
)]
async fn managed_agent_asks_for_tools_through_transit_point_with_its_token_and_no_trace_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    ask_for_tools_through_transit_point_with_its_token_and_headers(world, &agent_name, &transit_point, Vec::new())
        .await;
}

/// Managed agent `agent_name` asks for available tools through
/// `transit_point` with the transit token it holds and `headers`.
async fn ask_for_tools_through_transit_point_with_its_token_and_headers(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
    headers: Vec<(String, String)>,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    let headers = with_transit_token(world, headers);
    let path = transit_point_path(world, transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, agent_name, &path, body, headers).await;
}

#[when(
    expr = "managed agent {string} initializes MCP through Transit Point {string} with its transit token and its identity in the MCP metadata"
)]
async fn managed_agent_initializes_mcp_through_transit_point_with_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let mut body = build_mcp_initialize_body(serde_json::json!("1"));
    body["_meta"] = serde_json::json!({ "agentIdentity": build_mcp_agent_identity_payload() });
    let headers = with_transit_token(world, Vec::new());
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, headers).await;
}

#[when(
    expr = "managed agent {string} initializes MCP through Transit Point {string} with its transit token and no identity"
)]
async fn managed_agent_initializes_mcp_through_transit_point_without_identity(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let body = build_mcp_initialize_body(serde_json::json!("1"));
    let headers = with_transit_token(world, Vec::new());
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, headers).await;
}

#[when(expr = "managed agent {string} initializes MCP through Transit Point {string} without a transit token")]
async fn managed_agent_initializes_mcp_through_transit_point_without_token(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let body = build_mcp_initialize_body(serde_json::json!("1"));
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, Vec::new()).await;
}

#[when(
    expr = "managed agent {string} initializes MCP through Transit Point {string} with a transit token the gateway did not issue"
)]
async fn managed_agent_initializes_mcp_through_transit_point_with_foreign_token(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let body = build_mcp_initialize_body(serde_json::json!("1"));
    let path = transit_point_path(world, &transit_point);
    let headers = vec![("x-transit-token".to_string(), "not-a-token-this-gateway-issued".to_string())];
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, headers).await;
}

#[when(
    expr = "managed agent {string} invokes MCP tool {string} through Transit Point {string} with its transit token and header {string} set to {string}"
)]
async fn managed_agent_invokes_tool_through_transit_point_with_its_token_and_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    tool_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "limit": 3 }));
    let headers = with_transit_token(world, vec![(header, value)]);
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, headers).await;
}

#[when(
    expr = "managed agent {string} asks for available tools through Transit Point {string} with header {string} set to {string}"
)]
async fn managed_agent_asks_for_tools_through_transit_point_with_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(world, &agent_name, &path, body, vec![(header, value)])
        .await;
}

#[when(
    expr = "managed agent {string} asks for available tools through Transit Point {string} with the token issued to agent {string}"
)]
async fn managed_agent_asks_for_tools_through_transit_point_with_issued_token(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    agent: String,
) {
    let token = world
        .sts_issued_tokens
        .get(&agent)
        .cloned()
        .unwrap_or_else(|| panic!("agent '{agent}' must have been issued a token"));
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    let path = transit_point_path(world, &transit_point);
    send_mcp_request_through_transit_point_path_with_headers(
        world,
        &agent_name,
        &path,
        body,
        vec![("authorization".to_string(), format!("Bearer {token}"))],
    )
    .await;
}

pub(crate) async fn send_mcp_request_through_transit_point_path_with_headers(
    world: &mut SurfaceWorld,
    agent_name: &str,
    path: &str,
    body: serde_json::Value,
    headers: Vec<(String, String)>,
) {
    send_through_transit_point_path(world, agent_name, reqwest::Method::POST, path, Some(body), headers).await;
}

#[when(
    expr = "managed agent {string} reads {string} with {word} through Transit Point {string} with its transit token"
)]
async fn managed_agent_reads_through_transit_point_with_its_token(
    world: &mut SurfaceWorld,
    agent_name: String,
    document: String,
    method: String,
    transit_point: String,
) {
    let headers = with_transit_token(world, Vec::new());
    read_through_transit_point(world, &agent_name, &method, &transit_point, &document, headers).await;
}

#[when(expr = "managed agent {string} reads {string} with {word} through Transit Point {string}")]
async fn managed_agent_reads_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    document: String,
    method: String,
    transit_point: String,
) {
    read_through_transit_point(world, &agent_name, &method, &transit_point, &document, Vec::new()).await;
}

async fn read_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: &str,
    method: &str,
    transit_point: &str,
    document: &str,
    headers: Vec<(String, String)>,
) {
    let method = match method {
        "GET" => reqwest::Method::GET,
        "HEAD" => reqwest::Method::HEAD,
        other => panic!("a discovery read is a GET or HEAD, not {other}"),
    };
    let path = format!("{}/{}", transit_point_path(world, transit_point), document.trim_start_matches('/'));
    send_through_transit_point_path(world, agent_name, method, &path, None, headers).await;
}

async fn send_through_transit_point_path(
    world: &mut SurfaceWorld,
    agent_name: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    headers: Vec<(String, String)>,
) {
    world
        .actors
        .expect_target_kind(agent_name, TargetActorKind::ManagedAgent);
    ensure_gateway_running(world).await;

    let infra = world
        .infra
        .as_mut()
        .expect("scenario infra must exist");
    let outbound_port = infra.outbound_port;
    infra
        .gateway
        .wait_for_secondary_port(outbound_port, std::time::Duration::from_secs(15))
        .await
        .unwrap_or_else(|error| panic!("outbound listener did not become ready on port {outbound_port}: {error}"));
    let url = format!("http://127.0.0.1:{}{}", outbound_port, path);

    let mut request = reqwest::Client::new().request(method, &url);
    if let Some(body) = body {
        world.sent_body = Some(body.clone());
        request = request.json(&body);
    }
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .expect("send request through Transit Point");

    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let body = response
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

async fn send_a2a_request_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
    headers: Vec<(String, String)>,
) {
    send_a2a_body_through_transit_point(
        world,
        agent_name,
        transit_point,
        headers,
        build_a2a_message_send_body("hello"),
    )
    .await;
}

/// The route the gateway derives for a Transit Point of the scenario's
/// surface: `/outbound<surface route>/<alias>`. It is registered for every
/// Transit Point whatever its `listen_path`, and it is what the fixtures rely
/// on, since a `listen_path` is held to the surface prefixes the gateway
/// configures and, on a shared hostname, to the `/outbound` form of them.
pub(crate) fn transit_point_path(
    world: &SurfaceWorld,
    transit_point: &str,
) -> String {
    format!(
        "/outbound{}/{transit_point}",
        world
            .surface_config
            .route
            .trim_end_matches('/')
    )
}

/// The URL managed agent `agent_name` calls Transit Point `transit_point` at,
/// once the gateway's outbound listener is ready.
async fn transit_point_url(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
) -> String {
    let path = transit_point_path(world, transit_point);
    outbound_url(world, agent_name, &path).await
}

/// The URL managed agent `agent_name` calls the outbound `path` at, once the
/// gateway's outbound listener is ready.
async fn outbound_url(
    world: &mut SurfaceWorld,
    agent_name: &str,
    path: &str,
) -> String {
    world
        .actors
        .expect_target_kind(agent_name, TargetActorKind::ManagedAgent);
    ensure_gateway_running(world).await;

    let infra = world
        .infra
        .as_mut()
        .expect("scenario infra must exist");
    let outbound_port = infra.outbound_port;
    infra
        .gateway
        .wait_for_secondary_port(outbound_port, std::time::Duration::from_secs(15))
        .await
        .unwrap_or_else(|error| panic!("outbound listener did not become ready on port {outbound_port}: {error}"));
    format!("http://127.0.0.1:{outbound_port}{path}")
}

pub(crate) async fn record_transit_point_response(
    world: &mut SurfaceWorld,
    response: reqwest::Response,
) {
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let body = response
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

pub(crate) async fn send_a2a_body_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: &str,
    transit_point: &str,
    headers: Vec<(String, String)>,
    body: serde_json::Value,
) {
    let path = transit_point_path(world, transit_point);
    send_a2a_body_through_transit_point_path(world, agent_name, &path, headers, body).await;
}

pub(crate) async fn send_a2a_body_through_transit_point_path(
    world: &mut SurfaceWorld,
    agent_name: &str,
    path: &str,
    headers: Vec<(String, String)>,
    body: serde_json::Value,
) {
    let url = outbound_url(world, agent_name, path).await;

    world.sent_body = Some(body.clone());
    let client = reqwest::Client::new();
    let mut request = client
        .post(&url)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request
        .json(&body)
        .send()
        .await
        .expect("send A2A request through Transit Point");

    record_transit_point_response(world, response).await;
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request through Transit Point \"([^\"]+)\" with header \"([^\"]+)\" set to \"([^\"]+)\" and header \"([^\"]+)\" set to \"([^\"]+)\"$"#
)]
async fn managed_agent_sends_a2a_request_through_transit_point_with_two_headers(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    first_header: String,
    first_value: String,
    second_header: String,
    second_value: String,
) {
    send_a2a_request_through_transit_point(
        world,
        &agent_name,
        &transit_point,
        vec![(first_header, first_value), (second_header, second_value)],
    )
    .await;
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request through Transit Point \"([^\"]+)\" with header \"([^\"]+)\" set to \"([^\"]+)\"$"#
)]
async fn managed_agent_sends_a2a_request_through_transit_point_with_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    send_a2a_request_through_transit_point(world, &agent_name, &transit_point, vec![(header, value)]).await;
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request with the agent-identity extension through Transit Point \"([^\"]+)\" with header \"([^\"]+)\" set to \"([^\"]+)\"$"#
)]
async fn managed_agent_sends_identity_request_through_transit_point_with_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    let mut body = build_a2a_message_send_body("hello");
    crate::bdd_support::json_rpc::attach_agent_identity_payload(&mut body);
    send_a2a_body_through_transit_point(world, &agent_name, &transit_point, vec![(header, value)], body).await;
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request with the agent-identity extension through Transit Point \"([^\"]+)\"$"#
)]
async fn managed_agent_sends_identity_request_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let mut body = build_a2a_message_send_body("hello");
    crate::bdd_support::json_rpc::attach_agent_identity_payload(&mut body);
    send_a2a_body_through_transit_point(world, &agent_name, &transit_point, Vec::new(), body).await;
}

#[when(
    expr = "managed agent {string} fetches the agent card of Transit Point {string} with header {string} set to {string}"
)]
async fn managed_agent_fetches_transit_point_card_with_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    header: String,
    value: String,
) {
    let url = transit_point_url(world, &agent_name, &transit_point).await;
    let response = reqwest::Client::new()
        .get(format!("{url}/.well-known/agent-card.json"))
        .header(header, value)
        .send()
        .await
        .expect("fetch agent card through Transit Point");

    record_transit_point_response(world, response).await;
}

#[when(regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request through Transit Point \"([^\"]+)\"$"#)]
async fn managed_agent_sends_a2a_request_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    send_a2a_request_through_transit_point(world, &agent_name, &transit_point, Vec::new()).await;
}

fn default_value_for_mapped_header(header: &str) -> String {
    match header
        .to_ascii_lowercase()
        .as_str()
    {
        "x-ms-entra-agent-id" => "agent-123".to_string(),
        "x-ms-client-tenant-id" => "tenant-456".to_string(),
        "x-ms-client-session-id" => "session-123".to_string(),
        "x-ms-correlation-id" => "correlation-123".to_string(),
        "x-ms-coreframework-caller-activity-id" => "activity-123".to_string(),
        "x-ms-apim-referrer" => "https://copilot.example/referrer".to_string(),
        other => format!("value-for-{other}"),
    }
}

#[when(
    regex = r#"^managed agent \"([^\"]+)\" sends an A2A message/send request through Transit Point \"([^\"]+)\" without header \"([^\"]+)\"$"#
)]
async fn managed_agent_sends_a2a_request_through_transit_point_without_header(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
    omitted_header: String,
) {
    let configured_headers = world
        .surface_config
        .transit_points
        .iter()
        .find(|configured| configured.alias == transit_point)
        .map(|configured| {
            configured
                .header_metadata_mapping
                .headers
                .iter()
                .map(|row| row.header.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut headers = configured_headers
        .into_iter()
        .filter(|header| !header.eq_ignore_ascii_case(&omitted_header))
        .map(|header| {
            let value = default_value_for_mapped_header(&header);
            (header, value)
        })
        .collect::<Vec<_>>();
    headers.push((format!("{omitted_header}-other"), "not-mapped".to_string()));
    send_a2a_request_through_transit_point(world, &agent_name, &transit_point, headers).await;
}

#[when(expr = "managed agent {string} asks for available tools through Transit Point {string}")]
async fn managed_agent_asks_for_available_tools_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_mcp_request_through_transit_point(world, &agent_name, &transit_point, body).await;
}

#[when(expr = "managed agent {string} asks for available tools through Transit Point path {string}")]
async fn managed_agent_asks_for_available_tools_through_transit_point_path(
    world: &mut SurfaceWorld,
    agent_name: String,
    path: String,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_mcp_request_through_transit_point_path(world, &agent_name, &path, body).await;
}

#[when(
    expr = "managed agent {string} invokes MCP tool {string} through Transit Point {string} with a result limit of {int}"
)]
async fn managed_agent_invokes_mcp_tool_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    tool_name: String,
    transit_point: String,
    limit: i64,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "limit": limit }));
    send_mcp_request_through_transit_point(world, &agent_name, &transit_point, body).await;
}

#[when(expr = "managed agent {string} calls an unknown tool through Transit Point {string}")]
async fn managed_agent_calls_an_unknown_tool_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    transit_point: String,
) {
    let body = build_mcp_tool_call_body("make_coffee", serde_json::json!({}));
    send_mcp_request_through_transit_point(world, &agent_name, &transit_point, body).await;
}

/// The managed agent calls `tool_name` with the arguments the scenario's
/// weather tools take, for city "Paris".
#[when(expr = "managed agent {string} calls MCP tool {string} through Transit Point {string}")]
async fn managed_agent_calls_mcp_tool_through_transit_point(
    world: &mut SurfaceWorld,
    agent_name: String,
    tool_name: String,
    transit_point: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": "Paris" }));
    send_mcp_request_through_transit_point(world, &agent_name, &transit_point, body).await;
}

#[when("the caller asks the MCP surface for available tools without a token")]
async fn caller_asks_mcp_surface_for_available_tools_without_token(world: &mut SurfaceWorld) {
    ask_mcp_surface_for_available_tools_with_headers(world, vec![]).await;
}

#[when("the caller asks the MCP surface for available tools with an expired token")]
async fn caller_asks_mcp_surface_for_available_tools_with_expired_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_expired_jwt_for_issuer(get_jwt_source_auth_issuer(world), caller_token_audience(world));
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools with a malformed token")]
async fn caller_asks_mcp_surface_for_available_tools_with_malformed_token(world: &mut SurfaceWorld) {
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), "Bearer not-a-jwt".to_string())],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools with a tampered token")]
async fn caller_asks_mcp_surface_for_available_tools_with_tampered_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_tampered_jwt_for_issuer(get_jwt_source_auth_issuer(world));
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools with a valid token")]
async fn caller_asks_mcp_surface_for_available_tools_with_valid_token(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_issuer(get_jwt_source_auth_issuer(world));
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools with a token issued for the surface")]
async fn caller_asks_mcp_surface_for_available_tools_with_token_for_surface(world: &mut SurfaceWorld) {
    let audience = caller_token_audience(world);
    ask_mcp_surface_for_available_tools_with_audience(world, audience).await;
}

#[when(
    expr = "caller {string} asks the MCP surface for available tools with a token issued for the surface containing group {string}"
)]
async fn caller_asks_mcp_surface_for_available_tools_with_token_for_surface_containing_group(
    world: &mut SurfaceWorld,
    caller: String,
    group: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject(
        get_jwt_source_auth_issuer(world),
        &caller,
        serde_json::json!({ "aud": caller_token_audience(world), "groups": [group] }),
    );
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools with a token issued for another resource")]
async fn caller_asks_mcp_surface_for_available_tools_with_token_for_another_resource(world: &mut SurfaceWorld) {
    let resource =
        format!("{}/elsewhere", crate::bdd_support::config::single_surface_fixture::PROTECTED_RESOURCE_PUBLIC_ORIGIN);
    ask_mcp_surface_for_available_tools_with_audience(world, serde_json::json!(resource)).await;
}

async fn ask_mcp_surface_for_available_tools_with_audience(
    world: &mut SurfaceWorld,
    audience: serde_json::Value,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_issuer_with_audience(get_jwt_source_auth_issuer(world), audience);
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when("the caller asks the MCP surface for available tools without an API key")]
async fn caller_asks_mcp_surface_for_available_tools_without_api_key(world: &mut SurfaceWorld) {
    ask_mcp_surface_for_available_tools_with_headers(world, vec![]).await;
}

#[when("the caller asks the MCP surface for available tools with an invalid API key")]
async fn caller_asks_mcp_surface_for_available_tools_with_invalid_api_key(world: &mut SurfaceWorld) {
    let header = build_api_key_source_auth_header(world, "bdd-invalid-api-key".to_string());
    ask_mcp_surface_for_available_tools_with_headers(world, vec![header]).await;
}

#[when("the caller asks the MCP surface for available tools with a valid API key")]
async fn caller_asks_mcp_surface_for_available_tools_with_valid_api_key(world: &mut SurfaceWorld) {
    let header = build_valid_api_key_source_auth_header(world);
    ask_mcp_surface_for_available_tools_with_headers(world, vec![header]).await;
}

#[when(expr = "the caller asks the MCP surface at path {string} for available tools")]
async fn caller_asks_mcp_surface_at_path_for_available_tools(
    world: &mut SurfaceWorld,
    path: String,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_to_path_and_record(world, &path, body, vec![]).await;
}

#[when(expr = "the caller asks the MCP surface at path {string} for available tools using protocol version {string}")]
async fn caller_asks_mcp_surface_at_path_using_protocol_version(
    world: &mut SurfaceWorld,
    path: String,
    protocol_version: String,
) {
    let protocol_version = McpVersion::from(protocol_version.as_str());
    let body = build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-tools-list"), &protocol_version, true);
    let headers = modern_mcp_request_headers(&protocol_version, "tools/list");
    send_json_request_to_path_and_record(world, &path, body, headers).await;
}

#[when(
    expr = "the caller asks the MCP surface at path {string} for available tools with a valid alternate variant API key"
)]
async fn caller_asks_mcp_surface_at_path_for_available_tools_with_alternate_api_key(
    world: &mut SurfaceWorld,
    path: String,
) {
    let (header_name, valid_key) = match world
        .surface_config
        .alternate_variant_source_auth
        .as_ref()
    {
        Some(SurfaceSourceAuthConfig::ApiKey(cfg)) => (cfg.header_name.clone(), cfg.valid_key.clone()),
        _ => panic!("alternate variant must have an API Key source auth configured"),
    };
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_to_path_and_record(world, &path, body, vec![(header_name, valid_key)]).await;
}

#[when(expr = "the caller invokes MCP tool {string}")]
async fn mcp_tool_call_sent(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with an X-Forwarded-For of {string}")]
async fn mcp_tool_call_with_forwarded_for(
    world: &mut SurfaceWorld,
    tool_name: String,
    forwarded_for: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![("x-forwarded-for".to_string(), forwarded_for)]).await;
}

/// The caller invokes `tool_name` without its arguments, which the MCP proxy
/// refuses before it sends anything to its REST API: the scenario's tools
/// all take a required argument.
#[when(expr = "the caller's invocation of MCP tool {string} is rejected")]
async fn mcp_tool_call_rejected(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string}")]
async fn mcp_tool_call_with_city_argument(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} with a valid API key")]
async fn mcp_tool_call_with_city_argument_and_valid_api_key(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let header = build_valid_api_key_source_auth_header(world);
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} with a valid token")]
async fn mcp_tool_call_with_city_argument_and_valid_token(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    ensure_gateway_running(world).await;
    let token =
        create_valid_jwt_for_issuer_with_audience(get_jwt_source_auth_issuer(world), caller_token_audience(world));
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body, vec![("authorization".to_string(), format!("Bearer {token}"))]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} using protocol version {string}")]
async fn mcp_tool_call_with_city_argument_using_protocol_version(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
    protocol_version: String,
) {
    let (body, headers) = mcp_tool_call_with_city_at_version(tool_name, city, &protocol_version);
    send_json_request_and_record(world, body, headers).await;
}

#[when(
    expr = "the caller invokes the MCP tool {string} for city {string} using protocol version {string} with a valid API key"
)]
async fn mcp_tool_call_with_city_argument_using_protocol_version_and_valid_api_key(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
    protocol_version: String,
) {
    let (body, mut headers) = mcp_tool_call_with_city_at_version(tool_name, city, &protocol_version);
    headers.push(build_valid_api_key_source_auth_header(world));
    send_json_request_and_record(world, body, headers).await;
}

fn mcp_tool_call_with_city_at_version(
    tool_name: String,
    city: String,
    protocol_version: &str,
) -> (serde_json::Value, Vec<(String, String)>) {
    let protocol_version = McpVersion::from(protocol_version);
    let mut body = crate::bdd_support::json_rpc::build_modern_mcp_tool_call_body(
        serde_json::json!("bdd-modern-call"),
        &tool_name,
        &protocol_version,
    );
    body["params"]["arguments"] = serde_json::json!({ "city": city });
    let mut headers = modern_mcp_request_headers(&protocol_version, "tools/call");
    headers.push(("Mcp-Name".to_string(), tool_name));
    (body, headers)
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} once without and once with a valid API key")]
async fn mcp_tool_call_with_city_argument_without_then_with_valid_api_key(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body.clone(), vec![]).await;
    world.mcp_tool_response_without_target_credential = world
        .caller_response
        .as_ref()
        .map(|response| response.body.clone());
    let header = build_valid_api_key_source_auth_header(world);
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} over Legacy SSE")]
async fn mcp_tool_call_with_city_argument_over_legacy_sse(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_over_legacy_sse_session_and_record(world, vec![body]).await;
}

#[when(
    expr = "the caller sends an MCP notification and then invokes the MCP tool {string} for city {string} over Legacy SSE"
)]
async fn mcp_notification_then_tool_call_over_legacy_sse(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let notification = build_mcp_initialized_notification_body();
    let call = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_over_legacy_sse_session_and_record(world, vec![notification, call]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} over Streamable HTTP")]
async fn mcp_tool_call_with_city_argument_over_streamable_http(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body, vec![("accept".to_string(), "text/event-stream".to_string())]).await;
}

#[when("the caller connects to the Legacy SSE endpoint")]
async fn caller_connects_to_legacy_sse_endpoint(world: &mut SurfaceWorld) {
    send_over_legacy_sse_session_and_record(world, Vec::new()).await;
}

#[when(expr = "the caller sends two MCP tool calls over Legacy SSE on the same session")]
async fn caller_sends_two_mcp_tool_calls_over_legacy_sse(world: &mut SurfaceWorld) {
    let body = build_mcp_tool_call_body("get_weather", serde_json::json!({ "city": "Paris" }));
    send_over_legacy_sse_session_and_record(world, vec![body.clone(), body]).await;
}

/// Opens a Legacy SSE session as caller `caller`, with a valid token of its
/// own, and keeps it open for later steps.
pub(crate) async fn open_legacy_sse_session_as(
    world: &mut SurfaceWorld,
    caller: &str,
    route: &str,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject_with_world_claims(
        world,
        caller,
        serde_json::json!({ "aud": caller_token_audience(world) }),
    );
    open_legacy_sse_session_with_token(world, token, route, caller).await;
}

/// Opens a Legacy SSE session with a token that names no principal, a token
/// without `sub`, and keeps it open with that token for later steps.
pub(crate) async fn open_legacy_sse_session_naming_no_principal(
    world: &mut SurfaceWorld,
    route: &str,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_naming_no_principal(world);
    open_legacy_sse_session_with_token(world, token, route, "a caller naming no principal").await;
}

/// A valid token for the scenario's issuer without `sub`, with a `jti` of its
/// own so that each one minted is a new token.
fn create_valid_jwt_naming_no_principal(world: &SurfaceWorld) -> String {
    let now = jwt::now_secs();
    jwt::sign_jwt(serde_json::json!({
        "iss": get_jwt_source_auth_issuer(world),
        "aud": caller_token_audience(world),
        "iat": now,
        "exp": now + 3600,
        "jti": uuid::Uuid::new_v4().to_string()
    }))
}

async fn open_legacy_sse_session_with_token(
    world: &mut SurfaceWorld,
    token: String,
    route: &str,
    caller: &str,
) {
    let gateway_base = format!(
        "http://127.0.0.1:{}",
        world
            .infra
            .as_ref()
            .expect("scenario infrastructure")
            .gateway_port
    );
    let session = crate::bdd_support::sse_client::open_legacy_sse_session(
        &gateway_base,
        route,
        &[("authorization".to_string(), format!("Bearer {token}"))],
    )
    .await
    .unwrap_or_else(|error| panic!("setup failed: caller '{caller}' could not open a Legacy SSE session: {error:#}"));
    world.legacy_sse_session = Some(session);
    world.legacy_sse_token = Some(token);
}

#[when(expr = "caller {string} sends an MCP tool call on that Legacy SSE session")]
async fn caller_sends_mcp_tool_call_on_that_legacy_sse_session(
    world: &mut SurfaceWorld,
    caller: String,
) {
    let endpoint_path = legacy_sse_endpoint_path(world);
    send_mcp_tool_call_on_legacy_sse_session(world, &caller, &endpoint_path).await;
}

#[when(expr = "caller {string} sends an MCP tool call on that Legacy SSE session through route {string}")]
async fn caller_sends_mcp_tool_call_on_that_legacy_sse_session_through_route(
    world: &mut SurfaceWorld,
    caller: String,
    route: String,
) {
    let endpoint_path = legacy_sse_endpoint_path(world);
    let messages = endpoint_path
        .find("/mcp/messages")
        .map(|index| &endpoint_path[index..])
        .expect("the session message URL ends in its message path");
    send_mcp_tool_call_on_legacy_sse_session(world, &caller, &format!("{route}{messages}")).await;
}

#[when("that caller sends an MCP tool call on that Legacy SSE session with the token it opened it with")]
async fn caller_sends_mcp_tool_call_with_the_opening_token(world: &mut SurfaceWorld) {
    let token = world
        .legacy_sse_token
        .clone()
        .expect("a Legacy SSE session was opened with a token");
    let endpoint_path = legacy_sse_endpoint_path(world);
    send_mcp_tool_call_with_token(world, &token, &endpoint_path).await;
}

#[when("that caller sends an MCP tool call on that Legacy SSE session with a refreshed token")]
async fn caller_sends_mcp_tool_call_with_a_refreshed_token(world: &mut SurfaceWorld) {
    let token = create_valid_jwt_naming_no_principal(world);
    assert_ne!(
        Some(&token),
        world
            .legacy_sse_token
            .as_ref(),
        "a refreshed token is a new token"
    );
    let endpoint_path = legacy_sse_endpoint_path(world);
    send_mcp_tool_call_with_token(world, &token, &endpoint_path).await;
}

fn legacy_sse_endpoint_path(world: &SurfaceWorld) -> String {
    world
        .legacy_sse_session
        .as_ref()
        .expect("a Legacy SSE session is open")
        .endpoint_path
        .clone()
}

async fn send_mcp_tool_call_on_legacy_sse_session(
    world: &mut SurfaceWorld,
    caller: &str,
    endpoint_path: &str,
) {
    let token = create_valid_jwt_for_subject_with_world_claims(
        world,
        caller,
        serde_json::json!({ "aud": caller_token_audience(world) }),
    );
    send_mcp_tool_call_with_token(world, &token, endpoint_path).await;
}

async fn send_mcp_tool_call_with_token(
    world: &mut SurfaceWorld,
    token: &str,
    endpoint_path: &str,
) {
    let url = format!(
        "http://127.0.0.1:{}{endpoint_path}",
        world
            .infra
            .as_ref()
            .expect("scenario infrastructure")
            .gateway_port
    );
    let body = build_mcp_tool_call_body("get_weather", serde_json::json!({ "city": "Paris" }));
    world.sent_body = Some(body.clone());

    let response = reqwest::Client::new()
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await
        .expect("send the Legacy SSE session message");
    let status = response.status().as_u16();
    let headers = collect_headers(response.headers());
    let body = response
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
}

#[when("the caller sends an MCP initialize request over Streamable HTTP")]
async fn mcp_initialize_sent_over_streamable_http(world: &mut SurfaceWorld) {
    let body = build_mcp_initialize_body(serde_json::json!(4242));
    send_json_request_and_record(world, body, vec![("accept".to_string(), "text/event-stream".to_string())]).await;
}

#[when(expr = "the caller sends an MCP initialize request accepting {string}")]
async fn mcp_initialize_sent_accepting(
    world: &mut SurfaceWorld,
    accept: String,
) {
    let body = build_mcp_initialize_body(serde_json::json!(4242));
    send_json_request_and_record(world, body, vec![("accept".to_string(), accept)]).await;
}

#[when(expr = "the caller invokes MCP tool {string} accepting {string}")]
async fn mcp_tool_call_sent_accepting(
    world: &mut SurfaceWorld,
    tool_name: String,
    accept: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![("accept".to_string(), accept)]).await;
}

#[when(expr = "the caller invokes MCP tool {string} accepting {string} and gzip-compressed answers")]
async fn mcp_tool_call_sent_accepting_gzip(
    world: &mut SurfaceWorld,
    tool_name: String,
    accept: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    let headers = vec![("accept".to_string(), accept), ("accept-encoding".to_string(), "gzip".to_string())];
    send_json_request_and_record(world, body, headers).await;
}

#[when("the caller sends an MCP initialize request")]
async fn mcp_initialize_sent_to_surface(world: &mut SurfaceWorld) {
    let body = build_mcp_initialize_body(serde_json::json!(4242));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(regex = r#"^the caller sends an MCP tools/list request accepting "([^"]+)"$"#)]
async fn mcp_tools_list_sent_accepting(
    world: &mut SurfaceWorld,
    accept: String,
) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_and_record(world, body, vec![("accept".to_string(), accept)]).await;
}

#[when(expr = "the caller invokes the MCP tool {string} for city {string} accepting {string}")]
async fn mcp_tool_call_with_city_argument_accepting(
    world: &mut SurfaceWorld,
    tool_name: String,
    city: String,
    accept: String,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "city": city }));
    send_json_request_and_record(world, body, vec![("accept".to_string(), accept)]).await;
}

#[when("the caller sends an MCP tools/list request accepting gzip-compressed answers")]
async fn mcp_tools_list_sent_accepting_gzip(world: &mut SurfaceWorld) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_and_record(world, body, vec![("accept-encoding".to_string(), "gzip".to_string())]).await;
}

#[when("the caller sends an MCP tools/list request")]
async fn mcp_tools_list_sent_to_surface(world: &mut SurfaceWorld) {
    let body = build_mcp_list_tools_body_with_id(serde_json::json!("mcp-tools-list-alpha"));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller sends an MCP initialize request with content type {string}")]
async fn mcp_initialize_sent_with_content_type(
    world: &mut SurfaceWorld,
    content_type: String,
) {
    let body = build_mcp_initialize_body(serde_json::json!(4242));
    send_raw_request_and_record(world, body, &content_type).await;
}

#[when(expr = "the caller invokes the MCP tool {string} with a result limit of {int}")]
async fn mcp_tools_call_sent_to_surface_with_args(
    world: &mut SurfaceWorld,
    tool_name: String,
    limit: i64,
) {
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({ "limit": limit }));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with a valid authorization code")]
async fn oauth_provider_redirects_back_with_valid_code_and_audit_recorded(
    world: &mut SurfaceWorld,
    provider: String,
) {
    oauth_provider_redirects_back_with_valid_code(world, provider).await;
    record_delegation_audit_trail(world).await;
}

pub(crate) async fn oauth_provider_redirects_back_with_valid_code(
    world: &mut SurfaceWorld,
    provider: String,
) {
    redirect_back_after_confirming_start_page(world, &provider, &provider, &[]).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with a valid authorization code and issuer {string}")]
async fn oauth_provider_redirects_back_with_valid_code_and_issuer(
    world: &mut SurfaceWorld,
    provider: String,
    issuer: String,
) {
    redirect_back_after_confirming_start_page(world, &provider, &provider, &[("iss", &issuer)]).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back to the callback URL of OAuth provider {string}")]
async fn oauth_provider_redirects_back_to_another_providers_callback(
    world: &mut SurfaceWorld,
    provider: String,
    callback_provider: String,
) {
    redirect_back_after_confirming_start_page(world, &provider, &callback_provider, &[]).await;
}

#[when(expr = "OAuth provider {string} redirects another browser back with a valid authorization code")]
async fn oauth_provider_redirects_another_browser_back(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let state = world
        .oauth_confirmed_state
        .clone()
        .expect("the caller confirmed the consent start page first");
    send_oauth_callback_and_record(world, &provider, &valid_code_query(&state, &[]), None).await;
}

/// Confirm `provider`'s consent start page in the caller's browser, then send
/// that browser to `callback_provider`'s callback with a valid code, the
/// vendor's state and `extra` query parameters.
async fn redirect_back_after_confirming_start_page(
    world: &mut SurfaceWorld,
    provider: &str,
    callback_provider: &str,
    extra: &[(&str, &str)],
) {
    let (state, cookie) = confirm_consent_start_page(world, provider).await;
    let query = valid_code_query(&state, extra);
    send_oauth_callback_and_record(world, callback_provider, &query, Some(&cookie)).await;
    world.oauth_callback_query = Some(query);
    world.oauth_binding_cookie = Some(cookie);
}

pub(crate) fn valid_code_query(
    state: &str,
    extra: &[(&str, &str)],
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("code", "bdd-valid-code")
        .append_pair("state", state);
    for (name, value) in extra {
        query.append_pair(name, value);
    }
    query.finish()
}

#[when(expr = "a page on another site confirms the consent start page for OAuth provider {string}")]
async fn another_site_confirms_consent_start_page(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let start = latest_consent_start_url(world, &provider);
    let state = query_value(&start, "state");
    let mut action = start;
    action.set_query(None);
    let response = no_redirect_client()
        .post(action)
        .header("origin", "https://another-site.example")
        .form(&[("state", state.as_str())])
        .send()
        .await
        .expect("post the consent start page from another site");
    record_html_response(world, response).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back again with the same state")]
async fn oauth_provider_redirects_back_again_with_the_same_state(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let query = world
        .oauth_callback_query
        .clone()
        .expect("an earlier OAuth callback with a gateway-issued state");
    let cookie = world
        .oauth_binding_cookie
        .clone();
    send_oauth_callback_and_record(world, &provider, &query, cookie.as_deref()).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with a forged state parameter")]
async fn oauth_provider_redirects_with_forged_state(
    world: &mut SurfaceWorld,
    provider: String,
) {
    use base64::Engine;
    let forged = serde_json::json!({
        "agent_did": "did:web:victim-agent.example",
        "user_identity_hash": "victim-user",
        "surface_id": "bdd-surface",
        "credential_provider_id": provider,
        "provider_id": provider,
        "nonce": "forged",
        "expires_at": "2099-01-01T00:00:00Z",
        "code_verifier": null
    });
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(forged.to_string());
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", "bdd-attacker-code")
        .append_pair("state", &state)
        .finish();
    send_oauth_callback_and_record(world, &provider, &query, None).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with an invalid state parameter")]
async fn oauth_provider_redirects_with_invalid_state(
    world: &mut SurfaceWorld,
    provider: String,
) {
    ensure_gateway_running(world).await;
    send_oauth_callback_and_record(world, &provider, "code=bdd-valid-code&state=bdd-invalid-state", None).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with an expired state parameter")]
async fn oauth_provider_redirects_with_expired_state(
    world: &mut SurfaceWorld,
    provider: String,
) {
    ensure_gateway_running(world).await;
    send_oauth_callback_and_record(world, &provider, "code=bdd-valid-code&state=bdd-expired-state", None).await;
}

#[when(expr = "OAuth provider {string} redirects the caller back with a provider error")]
async fn oauth_provider_redirects_with_provider_error(
    world: &mut SurfaceWorld,
    provider: String,
) {
    ensure_gateway_running(world).await;
    send_oauth_callback_and_record(world, &provider, "error=access_denied&error_description=bdd-denied", None).await;
}

pub(crate) async fn send_oauth_callback_and_record(
    world: &mut SurfaceWorld,
    provider: &str,
    query: &str,
    cookie: Option<&str>,
) {
    ensure_gateway_running(world).await;
    let infra = world.infra.as_ref().unwrap();
    let segment = world
        .surface_config
        .provider_record_id(provider);
    let url = format!("http://127.0.0.1:{}/v1/identity/oauth/callback/{segment}?{query}", infra.gateway_port);
    let mut request = reqwest::Client::new().get(&url);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let resp = request
        .send()
        .await
        .expect("send OAuth callback");
    record_html_response(world, resp).await;
    record_replacement_mock_observation(world).await;
}

pub(crate) async fn record_html_response(
    world: &mut SurfaceWorld,
    resp: reqwest::Response,
) {
    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let text = resp
        .text()
        .await
        .expect("read the gateway's response");
    let body = serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "text": text }));
    world.caller_response = Some(RecordedResponse { status, headers, body });
}

pub(crate) fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build a client that does not follow redirects")
}

/// Open the consent start page of the latest consent_required answer and
/// confirm it, as the person's browser does, and return the gateway's answer.
pub(crate) async fn post_consent_start_page(
    world: &SurfaceWorld,
    provider: &str,
) -> reqwest::Response {
    let start = latest_consent_start_url(world, provider);
    let origin = start
        .origin()
        .ascii_serialization();
    let state = query_value(&start, "state");
    let client = no_redirect_client();
    let page = client
        .get(start.clone())
        .send()
        .await
        .expect("open the consent start page");
    assert_eq!(page.status().as_u16(), 200, "the consent start page opens");
    let mut action = start;
    action.set_query(None);
    client
        .post(action)
        .header("origin", origin)
        .form(&[("state", state.as_str())])
        .send()
        .await
        .expect("confirm the consent start page")
}

/// Open the consent start page of the latest consent_required answer, as the
/// person's browser does, whatever the gateway answers.
#[when(expr = "the caller opens the consent start page for provider {string}")]
async fn caller_opens_consent_start_page(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let page = no_redirect_client()
        .get(latest_consent_start_url(world, &provider))
        .send()
        .await
        .expect("open the consent start page");
    record_html_response(world, page).await;
}

/// The binding cookie a consent start POST set, as its `name=value` pair.
pub(crate) fn consent_binding_cookie(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .filter(|pair| pair.starts_with("__Host-ag_consent_"))
        .expect("the consent start POST sets the binding cookie")
        .to_string()
}

/// The URL a gateway answer sends the browser to.
pub(crate) fn redirect_location(headers: &reqwest::header::HeaderMap) -> url::Url {
    headers
        .get("location")
        .and_then(|value| value.to_str().ok())
        .map(|location| url::Url::parse(location).expect("the redirect location is a URL"))
        .expect("the answer sends the browser on")
}

/// Confirm the consent start page of the latest consent_required answer, as
/// the person's browser does, and return the callback state the gateway sent
/// to the vendor and the binding cookie it set, as its `name=value` pair.
pub(crate) async fn confirm_consent_start_page(
    world: &SurfaceWorld,
    provider: &str,
) -> (String, String) {
    let started = post_consent_start_page(world, provider).await;
    assert_eq!(started.status().as_u16(), 302, "the consent start POST sends the browser to the vendor");
    let cookie = consent_binding_cookie(started.headers());
    let vendor = redirect_location(started.headers());
    (query_value(&vendor, "state"), cookie)
}

pub(crate) fn query_value(
    url: &url::Url,
    name: &str,
) -> String {
    url.query_pairs()
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("{url} should carry {name}"))
}

fn latest_consent_start_url(
    world: &SurfaceWorld,
    provider: &str,
) -> url::Url {
    let body = get_response_body_for_when(world);
    let authorization_url = body
        .get("consent_required")
        .and_then(|entries| entries.as_array())
        .and_then(|entries| {
            entries.iter().find(|entry| {
                entry
                    .get("provider_name")
                    .and_then(|name| name.as_str())
                    == Some(provider)
            })
        })
        .and_then(|entry| entry.get("authorization_url"))
        .and_then(|url| url.as_str())
        .unwrap_or_else(|| panic!("expected consent_required authorization_url for provider '{provider}', got {body}"));
    url::Url::parse(authorization_url).expect("authorization_url should be a URL")
}

fn get_response_body_for_when(world: &SurfaceWorld) -> &serde_json::Value {
    &world
        .caller_response
        .as_ref()
        .expect("caller response must be recorded")
        .body
}

#[when(expr = "the caller sends a request to the unknown path {string}")]
async fn request_sent_to_unknown_path(
    world: &mut SurfaceWorld,
    path: String,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}", infra.gateway_port, path);

    let resp = reqwest::Client::new()
        .post(&url)
        .header("content-type", "application/json")
        .json(&build_request_body(&world.surface_config.protocol))
        .send()
        .await
        .expect("send request to unknown path");

    let status = resp.status().as_u16();
    let headers = collect_headers(resp.headers());
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or(serde_json::Value::Null);
    world.caller_response = Some(RecordedResponse { status, headers, body });

    record_mock_observation(world).await;
    record_replacement_mock_observation(world).await;
}

#[when(expr = "the caller sends a request to the surface with body")]
async fn request_sent_to_surface_with_docstring_body(
    world: &mut SurfaceWorld,
    step: &cucumber::gherkin::Step,
) {
    let raw = step
        .docstring
        .as_deref()
        .expect("step must have a docstring body")
        .trim();
    let body: serde_json::Value = serde_json::from_str(raw).expect("docstring body must be valid JSON");
    send_json_request_and_record(world, body, vec![]).await;
}

/// Send a docstring JSON body to the surface with one caller-supplied header, so a
/// scenario can vary the A2A method and the `A2A-Version` header together.
#[when(expr = "the caller sends a request to the surface with header {string} set to {string} and body")]
async fn request_sent_to_surface_with_header_and_docstring_body(
    world: &mut SurfaceWorld,
    header_name: String,
    header_value: String,
    step: &cucumber::gherkin::Step,
) {
    let raw = step
        .docstring
        .as_deref()
        .expect("step must have a docstring body")
        .trim();
    let body: serde_json::Value = serde_json::from_str(raw).expect("docstring body must be valid JSON");
    send_json_request_and_record(world, body, vec![(header_name, header_value)]).await;
}

#[when(expr = "the caller sends a request to the surface with extra headers")]
async fn request_sent_to_surface_with_extra_headers(
    world: &mut SurfaceWorld,
    step: &cucumber::gherkin::Step,
) {
    let headers: Vec<(String, String)> = step
        .table
        .as_ref()
        .expect("step must have a table of headers")
        .rows
        .iter()
        .map(|row: &Vec<String>| {
            let name = row
                .first()
                .expect("header row must have a name column")
                .clone();
            let value = row
                .get(1)
                .expect("header row must have a value column")
                .clone();
            (name, value)
        })
        .collect();
    send_request_and_record(world, headers).await;
}

#[when(expr = "{int} callers send requests to the surface sequentially")]
async fn sequential_requests_sent_to_surface(
    world: &mut SurfaceWorld,
    count: usize,
) {
    for _ in 0..count {
        send_request_and_record(world, Default::default()).await;
    }
}

#[when(expr = "{int} callers send requests to the surface concurrently")]
async fn concurrent_requests_sent_to_surface(
    world: &mut SurfaceWorld,
    count: usize,
) {
    ensure_gateway_running(world).await;

    let infra = world.infra.as_ref().unwrap();
    let url = format!("http://127.0.0.1:{}{}/foo", infra.gateway_port, world.surface_config.route);
    let body = build_request_body(&world.surface_config.protocol);

    let handles: Vec<_> = (0..count)
        .map(|_| {
            let url = url.clone();
            let body = body.clone();
            tokio::spawn(async move {
                reqwest::Client::new()
                    .post(&url)
                    .header("content-type", "application/json")
                    .json(&body)
                    .send()
                    .await
                    .expect("concurrent request failed")
                    .status()
                    .as_u16()
            })
        })
        .collect();

    let mut statuses = Vec::with_capacity(count);
    for handle in handles {
        statuses.push(
            handle
                .await
                .expect("task panicked"),
        );
    }

    record_mock_observation(world).await;
    // The caller response carries the first status that is not 200, so a
    // status assertion fails if any concurrent caller was refused.
    world.caller_response = statuses
        .iter()
        .copied()
        .find(|status| *status != 200)
        .or_else(|| statuses.first().copied())
        .map(|status| RecordedResponse {
            status,
            headers: Default::default(),
            body: serde_json::Value::Null,
        });
}

fn build_mcp_tool_call_with_valid_identity(tool_name: &str) -> serde_json::Value {
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "agentIdentity": build_mcp_agent_identity_payload()
        }),
    )
}

#[when(expr = "the caller invokes MCP tool {string} with a valid inbound identity payload in {string} metadata")]
async fn caller_sends_identity_in_metadata_location(
    world: &mut SurfaceWorld,
    tool_name: String,
    location: String,
) {
    let mut body = build_mcp_tool_call_with_valid_identity(&tool_name);
    match location.as_str() {
        "top-level" => {
            let metadata = body["params"]
                .as_object_mut()
                .unwrap()
                .remove("_meta")
                .unwrap();
            body["_meta"] = metadata;
        }
        "params._meta" => {}
        _ => panic!("unsupported metadata location '{location}'"),
    }
    send_json_request_and_record(world, body, vec![]).await;
}

fn build_mcp_tool_call_with_identity_field(
    tool_name: &str,
    field: &str,
    value: &str,
) -> serde_json::Value {
    let mut identity = build_mcp_agent_identity_payload();
    match field {
        "softwareInfo.name" => identity["softwareInfo"]["name"] = serde_json::Value::String(value.to_string()),
        other => panic!("unsupported MCP inbound identity field '{other}'"),
    }
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "agentIdentity": identity
        }),
    )
}

fn build_mcp_tool_call_with_identity_field_condition(
    tool_name: &str,
    field: &str,
    condition: &str,
) -> serde_json::Value {
    let mut identity = build_mcp_agent_identity_payload();
    match (field, condition) {
        ("softwareInfo.name", "missing") => {
            identity["softwareInfo"]
                .as_object_mut()
                .expect("softwareInfo must be an object")
                .remove("name");
        }
        ("softwareInfo.name", "the wrong type") => {
            identity["softwareInfo"]["name"] = serde_json::json!(42);
        }
        ("softwareInfo.name", "outside the configured constraint") => {
            identity["softwareInfo"]["name"] = serde_json::json!("outside-constraint");
        }
        other => panic!("unsupported MCP inbound identity field condition {other:?}"),
    }
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "agentIdentity": identity
        }),
    )
}

fn build_mcp_tool_call_with_identity_region(
    tool_name: &str,
    region: &str,
) -> serde_json::Value {
    let mut identity = build_mcp_agent_identity_payload();
    identity["region"] = serde_json::Value::String(region.to_string());
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "agentIdentity": identity
        }),
    )
}

pub(crate) async fn invoke_mcp_tool_with_identity_region(
    world: &mut SurfaceWorld,
    tool_name: &str,
    region: &str,
) {
    let body = build_mcp_tool_call_with_identity_region(tool_name, region);
    send_json_request_and_record(world, body, vec![]).await;
}

fn build_mcp_tool_call_with_valid_identity_and_unrelated_metadata(
    tool_name: &str,
    field: &str,
) -> serde_json::Value {
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "agentIdentity": build_mcp_agent_identity_payload(),
            field: "bdd-unrelated-metadata-alpha"
        }),
    )
}

fn build_mcp_tool_call_with_metadata_without_identity(tool_name: &str) -> serde_json::Value {
    build_mcp_tool_call_with_meta(
        tool_name,
        serde_json::json!({
            "traceId": "bdd-trace-alpha"
        }),
    )
}

#[when(expr = "the caller invokes MCP tool {string} with a valid inbound identity payload")]
async fn mcp_tool_call_with_valid_identity(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_tool_call_with_valid_identity(&tool_name);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with the same inbound identity and different non-identity fields")]
async fn mcp_tool_call_with_same_identity_and_different_non_identity_fields(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    invoke_mcp_tool_with_identity_region(world, &tool_name, "us-east-1").await;
}

#[when(
    expr = "the caller invokes MCP tool {string} with a valid inbound identity payload and unrelated MCP metadata field {string}"
)]
async fn mcp_tool_call_with_valid_identity_and_unrelated_metadata(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
) {
    let body = build_mcp_tool_call_with_valid_identity_and_unrelated_metadata(&tool_name, &field);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with a schema-invalid inbound identity payload")]
async fn mcp_tool_call_with_invalid_identity(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_schema_invalid_agent_identity_tool_call_body(&tool_name);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} without an inbound identity payload")]
async fn mcp_tool_call_without_identity(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_tool_call_without_meta(&tool_name);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "caller {string} invokes MCP tool {string} with a valid token")]
async fn caller_invokes_mcp_tool_with_valid_token_and_audit_recorded(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    caller_invokes_mcp_tool_with_valid_token(world, caller, tool_name).await;
    record_delegation_audit_trail(world).await;
}

pub(crate) async fn caller_invokes_mcp_tool_with_valid_token(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject_with_world_claims(world, &caller, serde_json::json!({}));
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![("authorization".to_string(), format!("Bearer {token}"))]).await;
}

pub(crate) async fn caller_invokes_mcp_tool_with_valid_api_key(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    ensure_gateway_running(world).await;
    let header = build_valid_api_key_source_auth_header(world);
    let body = build_mcp_tool_call_body(&tool_name, serde_json::json!({}));
    send_json_request_and_record(world, body, vec![header]).await;
}

#[when(expr = "caller {string} invokes MCP tool {string} with a valid token and a valid inbound identity payload")]
async fn caller_invokes_mcp_tool_with_valid_token_and_identity_and_audit_recorded(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    caller_invokes_mcp_tool_with_valid_token_and_identity(world, caller, tool_name).await;
    record_delegation_audit_trail(world).await;
}

pub(crate) async fn caller_invokes_mcp_tool_with_valid_token_and_identity(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject_with_world_claims(world, &caller, serde_json::json!({}));
    let body = build_mcp_tool_call_with_valid_identity(&tool_name);
    send_json_request_and_record(world, body, vec![("authorization".to_string(), format!("Bearer {token}"))]).await;
}

#[when(
    expr = "caller {string} invokes MCP tool {string} with a valid token and inbound identity field {string} set to {string}"
)]
pub(crate) async fn caller_invokes_mcp_tool_with_valid_token_and_identity_field(
    world: &mut SurfaceWorld,
    caller: String,
    tool_name: String,
    field: String,
    value: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject_with_world_claims(world, &caller, serde_json::json!({}));
    let body = build_mcp_tool_call_with_identity_field(&tool_name, &field, &value);
    send_json_request_and_record(world, body, vec![("authorization".to_string(), format!("Bearer {token}"))]).await;
}

#[when(expr = "the caller sends an MCP tool call with example identity field {string} set to {string}")]
async fn caller_sends_mcp_tool_call_with_example_identity_field(
    world: &mut SurfaceWorld,
    field: String,
    value: String,
) {
    let body = build_mcp_tool_call_with_identity_field("get_news", &field, &value);
    world.derived_identity_schema = Some(mcp_identity_schema_with_field(&field, false));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with inbound identity field {string} set to {string}")]
pub(crate) async fn caller_invokes_mcp_tool_with_identity_field(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
    value: String,
) {
    let body = build_mcp_tool_call_with_identity_field(&tool_name, &field, &value);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with inbound identity field {string} missing")]
async fn caller_invokes_mcp_tool_with_identity_field_missing(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
) {
    let body = build_mcp_tool_call_with_identity_field_condition(&tool_name, &field, "missing");
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "the caller invokes MCP tool {string} with inbound identity field {string} the wrong type")]
async fn caller_invokes_mcp_tool_with_identity_field_wrong_type(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
) {
    let body = build_mcp_tool_call_with_identity_field_condition(&tool_name, &field, "the wrong type");
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(
    expr = "the caller invokes MCP tool {string} with inbound identity field {string} outside the configured constraint"
)]
async fn caller_invokes_mcp_tool_with_identity_field_outside_constraint(
    world: &mut SurfaceWorld,
    tool_name: String,
    field: String,
) {
    let body =
        build_mcp_tool_call_with_identity_field_condition(&tool_name, &field, "outside the configured constraint");
    send_json_request_and_record(world, body, vec![]).await;
}

#[when(expr = "caller {string} asks the MCP surface for available tools with a valid token missing group {string}")]
async fn caller_asks_mcp_surface_for_available_tools_with_valid_token_missing_group(
    world: &mut SurfaceWorld,
    caller: String,
    _group: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject(get_jwt_source_auth_issuer(world), &caller, serde_json::json!({}));
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when(expr = "caller {string} asks the MCP surface for available tools with a valid token containing group {string}")]
async fn caller_asks_mcp_surface_for_available_tools_with_named_valid_token_containing_group(
    world: &mut SurfaceWorld,
    caller: String,
    group: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_subject(
        get_jwt_source_auth_issuer(world),
        &caller,
        serde_json::json!({ "groups": [group] }),
    );
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when(expr = "the caller asks the MCP surface for available tools with a token from an untrusted issuer")]
async fn caller_asks_mcp_surface_for_available_tools_with_untrusted_issuer(world: &mut SurfaceWorld) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_issuer_with_audience(
        "https://untrusted-issuer.example.test".to_string(),
        caller_token_audience(world),
    );
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when(expr = "the caller asks the MCP surface for available tools with a token outside JWT audience {string}")]
async fn caller_asks_mcp_surface_for_available_tools_with_outside_audience(
    world: &mut SurfaceWorld,
    audience: String,
) {
    ensure_gateway_running(world).await;
    let token = create_valid_jwt_for_issuer_with_audience(
        get_jwt_source_auth_issuer(world),
        serde_json::json!(format!("{audience}-other")),
    );
    ask_mcp_surface_for_available_tools_with_headers(
        world,
        vec![("authorization".to_string(), format!("Bearer {}", token))],
    )
    .await;
}

#[when(expr = "the caller invokes MCP tool {string} with MCP metadata but no inbound identity field")]
async fn build_mcp_tool_call_with_meta_without_identity(
    world: &mut SurfaceWorld,
    tool_name: String,
) {
    let body = build_mcp_tool_call_with_metadata_without_identity(&tool_name);
    send_json_request_and_record(world, body, vec![]).await;
}

#[when("the caller sends a malformed MCP request")]
async fn mcp_malformed_request_sent(world: &mut SurfaceWorld) {
    send_raw_string_request_and_record(world, "{\"jsonrpc\":", "application/json").await;
}

#[when("the caller sends a batch of modern MCP tool catalog requests")]
async fn mcp_modern_batch_sent(world: &mut SurfaceWorld) {
    let batch = serde_json::Value::Array(vec![
        build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-batch-first"), &McpVersion::Modern, true),
        build_modern_mcp_list_tools_body(serde_json::json!("modern-mcp-batch-second"), &McpVersion::Modern, true),
    ]);
    send_json_request_and_record(world, batch, modern_mcp_request_headers(&McpVersion::Modern, "tools/list")).await;
}

#[when("the caller sends a legacy batch of MCP tool catalog requests")]
async fn mcp_legacy_batch_sent(world: &mut SurfaceWorld) {
    let batch = serde_json::Value::Array(vec![
        build_mcp_list_tools_body_with_id(serde_json::json!("mcp-batch-first")),
        build_mcp_list_tools_body_with_id(serde_json::json!("mcp-batch-second")),
    ]);
    send_json_request_and_record(world, batch, vec![]).await;
}

#[when(expr = "the caller asks the MCP surface for available tools with header {string} set to {string}")]
async fn caller_asks_mcp_surface_with_header(
    world: &mut SurfaceWorld,
    header: String,
    value: String,
) {
    ask_mcp_surface_for_available_tools_with_headers(world, vec![(header, value)]).await;
}

#[when("the caller sends an MCP request without a method")]
async fn mcp_request_without_method_sent(world: &mut SurfaceWorld) {
    let body = build_mcp_request_without_method_body(serde_json::json!("mcp-missing-method"));
    send_json_request_and_record(world, body, vec![]).await;
}

#[when("the caller answers a request from the MCP server")]
async fn mcp_client_answer_sent(world: &mut SurfaceWorld) {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": "server-request-1", "result": {"roots": []}});
    send_json_request_and_record(world, body, vec![]).await;
}

#[when("the caller sends an MCP notification")]
async fn mcp_notification_sent(world: &mut SurfaceWorld) {
    let body = build_mcp_initialized_notification_body();
    send_json_request_and_record(world, body, vec![]).await;
}

pub async fn start_mock_agents(world: &mut SurfaceWorld) {
    let fixtures = world
        .actors
        .targets()
        .iter()
        .map(|(key, target)| {
            target
                .fixture
                .as_ref()
                .unwrap_or_else(|| panic!("target '{}' fixture must be present", key))
                .clone()
        })
        .collect::<Vec<_>>();

    let fixtures_to_start = fixtures
        .iter()
        .filter(|fixture| {
            !world
                .runtimes
                .targets
                .contains_key(&fixture.key)
        })
        .collect::<Vec<_>>();

    for fixture in fixtures_to_start {
        debug_line(world, &format!("starting mock target '{}'", fixture.key));

        {
            world
                .runtimes
                .reserved_ports
                .get_mut(&fixture.port)
                .unwrap_or_else(|| {
                    panic!("reserved port '{}' for target '{}' must be present", fixture.port, fixture.key)
                })
                .release_listener();
        }

        let mock_agent_server = MockServer::start_server_with_fixture(fixture.clone()).await;
        world
            .runtimes
            .targets
            .insert(fixture.key.clone(), mock_agent_server);
        world
            .runtimes
            .reserved_ports
            .remove(&fixture.port);
    }
}

async fn start_gateways(world: &mut SurfaceWorld) {
    let fixtures = world
        .actors
        .gateway_instances()
        .iter()
        .map(|(key, target)| {
            target
                .fixture
                .as_ref()
                .unwrap_or_else(|| panic!("target '{}' fixture must be present", key))
                .clone()
        })
        .map(|mut fixture| {
            if world
                .surface_config
                .audit_log_keeps_every_event
            {
                fixture.settings = Some(crate::bdd_support::admin_client::audit_log_keeping_every_event());
            }
            fixture
        })
        .collect::<Vec<_>>();
    let fixtures_to_start = fixtures
        .iter()
        .filter(|fixture| {
            !world
                .runtimes
                .gateway_instances
                .contains_key(&fixture.key)
        })
        .collect::<Vec<_>>();

    for fixture in fixtures_to_start {
        debug_line(world, &format!("starting gateway '{}'", fixture.key));
        let inbound_port = fixture.gateway_port;
        let outbound_port = fixture.outbound_listener_port;

        {
            world
                .runtimes
                .reserved_ports
                .get_mut(&inbound_port)
                .unwrap_or_else(|| {
                    panic!("reserved port '{}' for target '{}' must be present", inbound_port, fixture.key)
                })
                .release_listener();
        }

        if let Some(outbound_listener_port) = outbound_port {
            world
                .runtimes
                .reserved_ports
                .get_mut(&outbound_listener_port)
                .expect("reserved outbound port must be present")
                .release_listener();
        }

        let gateway = fixture.start_gateway().await;
        world
            .runtimes
            .gateway_instances
            .insert(fixture.key.clone(), gateway);

        world
            .runtimes
            .reserved_ports
            .remove(&inbound_port);
        if let Some(outbound_listener_port) = outbound_port {
            world
                .runtimes
                .reserved_ports
                .remove(&outbound_listener_port);
        }
    }
}

async fn setup_bootstrapped(world: &mut SurfaceWorld) {
    debug_line(world, &format!("world state at start of before setup is bootstrapped: {:#?}", world));
    if world.debug {
        let log_path = world
            .temp_dir
            .as_ref()
            .join("world.log");
        let log_path = log_path
            .to_str()
            .expect("log path must be valid UTF-8");
        log_to_file(log_path, &format!("{:#?}", world));
    }

    start_mock_agents(world).await;
    start_gateways(world).await;

    debug_line(world, &format!("world state after setup is bootstrapped: {:#?}", world));
}

/// Send an A2A request with a specific JSON-RPC method name to a surface path, so a
/// scenario can drive the v0.3 slash-form and the v1.0 PascalCase spelling of the
/// same operation and observe what policy sees.
#[when(expr = "the caller sends A2A method {string} to the surface path {string} in gateway {string}")]
async fn request_with_method_sent_to_surface_path_in_gateway(
    world: &mut SurfaceWorld,
    method: String,
    path: String,
    gateway_key: String,
) {
    ensure_gateway_running(world).await;
    let mut body = build_request_body("a2a");
    body["method"] = serde_json::json!(method);
    let gateway_port = world
        .actors
        .gateway_instance(&gateway_key)
        .expect("Gateway must be present")
        .fixture
        .clone()
        .expect("Fixture must be present")
        .gateway_port;

    let url = format!("http://127.0.0.1:{}{}", gateway_port, path);

    world.sent_body = Some(body.clone());

    let client = reqwest::Client::new();
    let response = post_json(&client, &url, &body, &[])
        .await
        .expect("send request to gateway");

    record_caller_response(world, response);
}

#[when(expr = "the caller sends A2A request to the surface path {string} in gateway {string}")]
async fn request_sent_to_surface_path_in_gateway(
    world: &mut SurfaceWorld,
    path: String,
    gateway_key: String,
) {
    ensure_gateway_running(world).await;
    let body = build_request_body("a2a");
    let gateway_port = world
        .actors
        .gateway_instance(&gateway_key)
        .expect("Gateway must be present")
        .fixture
        .clone()
        .expect("Fixture must be present")
        .gateway_port;

    let url = format!("http://127.0.0.1:{}{}", gateway_port, path);

    world.sent_body = Some(body.clone());

    let client = reqwest::Client::new();
    let response = post_json(&client, &url, &body, &[])
        .await
        .expect("send request to gateway");

    record_caller_response(world, response);
}

/// Reads the next JSON-RPC message from the open MCP response stream,
/// skipping SSE comments. `Ok(None)` means the stream ended; `Err` means
/// nothing new arrived within `wait` or the stream failed.
async fn next_mcp_stream_message(
    world: &mut SurfaceWorld,
    wait: std::time::Duration,
) -> Result<Option<serde_json::Value>, ()> {
    loop {
        if let Some(end) = world
            .mcp_stream_buffer
            .find("\n\n")
        {
            let event: String = world
                .mcp_stream_buffer
                .drain(..end + 2)
                .collect();
            let data: Vec<&str> = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect();
            if data.is_empty() {
                continue;
            }
            let data = data.join("\n");
            return Ok(Some(serde_json::from_str(&data).unwrap_or(serde_json::Value::String(data))));
        }
        let Some(stream) = world.mcp_stream.as_mut() else {
            return Ok(None);
        };
        match tokio::time::timeout(wait, stream.chunk()).await {
            Ok(Ok(Some(chunk))) => world
                .mcp_stream_buffer
                .push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Ok(None)) => return Ok(None),
            Ok(Err(_)) | Err(_) => return Err(()),
        }
    }
}

/// Reads a streamed tool call to its end the way a caller does: the first
/// message, then, once the MCP server is let finish the tool, the final
/// response and the end of the stream.
async fn read_progress_then_final_response(world: &mut SurfaceWorld) {
    let wait = std::time::Duration::from_secs(10);
    let progress = next_mcp_stream_message(world, wait)
        .await
        .ok()
        .flatten();
    let mock = &world
        .infra
        .as_ref()
        .expect("scenario infrastructure")
        .mock;
    world.mcp_progress_before_completion = progress.is_some() && !mock.stream_completed().await;
    world.mcp_stream_progress = progress;
    mock.release_stream().await;
    if let Ok(Some(complete)) = next_mcp_stream_message(world, wait).await {
        world
            .caller_response
            .as_mut()
            .expect("caller response")
            .body = complete;
        world.mcp_stream_closed_after_final =
            matches!(next_mcp_stream_message(world, std::time::Duration::from_secs(5)).await, Ok(None));
    }
    world.mcp_stream = None;
    record_mock_observation(world).await;
}

/// Sends a modern `tools/call`. A tool that reports progress is read to its
/// end; a quiet tool's response stays open for the caller to close.
pub(crate) async fn send_modern_mcp_tool_call(
    world: &mut SurfaceWorld,
    tool_name: &str,
    protocol_version: &McpVersion,
    extra_headers: Vec<(String, String)>,
) {
    use crate::bdd_support::mock_server::MockStream;

    let body = crate::bdd_support::json_rpc::build_modern_mcp_tool_call_body(
        serde_json::json!("bdd-modern-call"),
        tool_name,
        protocol_version,
    );
    let mut headers = modern_mcp_request_headers(protocol_version, "tools/call");
    headers.push(("Mcp-Name".to_string(), tool_name.to_string()));
    headers.extend(extra_headers);
    let stream = world
        .collaborator_target(PRIMARY_COLLABORATOR_KEY)
        .configured_response
        .stream;
    if !matches!(stream, MockStream::ProgressThenRelease | MockStream::Quiet) {
        send_json_request_and_record(world, body, headers).await;
        return;
    }
    ensure_gateway_running(world).await;
    let url = format!(
        "http://127.0.0.1:{}{}/foo",
        world
            .infra
            .as_ref()
            .unwrap()
            .gateway_port,
        world.surface_config.route
    );
    world.sent_body = Some(body.clone());
    let mut request = reqwest::Client::new()
        .post(&url)
        .header("content-type", "application/json")
        .json(&body);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .expect("send modern MCP request to gateway");
    world.caller_response = Some(RecordedResponse {
        status: response.status().as_u16(),
        headers: collect_headers(response.headers()),
        body: serde_json::Value::Null,
    });
    world.mcp_stream = Some(response);
    world
        .mcp_stream_buffer
        .clear();
    world.mcp_stream_progress = None;
    world.mcp_progress_before_completion = false;
    world.mcp_stream_closed_after_final = false;
    if stream == MockStream::ProgressThenRelease {
        read_progress_then_final_response(world).await;
    }
}

#[when(expr = "the caller invokes MCP tool {string} using protocol version {string} without a protocol session")]
async fn caller_invokes_modern_mcp_tool(
    world: &mut SurfaceWorld,
    tool_name: String,
    protocol_version: String,
) {
    send_modern_mcp_tool_call(world, &tool_name, &McpVersion::from(protocol_version.as_str()), Vec::new()).await;
}

#[when(expr = "the caller invokes MCP tool {string} using protocol version {string} with Origin {string}")]
async fn caller_invokes_modern_mcp_tool_with_origin(
    world: &mut SurfaceWorld,
    tool_name: String,
    protocol_version: String,
    origin: String,
) {
    send_modern_mcp_tool_call(
        world,
        &tool_name,
        &McpVersion::from(protocol_version.as_str()),
        vec![("Origin".to_string(), origin)],
    )
    .await;
}

#[when("the caller closes the MCP response stream")]
fn caller_closes_mcp_response_stream(world: &mut SurfaceWorld) {
    let stream = world
        .mcp_stream
        .take()
        .expect("setup failed: the caller has no open MCP response stream to close");
    drop(stream);
}
