//! Surface-native config writer for the g2g harness.
//!
//! Writes a complete on-disk gateway config (config.toml + gateway.json +
//! `_storage/agent_surfaces/*.json` + secrets + OPA policy definitions) for a
//! single gateway process. Unlike `surface_bdd`'s writer this supports
//! MULTIPLE surfaces per gateway and the full G2G surface vocabulary:
//! `fabric://` targets, target auth, caller (source) auth, surface-level
//! inbound OPA policy, and MCP proxy target endpoints.

use std::path::Path;

use crate::bdd_support::config::DEFAULT_HEADER_METADATA_EXTENSION_URI;
use crate::bdd_support::config::agent_surface::AgentSurfaceFixture;
use crate::bdd_support::config::config_tree::{
    CredentialProviderFixture, GatewayBootstrapFixture, PolicyDefinitionFixture, SecretFixture,
    write_gateway_config_tree,
};
use crate::bdd_support::config::fabric_surface_fixture::{ServiceCredentialSpec, SourceAuthSpec, SurfaceSpec};
use crate::bdd_support::config::gateway_bootstrap::GatewayBootstrapSurface;
use crate::bdd_support::config::modern_consent;
use crate::bdd_support::config::policy_definitions::{
    PolicyDefinitionFixtureKind, inbound_policy_definition_id, policy_definition_id as kinded_policy_definition_id,
};
use crate::bdd_support::config::single_surface_writer::{target_auth_provider_fixture, target_auth_provider_secrets};
use crate::bdd_support::config::source_auth::api_key_source_auth_method_json;
use crate::bdd_support::config::target_auth::{
    TARGET_AUTH_PROVIDER_ID, credential_provider_target_auth_json, static_secret_target_auth_json,
};

const A2A_PROXY_DIRECT_LINE_SECRET_VALUE: &str = "g2g-bdd-direct-line-secret-value";

/// The issuer of the JWTs callers present to an Access Point with `caller_jwt_audience`.
pub const CALLER_JWT_ISSUER: &str = "https://callers.g2g-bdd.example";

const CALLER_JWT_STRATEGY_ID: &str = "g2g-bdd-callers";

/// The verification strategy for [`CALLER_JWT_ISSUER`], holding the shared BDD key.
fn write_caller_jwt_strategy(base_dir: &Path) {
    let strategies_dir = base_dir.join("_storage/jwt_verification_strategies");
    std::fs::create_dir_all(&strategies_dir).unwrap();
    let strategy = serde_json::json!({
        "id": CALLER_JWT_STRATEGY_ID,
        "name": "g2g BDD callers",
        "expected_issuer": CALLER_JWT_ISSUER,
        "jwks_source": { "type": "static", "jwks": [crate::bdd_support::jwt::public_jwk()] },
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    });
    std::fs::write(
        strategies_dir.join(format!("{CALLER_JWT_STRATEGY_ID}.json")),
        serde_json::to_string_pretty(&strategy).unwrap(),
    )
    .unwrap();
}

/// How a gateway's DIDs and DIDComm envelopes differ from the harness default.
#[derive(Debug, Clone, Default)]
pub struct DidcommPlan {
    /// `did.key_agreement_algorithm`, e.g. `mlkem1024`; the default key agreement when `None`.
    pub key_agreement_algorithm: Option<&'static str>,
    /// `did.refuse_didcomm_downgrade`.
    pub refuse_downgrade: bool,
    /// `did.signing_key_algorithm`, e.g. `mldsa87`; the harness default when `None`.
    pub signing_key_algorithm: Option<&'static str>,
    /// `did.require_didcomm_signature`.
    pub require_signature: bool,
}

/// Apply `plan` to the `gateway.json` that [`write_fabric_gateway_config`] wrote. Its
/// Connection Points are `did:webvh` DIDs, so the gateway also serves their DID logs.
pub fn write_didcomm_settings(
    base_dir: &Path,
    plan: &DidcommPlan,
) {
    let path = base_dir.join("gateway.json");
    let mut gateway: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    if let Some(algorithm) = plan.key_agreement_algorithm {
        gateway["did"]["key_agreement_algorithm"] = serde_json::json!(algorithm);
    }
    if plan.refuse_downgrade {
        gateway["did"]["refuse_didcomm_downgrade"] = serde_json::json!(true);
    }
    if let Some(algorithm) = plan.signing_key_algorithm {
        gateway["did"]["signing_key_algorithm"] = serde_json::json!(algorithm);
    }
    if plan.require_signature {
        gateway["did"]["require_didcomm_signature"] = serde_json::json!(true);
    }
    gateway["routes"]["connection-points"] =
        serde_json::json!({ "type": "connection_point", "prefix": "/connection-points" });
    std::fs::write(&path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();
}

/// Write the full config tree for one gateway listening on `gateway_port` and
/// exposing `surfaces`.
pub fn write_fabric_gateway_config(
    base_dir: &Path,
    gateway_port: u16,
    outbound_listener_port: Option<u16>,
    surfaces: &[SurfaceSpec],
) {
    let listen_address = format!("http://localhost:{gateway_port}");

    let bootstrap_surfaces = surfaces
        .iter()
        .map(|surface| {
            GatewayBootstrapSurface::new(surface.surface_id.clone(), surface.surface_id.clone(), surface.route.clone())
        })
        .collect::<Vec<_>>();
    let mut config_tree = GatewayBootstrapFixture::new(gateway_port, "identity", bootstrap_surfaces, "");
    config_tree.outbound_listener_port = outbound_listener_port;

    for surface in surfaces {
        config_tree
            .agent_surfaces
            .insert(
                surface.surface_id.clone(),
                build_surface_fixture(surface, &listen_address, outbound_listener_port),
            );
        config_tree.secrets.extend(
            secret_fixtures(surface)
                .into_iter()
                .map(|secret| (secret.id.clone(), secret)),
        );
        config_tree.policies.extend(
            policy_fixtures(surface)
                .into_iter()
                .map(|policy| (policy.id.clone(), policy)),
        );
        if let Some(proxy) = &surface.mcp_proxy {
            config_tree
                .mcp_proxies
                .insert(proxy.proxy_id.clone(), proxy.clone());
        }
        if let Some(proxy) = &surface.a2a_proxy {
            config_tree
                .a2a_proxies
                .insert(proxy.proxy_id.clone(), proxy.clone());
        }
        if let Some(provider) = &surface.target_auth_provider {
            let replaced = config_tree
                .credential_providers
                .insert(TARGET_AUTH_PROVIDER_ID.to_string(), target_auth_provider_fixture(provider));
            assert!(replaced.is_none(), "only one surface per gateway may authenticate with the credential provider");
        }
        if let Some(service) = &surface.service_credential {
            config_tree
                .credential_providers
                .insert(service.provider_id.clone(), service_credential_provider_fixture(service));
        }
    }

    write_gateway_config_tree(base_dir, &config_tree, true);
    if surfaces
        .iter()
        .any(|surface| {
            surface
                .caller_jwt_audience
                .is_some()
        })
    {
        write_caller_jwt_strategy(base_dir);
    }
}

/// Deterministic policy-definition id derived from the surface id.
pub fn policy_definition_id(surface_id: &str) -> String {
    inbound_policy_definition_id(surface_id)
}

/// Deterministic surface request policy (`target.policy`) id for a surface.
fn target_policy_definition_id(surface_id: &str) -> String {
    format!("{surface_id}-target-request-policy")
}

/// Deterministic transit-level (outbound) policy-definition id for a surface.
pub fn transit_policy_definition_id(surface_id: &str) -> String {
    kinded_policy_definition_id(surface_id, PolicyDefinitionFixtureKind::TransitShared)
}

fn secret_fixtures(surface: &SurfaceSpec) -> Vec<SecretFixture> {
    let mut secrets = Vec::new();
    let transit_source_auth = surface
        .transit_points
        .iter()
        .filter_map(|tp| tp.source_auth.as_ref());
    for source_auth in surface
        .source_auth
        .iter()
        .chain(transit_source_auth)
    {
        let SourceAuthSpec::ApiKey { secret_id, valid_key, .. } = source_auth;
        secrets.push(SecretFixture::new(secret_id, valid_key));
    }
    if let Some(target_auth) = &surface.target_auth
        && let Some(secret_value) = &target_auth.secret_value
    {
        secrets.push(SecretFixture::new(&target_auth.secret_id, secret_value));
    }
    if let Some(response_auth) = &surface.response_auth {
        secrets.push(SecretFixture::new(&response_auth.secret_id, &response_auth.secret_value));
    }
    if let Some(provider) = &surface.target_auth_provider {
        secrets.extend(target_auth_provider_secrets(provider));
    }
    if let Some(service) = &surface.service_credential {
        secrets.push(SecretFixture::new(service_credential_secret_id(service), SERVICE_CREDENTIAL_VALUE));
    }
    if let Some(proxy) = &surface.a2a_proxy {
        secrets.push(SecretFixture::new(&proxy.secret_id, A2A_PROXY_DIRECT_LINE_SECRET_VALUE));
    }
    secrets
}

/// The API key a service credential provider sends to the Target.
pub const SERVICE_CREDENTIAL_VALUE: &str = "bdd-service-api-key";

fn service_credential_secret_id(service: &ServiceCredentialSpec) -> String {
    format!("{}-api-key", service.provider_id)
}

fn service_credential_provider_fixture(service: &ServiceCredentialSpec) -> CredentialProviderFixture {
    let now = chrono::Utc::now();
    CredentialProviderFixture {
        id: service.provider_id.clone(),
        tenant_id: None,
        name: service.provider_id.clone(),
        provider_id: service.provider_id.clone(),
        provider_type: "api_key".to_string(),
        authorization_endpoint: None,
        token_endpoint: None,
        client_id_secret_ref: None,
        client_secret_secret_ref: None,
        default_scopes: Vec::new(),
        callback_path: String::new(),
        callback_url: None,
        token_refresh_enabled: false,
        api_key_secret_ref: Some(service_credential_secret_id(service)),
        authorization_response_issuer: None,
        max_consent_age_secs: None,
        jwt_settings: None,
        consent_confirmation: None,
        created_at: now,
        updated_at: now,
    }
}

fn policy_fixtures(surface: &SurfaceSpec) -> Vec<PolicyDefinitionFixture> {
    let mut policies = Vec::new();
    if let Some(rego) = &surface.inbound_policy_rego {
        policies.push(PolicyDefinitionFixture::new(
            policy_definition_id(&surface.surface_id),
            "g2g BDD inbound policy",
            rego,
        ));
    }
    if let Some(rego) = &surface.target_policy_rego {
        policies.push(PolicyDefinitionFixture::new(
            target_policy_definition_id(&surface.surface_id),
            "g2g BDD surface request policy",
            rego,
        ));
    }
    if let Some(rego) = &surface.transit_policy_rego {
        policies.push(PolicyDefinitionFixture::new(
            transit_policy_definition_id(&surface.surface_id),
            "g2g BDD transit (outbound) policy",
            rego,
        ));
    }
    if let Some(policy) = &surface.mcp_tool_policy {
        policies.push(PolicyDefinitionFixture::new(
            &policy.policy_definition_id,
            format!("BDD {}", policy.policy_definition_id),
            &policy.rego,
        ));
    }
    policies
}

fn build_surface_fixture(
    surface: &SurfaceSpec,
    listen_address: &str,
    outbound_listener_port: Option<u16>,
) -> AgentSurfaceFixture {
    let mut fixture = AgentSurfaceFixture::new(
        surface.surface_id.clone(),
        surface.surface_id.clone(),
        format!("g2g BDD surface {}", surface.surface_id),
        listen_address,
        surface.route.clone(),
        surface.protocol.clone(),
        surface
            .target_endpoint
            .clone(),
    );

    if let Some(source_auth) = &surface.source_auth {
        let SourceAuthSpec::ApiKey { header_name, secret_id, .. } = source_auth;
        fixture = fixture.with_caller_auth_method(api_key_source_auth_method_json(header_name, secret_id));
    }
    if let Some(audience) = &surface.caller_jwt_audience {
        fixture = fixture.with_caller_auth_method(serde_json::json!({
            "type": "jwt_bearer",
            "jwt_verification_strategy_id": CALLER_JWT_STRATEGY_ID,
            "audiences": [audience],
        }));
    }
    if surface.legacy_access_point {
        fixture = fixture.with_legacy_access_point();
    }
    if let Some(public) = surface.access_point_public {
        fixture = fixture.with_public(public);
    }

    if surface
        .target_policy_rego
        .is_some()
    {
        fixture = fixture.with_target_policy_definition_id(target_policy_definition_id(&surface.surface_id));
    }
    if let Some(path) = &surface.agent_card_path {
        fixture = fixture.with_agent_card_path(path);
    }

    if surface
        .inbound_policy_rego
        .is_some()
    {
        fixture = fixture.with_inbound_policy_definition_id(policy_definition_id(&surface.surface_id));
    }

    if surface.managed_identity {
        let schema = crate::bdd_support::config::managed_identity::default_identity_payload_schema();
        // A request through an MCP Transit Point is validated wrapped under
        // its `meta_field`; an answer's identity is read unwrapped.
        let calls_out_over_mcp = surface
            .transit_points
            .iter()
            .any(|tp| tp.protocol == "mcp");
        let schema = if calls_out_over_mcp {
            serde_json::json!({
                "type": "object",
                "properties": { "agentIdentity": schema },
                "required": ["agentIdentity"]
            })
        } else {
            schema
        };
        fixture = fixture.with_target_identity_injection(
            crate::bdd_support::config::managed_identity::target_identity_injection_json(&schema),
        );
    }
    if let Some(did) = &surface.fixed_managed_identity {
        fixture = fixture.with_identity_slot("protected", serde_json::json!({ "type": "static", "did": did }));
    }
    if surface.inbound_identity_from_api_key {
        fixture = fixture.with_identity_slot("inbound", serde_json::json!({ "type": "from_api_key" }));
    }
    if let Some(proxy) = &surface.mcp_proxy {
        fixture = fixture.with_mcp_proxy_id(proxy.proxy_id.clone());
    }
    if let Some(proxy) = &surface.a2a_proxy {
        fixture = fixture.with_a2a_proxy_id(proxy.proxy_id.clone());
    }
    if surface.protocol == "mcp" {
        // An MCP endpoint checks Origin, so it accepts the gateway's own
        // origin under both loopback names callers use.
        let loopback = listen_address.replacen("localhost", "127.0.0.1", 1);
        let mut mcp_http = serde_json::json!({ "allowed_origins": [listen_address, loopback] });
        if surface
            .delegated_credentials
            .is_some()
        {
            mcp_http["authorization"] = modern_consent::access_point_authorization(&surface.route);
        }
        fixture = fixture.with_mcp_http(mcp_http);
    }
    if let Some(provider_id) = &surface.delegated_credentials {
        fixture = fixture
            .with_outbound_credential(modern_consent::outbound_credential(provider_id))
            .with_identity_slot(
                "inbound",
                serde_json::json!({ "type": "static", "did": modern_consent::CALLER_AGENT_DID }),
            );
    }
    if let Some(service) = &surface.service_credential {
        fixture = fixture.with_outbound_credential(serde_json::json!({
            "credential_provider_id": service.provider_id,
            "scopes": [],
            "required_for": "all",
            "consent_mode": "on_demand",
            "inject_as": { "type": "custom_header", "name": service.header_name, "format": "{value}" },
        }));
    }
    if let Some(target_auth) = &surface.target_auth {
        fixture = fixture.with_target_auth(static_secret_target_auth_json(
            &target_auth.secret_id,
            &target_auth.header_name,
            &target_auth.header_format,
            &target_auth.fallback,
        ));
    }
    if let Some(provider) = &surface.target_auth_provider {
        fixture =
            fixture.with_target_auth(credential_provider_target_auth_json(TARGET_AUTH_PROVIDER_ID, &provider.fallback));
    }
    if let Some(response_auth) = &surface.response_auth {
        fixture = fixture.with_target_response_auth(response_auth.setting());
    }
    if let Some(policy) = &surface.mcp_tool_policy {
        fixture = fixture.with_mcp_tool_policy(&policy.allowed_tool, &policy.policy_definition_id);
    }
    if !surface
        .transit_points
        .is_empty()
    {
        let points = surface
            .transit_points
            .iter()
            .map(|tp| {
                let mut point = serde_json::json!({
                    "name": tp.alias,
                    "alias": tp.alias,
                    "target_endpoint": tp.target_endpoint,
                    "protocol": tp.protocol,
                    "require_transit_token": tp.require_transit_token,
                });
                if let Some(SourceAuthSpec::ApiKey { header_name, secret_id, .. }) = &tp.source_auth {
                    point["source_auth"] = api_key_source_auth_method_json(header_name, secret_id);
                } else if !tp.require_transit_token {
                    point["allow_unauthenticated_callers"] = serde_json::json!(true);
                }
                // A Transit Point only mints the surface's managed identity
                // into its outbound request when its own inject_vp is on.
                if surface.managed_identity {
                    point["identity_injection"] = serde_json::json!({ "inject_vp": true });
                }
                if !tp
                    .bound_caller_claims
                    .is_empty()
                {
                    point["workload_binding"] = serde_json::json!({
                        "enabled": true,
                        "caller_source": "transit_token",
                        "caller_context_fields": tp.bound_caller_claims,
                    });
                    if surface.managed_identity {
                        point["managed_identity"] =
                            crate::bdd_support::config::managed_identity::transit_point_managed_identity_json(
                                &crate::bdd_support::config::managed_identity::default_identity_payload_schema(),
                            );
                    }
                }
                // Pin a `fabric://` Transit Point to the gateway's outbound
                // listener, as the dashboard persists it.
                if let (true, Some(port)) = (
                    tp.target_endpoint
                        .starts_with("fabric://"),
                    outbound_listener_port,
                ) {
                    point["listen_address"] = serde_json::json!(format!("http://localhost:{port}"));
                }
                if !tp
                    .header_metadata_mapping
                    .headers
                    .is_empty()
                {
                    point["header_metadata_mapping"] = serde_json::json!({
                        "extension_uri": DEFAULT_HEADER_METADATA_EXTENSION_URI,
                        "strip_mapped_headers": tp.header_metadata_mapping.strip_mapped_headers,
                        "headers": tp.header_metadata_mapping.headers.iter().map(|row| {
                            serde_json::json!({
                                "header": &row.header,
                                "field": &row.field,
                            })
                        }).collect::<Vec<_>>()
                    });
                }
                if let Some(fields) = &tp.managed_identity_fields {
                    let mut properties = serde_json::Map::new();
                    for field in fields {
                        properties.insert(field.clone(), serde_json::json!({ "type": "string", "x-identity": true }));
                    }
                    point["managed_identity"] = serde_json::json!({
                        "type": "payload_extraction",
                        "extension_uri": DEFAULT_HEADER_METADATA_EXTENSION_URI,
                        "meta_field": "agentIdentity",
                        "fields": fields,
                        "json_schema": {
                            "type": "object",
                            "properties": properties,
                            "required": fields,
                        }
                    });
                    point["identity_injection"] = serde_json::json!({
                        "inject_vp": true,
                    });
                }
                if tp.identity_from_caller_api_key {
                    point["managed_identity"] = serde_json::json!({ "type": "from_api_key" });
                    point["identity_injection"] = serde_json::json!({ "inject_vp": true });
                }
                point
            })
            .collect::<Vec<_>>();
        let mut transit = serde_json::json!({
            "points": points,
        });
        if let Some(port) = outbound_listener_port {
            transit["outbound_listen_address"] = serde_json::json!(format!("http://localhost:{port}"));
        }
        if surface
            .transit_policy_rego
            .is_some()
        {
            transit["opa_policy_definition_id"] = serde_json::json!(transit_policy_definition_id(&surface.surface_id));
        }
        fixture = fixture.with_transit(transit);
    }

    fixture
}
