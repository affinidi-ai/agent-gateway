use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::bdd_support::config::DEFAULT_HEADER_METADATA_EXTENSION_URI;
use crate::bdd_support::config::a2a_proxy::A2aProxyFixture;
use crate::bdd_support::config::agent_surface::AgentSurfaceFixture;
use crate::bdd_support::config::api_keys::{UnreadableKeyFolders, write_unloadable_api_key_fixture};
use crate::bdd_support::config::config_tree::{
    ApiKeyProviderFixture, CredentialProviderFixture, GatewayBootstrapFixture, JwtVerificationStrategyFixture,
    PolicyDefinitionFixture, SecretFixture, write_gateway_config_tree,
};
use crate::bdd_support::config::gateway_bootstrap::GatewayBootstrapSurface;
use crate::bdd_support::config::mcp_proxy::McpProxyFixture;
use crate::bdd_support::config::single_surface_fixture::{
    CredentialProviderKind, DelegatedCredentialInjection, DidWebVhIdentityFixture, GatewayPrefixFixture,
    PROTECTED_RESOURCE_PUBLIC_ORIGIN, SurfaceConfigBuilder, SurfaceSourceAuthConfig, SurfaceTargetAuthProviderConfig,
    SurfaceTransitPointConfig, TargetAuthProviderGrant,
};
use crate::bdd_support::config::target_auth::{
    TARGET_AUTH_CLIENT_ID_SECRET, TARGET_AUTH_CLIENT_ID_VALUE, TARGET_AUTH_CLIENT_SECRET_SECRET,
    TARGET_AUTH_CLIENT_SECRET_VALUE, TARGET_AUTH_JWT_ISSUER, TARGET_AUTH_PROVIDER_ID, TARGET_AUTH_PROVIDER_SCOPE,
    TARGET_AUTH_SIGNING_KEY_SECRET, credential_provider_target_auth_json, static_secret_target_auth_json,
    target_auth_service_account_key_file, target_auth_signing_key,
};
use crate::bdd_support::oidc::{OIDC_CLIENT_ID, OIDC_CLIENT_SECRET};

/// The secret ID of the consent confirmation login client's secret.
const CONSENT_CONFIRMATION_CLIENT_ID: &str = "bdd-consent-confirmation-client-id";
const CONSENT_CONFIRMATION_CLIENT_SECRET: &str = "bdd-consent-confirmation-client-secret";

struct SingleSurfaceOptions<'a> {
    outbound: Option<(u16, &'a HashMap<String, String>)>,
    affinidi_terms_url: Option<&'a str>,
}

pub fn write_single_surface_config(
    base_dir: &Path,
    gateway_port: u16,
    mock_url: &str,
    surface_config: &SurfaceConfigBuilder,
    jwks_fixture: Option<&JwksFiles>,
) {
    write_single_surface_config_inner(
        base_dir,
        gateway_port,
        mock_url,
        surface_config,
        jwks_fixture,
        SingleSurfaceOptions {
            outbound: None,
            affinidi_terms_url: None,
        },
    );
}

pub fn write_single_surface_config_with_terms(
    base_dir: &Path,
    gateway_port: u16,
    mock_url: &str,
    affinidi_terms_url: &str,
    surface_config: &SurfaceConfigBuilder,
    jwks_fixture: Option<&JwksFiles>,
) {
    write_single_surface_config_inner(
        base_dir,
        gateway_port,
        mock_url,
        surface_config,
        jwks_fixture,
        SingleSurfaceOptions {
            outbound: None,
            affinidi_terms_url: Some(affinidi_terms_url),
        },
    );
}

pub fn write_single_surface_config_with_outbound_listener(
    base_dir: &Path,
    gateway_port: u16,
    outbound_port: u16,
    mock_url: &str,
    transit_target_urls: &HashMap<String, String>,
    surface_config: &SurfaceConfigBuilder,
    jwks_fixture: Option<&JwksFiles>,
) {
    write_single_surface_config_inner(
        base_dir,
        gateway_port,
        mock_url,
        surface_config,
        jwks_fixture,
        SingleSurfaceOptions {
            outbound: Some((outbound_port, transit_target_urls)),
            affinidi_terms_url: None,
        },
    );
}

/// The Target endpoint the surface is written with, when its managed agent is served by the
/// mock at `mock_url`.
pub fn effective_target_url(
    mock_url: &str,
    surface_config: &SurfaceConfigBuilder,
) -> String {
    if let Some(proxy) = &surface_config.mcp_proxy_target {
        format!("proxy://{}", proxy.proxy_id)
    } else if let Some(proxy) = &surface_config.a2a_proxy_target {
        format!("a2a-proxy://{}", proxy.proxy_id)
    } else {
        surface_config
            .override_target_url
            .clone()
            .unwrap_or_else(|| target_url_under_base_path(mock_url, surface_config))
    }
}

fn target_url_under_base_path(
    mock_url: &str,
    surface_config: &SurfaceConfigBuilder,
) -> String {
    format!(
        "{mock_url}{}",
        surface_config
            .target_base_path
            .as_deref()
            .unwrap_or_default()
    )
}

fn transit_point_json(
    transit_point: &SurfaceTransitPointConfig,
    target_endpoint: &str,
    delegation_binding: Option<&serde_json::Value>,
) -> serde_json::Value {
    let mut transit_point_json = serde_json::json!({
        "name": transit_point.alias,
        "alias": transit_point.alias,
        "target_endpoint": target_endpoint,
        "protocol": transit_point.protocol,
        "require_transit_token": transit_point.require_transit_token
    });
    if let Some(source_auth) = &transit_point.source_auth {
        transit_point_json["source_auth"] = source_auth.clone();
    } else if !transit_point.require_transit_token && transit_point.allow_unauthenticated_callers {
        transit_point_json["allow_unauthenticated_callers"] = serde_json::json!(true);
    }
    if let Some(binding) = delegation_binding
        && transit_point.delegated_credentials
    {
        transit_point_json["transit_credentials"] = binding.clone();
    }
    if transit_point.target_auth_provider {
        transit_point_json["target_auth"] =
            credential_provider_target_auth_json(TARGET_AUTH_PROVIDER_ID, &transit_point.target_auth_fallback);
    } else if let Some(target_auth) = &transit_point.target_auth_secret {
        transit_point_json["target_auth"] = static_secret_target_auth_json(
            &target_auth.secret_id,
            &target_auth.header_name,
            &target_auth.header_format,
            &target_auth.fallback,
        );
    }
    if let Some(requests) = transit_point.per_caller_rate_limit_per_minute {
        transit_point_json["per_caller_rate_limit"] = serde_json::json!({ "requests": requests, "window_secs": 60 });
    }
    if transit_point.inject_vp {
        transit_point_json["identity_injection"] = serde_json::json!({ "inject_vp": true });
    }
    if !transit_point
        .header_metadata_mapping
        .headers
        .is_empty()
    {
        transit_point_json["header_metadata_mapping"] = serde_json::json!({
            "extension_uri": DEFAULT_HEADER_METADATA_EXTENSION_URI,
            "strip_mapped_headers": transit_point.header_metadata_mapping.strip_mapped_headers,
            "headers": transit_point.header_metadata_mapping.headers.iter().map(|row| {
                serde_json::json!({
                    "header": &row.header,
                    "field": &row.field,
                })
            }).collect::<Vec<_>>()
        });
    }
    if let Some(managed_identity) = &transit_point.managed_identity {
        let mut properties = serde_json::Map::new();
        for field in &managed_identity.fields {
            properties.insert(field.clone(), serde_json::json!({ "type": "string", "x-identity": true }));
        }
        transit_point_json["managed_identity"] = serde_json::json!({
            "type": "payload_extraction",
            "extension_uri": DEFAULT_HEADER_METADATA_EXTENSION_URI,
            "meta_field": "agentIdentity",
            "fields": &managed_identity.fields,
            "json_schema": {
                "type": "object",
                "properties": properties,
                "required": &managed_identity.fields,
            }
        });
        transit_point_json["identity_injection"] = serde_json::json!({
            "inject_vp": true,
        });
    }
    if transit_point.managed_identity_schema_invalid {
        transit_point_json["managed_identity"] = serde_json::json!({
            "type": "payload_extraction",
            "extension_uri": DEFAULT_HEADER_METADATA_EXTENSION_URI,
            "meta_field": "agentIdentity",
            "json_schema": { "type": "not-a-type" }
        });
    }
    if transit_point.identity_from_caller_api_key {
        transit_point_json["managed_identity"] = serde_json::json!({ "type": "from_api_key" });
        transit_point_json["identity_injection"] = serde_json::json!({ "inject_vp": true });
    }
    if let Some(claim) = &transit_point.identity_from_jwt_claim {
        transit_point_json["managed_identity"] =
            serde_json::json!({ "type": "from_jwt_claim", "claim": claim, "namespace_claims": [] });
        transit_point_json["identity_injection"] = serde_json::json!({ "inject_vp": true });
    }
    if transit_point.identity_from_caller_certificate {
        transit_point_json["managed_identity"] = serde_json::json!({ "type": "from_mtls" });
        transit_point_json["identity_injection"] = serde_json::json!({ "inject_vp": true });
    }
    if transit_point.workload_binding {
        transit_point_json["workload_binding"] = serde_json::json!({ "enabled": true });
    }
    if !transit_point
        .trust_check_list
        .is_empty()
    {
        transit_point_json["trust_check_list"] = serde_json::Value::Array(
            transit_point
                .trust_check_list
                .clone(),
        );
    }
    if !transit_point
        .trust_recorder_entries
        .is_empty()
    {
        transit_point_json["trust_recorder"] = serde_json::json!({ "entries": transit_point.trust_recorder_entries });
    }
    if let Some(policy) = &transit_point.policy {
        transit_point_json["policy"] = serde_json::json!({ "policy_definition_id": policy.id });
    }
    if !transit_point
        .bound_caller_claims
        .is_empty()
    {
        transit_point_json["workload_binding"] = serde_json::json!({
            "enabled": true,
            "caller_source": "transit_token",
            "caller_context_fields": transit_point.bound_caller_claims,
        });
    }
    transit_point_json
}

fn write_single_surface_config_inner(
    base_dir: &Path,
    gateway_port: u16,
    mock_url: &str,
    surface_config: &SurfaceConfigBuilder,
    jwks_fixture: Option<&JwksFiles>,
    options: SingleSurfaceOptions<'_>,
) {
    let (outbound_port, transit_target_urls) = options
        .outbound
        .map_or((None, None), |(port, urls)| (Some(port), Some(urls)));
    let mut surface_routes = surface_config
        .registered_routes
        .clone();
    if !surface_routes.contains(&surface_config.route) {
        surface_routes.push(surface_config.route.clone());
    }
    let mut seen_routes = HashSet::new();
    surface_routes.retain(|route| seen_routes.insert(route.clone()));

    let bootstrap_surfaces = surface_routes
        .iter()
        .enumerate()
        .map(|(idx, route)| {
            let id = format!("bdd-surface-{idx}");
            GatewayBootstrapSurface::new(id.clone(), id, route.clone())
        })
        .collect::<Vec<_>>();
    let mut config_tree = GatewayBootstrapFixture::new(gateway_port, "api", bootstrap_surfaces, "");
    config_tree.outbound_listener_port = outbound_port;
    if surface_config.audit_log_keeps_every_event {
        config_tree.settings = Some(crate::bdd_support::admin_client::audit_log_keeping_every_event());
    }
    if !surface_config
        .feature_flags_on
        .is_empty()
    {
        let settings = config_tree
            .settings
            .get_or_insert_with(|| serde_json::json!({}));
        for flag in &surface_config.feature_flags_on {
            settings["feature_flags"][flag] = serde_json::json!(true);
        }
    }
    config_tree.terms_enabled = options
        .affinidi_terms_url
        .is_some();
    config_tree.affinidi_terms_url = options
        .affinidi_terms_url
        .map(str::to_string);

    let surface_name = surface_config
        .surface_name
        .as_deref()
        .unwrap_or("bdd-surface");
    let effective_target_url = effective_target_url(mock_url, surface_config);
    let mut surface_fixture = AgentSurfaceFixture::new(
        crate::bdd_support::config::single_surface_fixture::SEEDED_SURFACE_ID,
        surface_name,
        "BDD test surface",
        format!("http://localhost:{gateway_port}"),
        surface_config.route.clone(),
        surface_config
            .protocol
            .clone(),
        effective_target_url.clone(),
    );
    if let Some(proxy) = &surface_config.mcp_proxy_target {
        surface_fixture = surface_fixture.with_mcp_proxy_id(&proxy.proxy_id);
    }
    if let Some(proxy) = &surface_config.a2a_proxy_target {
        surface_fixture = surface_fixture.with_a2a_proxy_id(&proxy.proxy_id);
    }
    for alias in &surface_config.inheriting_variant_aliases {
        surface_fixture
            .variants
            .push(serde_json::json!({
                "id": format!("{alias}-id"), "alias": alias, "name": alias, "description": "",
                "enabled": true, "overrides": {}
            }));
    }
    surface_fixture.tenant_id = surface_config
        .tenant_id
        .clone();
    if let Some(requests) = surface_config.rate_limit_per_minute {
        surface_fixture = surface_fixture.with_rate_limit(requests, 60);
    }
    if let Some(path) = &surface_config.agent_card_path {
        surface_fixture = surface_fixture.with_agent_card_path(path);
    }
    if let Some(public) = surface_config.access_point_public {
        surface_fixture = surface_fixture.with_public(public);
    }
    if surface_config.legacy_access_point {
        surface_fixture = surface_fixture.with_legacy_access_point();
    }
    if let Some(endpoint) = &surface_config.mirror_endpoint {
        surface_fixture = surface_fixture
            .with_mirror(serde_json::json!({ "endpoint": endpoint, "percentage": 100, "wait_for_response": true }));
    }
    if let Some(retry) = &surface_config.target_retry {
        surface_fixture = surface_fixture.with_retry(retry.clone());
    }
    for auth in surface_config
        .source_auth
        .iter()
        .chain(&surface_config.additional_source_auth)
    {
        let method = crate::bdd_support::config::source_auth::caller_authentication_method_json(auth);
        surface_fixture = surface_fixture.with_caller_auth_method(method);
    }
    if let Some(protected) = &surface_config.protected_resource {
        surface_fixture = surface_fixture.with_caller_protected_resource(serde_json::json!({
            "resource": format!("{PROTECTED_RESOURCE_PUBLIC_ORIGIN}{}", surface_config.route),
            "authorization_servers": [protected.authorization_server],
            "scopes": protected.scopes,
        }));
    }
    if let Some(target_auth) = &surface_config.target_auth {
        surface_fixture = surface_fixture.with_target_auth(static_secret_target_auth_json(
            &target_auth.secret_id,
            &target_auth.header_name,
            &target_auth.header_format,
            &target_auth.fallback,
        ));
    }
    if let Some(provider) = &surface_config.target_auth_provider
        && provider.authenticates_surface_target
    {
        surface_fixture = surface_fixture
            .with_target_auth(credential_provider_target_auth_json(TARGET_AUTH_PROVIDER_ID, &provider.fallback));
    }
    if let Some(policy) = &surface_config.mcp_tool_policy {
        surface_fixture = surface_fixture.with_mcp_tool_policy(&policy.allowed_tool, &policy.policy_definition_id);
    }
    if let Some(policy) = &surface_config.mcp_wildcard_tool_policy {
        surface_fixture = surface_fixture.with_mcp_tool_policy("*", &policy.policy_definition_id);
    }
    if let Some(gating) = &surface_config.mcp_tool_gating {
        surface_fixture = surface_fixture.with_mcp_tool_gating(gating.clone());
    }
    if let Some(mcp_http) = &surface_config.mcp_http {
        surface_fixture = surface_fixture.with_mcp_http(mcp_http.clone());
    }
    if let Some(caller_key) = &surface_config.caller_key {
        let mut setting = serde_json::json!({ "secret_id": caller_key.secret_id });
        if let Some(header) = &caller_key.header {
            setting["header"] = serde_json::json!(header);
        }
        surface_fixture = surface_fixture.with_caller_key(setting);
    }
    if let Some(response_auth) = &surface_config.response_auth {
        surface_fixture = surface_fixture.with_target_response_auth(response_auth.setting());
    }
    if !surface_config
        .browser_origins
        .is_empty()
    {
        surface_fixture = surface_fixture.with_browser_origins(&surface_config.browser_origins);
    }
    if let Some(a2a) = &surface_config.a2a_settings {
        surface_fixture = surface_fixture.with_a2a_settings(a2a.clone());
    }
    if let Some(policy) = &surface_config.request_policy {
        surface_fixture = surface_fixture.with_target_policy_definition_id(&policy.id);
    }
    if let Some(policy) = &surface_config.response_policy {
        surface_fixture = surface_fixture.with_target_response_policy_definition_id(&policy.id);
    }
    if let Some(policy) = &surface_config.inbound_policy {
        surface_fixture = surface_fixture.with_inbound_policy_definition_id(&policy.id);
    }
    if let Some(cm) = &surface_config.custom_metadata {
        let mut payload = serde_json::Map::new();
        payload.insert(cm.key.clone(), serde_json::Value::String(cm.value.clone()));
        surface_fixture = surface_fixture.with_custom_metadata(serde_json::json!({
            "enabled": true,
            "payload": payload,
            "injection_target": cm.injection_target.clone()
        }));
    }
    let delegation_binding = surface_config
        .credential_delegation
        .as_ref()
        .map(|delegation| {
            let required_for = match &delegation.required_tool {
                Some(tool) => serde_json::json!({ "tools": [tool] }),
                None => serde_json::json!("all"),
            };
            let inject_as = match &delegation.inject_as {
                DelegatedCredentialInjection::BearerHeader => serde_json::json!({ "type": "bearer_header" }),
                DelegatedCredentialInjection::CustomHeader { name, format } => {
                    serde_json::json!({ "type": "custom_header", "name": name, "format": format })
                }
                DelegatedCredentialInjection::Meta { field } => serde_json::json!({ "type": "meta", "field": field }),
            };
            serde_json::json!({
                "credential_provider_id": surface_config.provider_record_id(&delegation.provider_id),
                "scopes": delegation.scopes,
                "required_for": required_for,
                "consent_mode": "on_demand",
                "inject_as": inject_as,
            })
        });
    if let Some(binding) = &delegation_binding
        && !surface_config
            .transit_points
            .iter()
            .any(|transit_point| transit_point.delegated_credentials)
    {
        surface_fixture = surface_fixture.with_outbound_credential(binding.clone());
    }
    if !surface_config
        .transit_points
        .is_empty()
    {
        let outbound_port = outbound_port.expect("outbound_port is required when a Transit Point is configured");
        let transit_target_urls =
            transit_target_urls.expect("transit_target_urls are required when a Transit Point is configured");
        let mut points = Vec::new();
        for transit_point in &surface_config.transit_points {
            let target_url = transit_target_urls
                .get(&transit_point.alias)
                .unwrap_or_else(|| panic!("no target URL for Transit Point '{}'", transit_point.alias));
            let target_endpoint = match &transit_point.mcp_proxy {
                Some(proxy) => {
                    let mut fixture = McpProxyFixture::new(&proxy.proxy_id, target_url);
                    if let Some(spec) = &proxy.openapi_spec {
                        fixture = fixture.with_openapi_spec(spec.clone());
                    }
                    config_tree
                        .mcp_proxies
                        .insert(fixture.proxy_id.clone(), fixture);
                    format!("proxy://{}", proxy.proxy_id)
                }
                None => target_url.clone(),
            };
            points.push(transit_point_json(transit_point, &target_endpoint, delegation_binding.as_ref()));
        }
        let outbound_scheme = if surface_config
            .outbound_client_certificates
            .is_some()
        {
            "https"
        } else {
            "http"
        };
        let mut transit_json = serde_json::json!({
            "outbound_listen_address": format!("{outbound_scheme}://localhost:{outbound_port}"),
            "points": points
        });
        if let Some(policy) = &surface_config.transit_shared_policy {
            transit_json["opa_policy_definition_id"] = serde_json::json!(policy.id);
        }
        if surface_config.transit_source_auth {
            transit_json["source_auth"] = serde_json::json!({
                "type": "api_key",
                "extraction": { "source": "http_header", "field": "X-API-Key" },
                "secret_id": "bdd-transit-caller-key"
            });
        }
        if let Some(secs) = surface_config.transit_token_lifetime_secs {
            transit_json["transit_token_lifetime_secs"] = serde_json::json!(secs);
        }
        if let Some((variant, alias)) = &surface_config.variant_caller_key_transit_point {
            let mut variant_points = points.clone();
            let point = variant_points
                .iter_mut()
                .find(|point| point["alias"] == alias.as_str())
                .unwrap_or_else(|| panic!("variant '{variant}' overrides unknown Transit Point '{alias}'"));
            point["managed_identity"] = serde_json::json!({ "type": "from_api_key" });
            point["identity_injection"] = serde_json::json!({ "inject_vp": true });
            surface_fixture
                .variants
                .push(serde_json::json!({
                    "id": format!("{variant}-id"), "alias": variant, "name": variant, "description": "",
                    "enabled": true, "overrides": { "transit": { "points": variant_points } }
                }));
        }
        surface_fixture = surface_fixture.with_transit(transit_json);
    }
    for element in &surface_config.caller_trust_check_list {
        surface_fixture = surface_fixture.with_caller_trust_check_element(element.clone());
    }
    for entry in &surface_config.trust_recorder_entries {
        surface_fixture = surface_fixture.with_trust_recorder_entry(entry.clone());
    }
    if let Some(identity) = &surface_config.didwebvh_identity {
        surface_fixture = surface_fixture.with_didwebvh_identity_id(
            identity
                .identity_id
                .to_string(),
        );
        write_didwebvh_identity_file(&base_dir.join("_storage"), identity);
    }

    let mut identity_payload_schema = surface_config
        .mcp_identity_payload_schema
        .clone()
        .unwrap_or_else(crate::bdd_support::config::managed_identity::default_identity_payload_schema);
    if surface_config
        .required_mcp_identity_field
        .as_deref()
        == Some("softwareInfo.name")
    {
        identity_payload_schema["required"] = serde_json::json!(["softwareInfo"]);
        identity_payload_schema["properties"]["softwareInfo"]["required"] = serde_json::json!(["name"]);
    }
    if surface_config
        .constrained_mcp_identity_field
        .as_deref()
        == Some("softwareInfo.name")
    {
        identity_payload_schema["properties"]["softwareInfo"]["properties"]["name"]["enum"] =
            serde_json::json!(["planner", "researcher", "caller-agent"]);
    }
    let wrapped_identity_schema = |meta_field: &str| {
        serde_json::json!({
            "type": "object",
            "properties": {
                meta_field: identity_payload_schema.clone()
            },
            "required": [meta_field]
        })
    };
    if surface_config.managed_identity {
        surface_fixture = surface_fixture.with_target_identity_injection(
            crate::bdd_support::config::managed_identity::target_identity_injection_json(&identity_payload_schema),
        );

        if surface_config.protocol == "mcp" {
            let mut protected_slot = serde_json::json!({
                "type": "payload_extraction",
                "meta_field": "serverIdentity",
                "fields": ["serverIdentity.softwareInfo.name", "serverIdentity.softwareInfo.version", "serverIdentity.cloudProvider"],
                "json_schema": identity_payload_schema.clone()
            });
            if surface_config.managed_identity_strip_raw {
                protected_slot["strip_raw_meta"] = serde_json::json!(true);
            }
            surface_fixture = surface_fixture.with_identity_slot("protected", protected_slot);
        }
    }

    if surface_config.jwt_claim_inbound_identity {
        surface_fixture = surface_fixture.with_identity_slot(
            "inbound",
            serde_json::json!({
                "type": "from_jwt_claim",
                "claim": "sub",
                "namespace_claims": ["iss"]
            }),
        );
    }

    if surface_config.api_key_inbound_identity {
        surface_fixture = surface_fixture
            .with_identity_slot("inbound", serde_json::json!({ "type": "from_api_key" }))
            .with_target_identity_injection(serde_json::json!({ "inject_vp": true }));
    }

    if surface_config.mcp_inbound_identity {
        let mut inbound_slot = serde_json::json!({
            "type": "payload_extraction",
            "meta_field": "agentIdentity",
            "fields": ["agentIdentity.softwareInfo.name", "agentIdentity.softwareInfo.version", "agentIdentity.cloudProvider"],
            "json_schema": wrapped_identity_schema("agentIdentity")
        });
        if surface_config.mcp_inbound_identity_strip_raw {
            inbound_slot["strip_raw_meta"] = serde_json::json!(true);
        }
        surface_fixture = surface_fixture.with_identity_slot("inbound", inbound_slot);
    }

    if let Some(slot) = &surface_config.unnamed_certificate_identity_slot {
        surface_fixture = surface_fixture.with_identity_slot(slot.as_str(), serde_json::json!({ "type": "from_mtls" }));
    }
    if let Some(did) = &surface_config.inbound_static_did {
        surface_fixture =
            surface_fixture.with_identity_slot("inbound", serde_json::json!({ "type": "static", "did": did }));
    }
    if let Some(did) = &surface_config.protected_static_did {
        surface_fixture =
            surface_fixture.with_identity_slot("protected", serde_json::json!({ "type": "static", "did": did }));
    }

    if let Some(key_id) = &surface_config.protected_identity_api_key_id {
        surface_fixture = surface_fixture
            .with_identity_slot("protected", serde_json::json!({"type": "from_api_key", "api_key_id": key_id}));
    }
    for surface_id in &surface_config.other_stored_surfaces {
        let mut other = AgentSurfaceFixture::new(
            surface_id,
            surface_id,
            "Another stored surface",
            format!("http://localhost:{gateway_port}"),
            format!("/{surface_id}"),
            surface_config
                .protocol
                .clone(),
            effective_target_url.clone(),
        );
        other.status = "disabled".to_string();
        other.tenant_id = surface_config
            .tenant_id
            .clone();
        config_tree
            .agent_surfaces
            .insert(surface_id.clone(), other);
    }
    for stored in &surface_config.stored_surfaces_on_routes {
        let mut surface = AgentSurfaceFixture::new(
            &stored.id,
            &stored.id,
            "A surface stored before the gateway checked routes",
            format!("http://localhost:{gateway_port}"),
            stored.route.clone(),
            surface_config
                .protocol
                .clone(),
            effective_target_url.clone(),
        );
        surface.status = stored.status.clone();
        surface.tenant_id = stored.tenant_id.clone();
        if let Some((alias, listen_path)) = &stored.transit_point {
            let first = surface_config
                .transit_points
                .first()
                .expect("a stored surface's Transit Point copies the surface under test's first one");
            let target_endpoint = transit_target_urls
                .and_then(|urls| urls.get(&first.alias))
                .unwrap_or_else(|| panic!("no target URL for Transit Point '{}'", first.alias));
            let mut point = transit_point_json(first, target_endpoint, delegation_binding.as_ref());
            point["name"] = serde_json::json!(alias);
            point["alias"] = serde_json::json!(alias);
            point["listen_path"] = serde_json::json!(listen_path);
            let outbound_port = outbound_port.expect("outbound_port is required when a Transit Point is configured");
            surface = surface.with_transit(serde_json::json!({
                "outbound_listen_address": format!("http://localhost:{outbound_port}"),
                "points": [point]
            }));
        }
        config_tree
            .agent_surfaces
            .insert(stored.id.clone(), surface);
    }
    for key in surface_config
        .stored_api_keys
        .iter()
        .filter(|key| key.loads)
    {
        let mut record = ApiKeyProviderFixture::new(
            format!("stored-key-{}", key.key_id),
            &key.owner,
            &key.key_id,
            "bdd-client",
            format!("bdd-secret-{}", key.key_id),
        );
        record.created_at = key.created_at;
        config_tree
            .api_key_providers
            .insert(record.id.clone(), record);
    }

    if surface_config.seed_surface {
        config_tree
            .agent_surfaces
            .insert(
                surface_fixture
                    .surface_id
                    .clone(),
                surface_fixture,
            );
    }

    if let Some(jwks) = jwks_fixture {
        config_tree
            .jwt_strategies
            .insert(
                "bdd-jwt-strategy".to_string(),
                JwtVerificationStrategyFixture::new(
                    "bdd-jwt-strategy",
                    "BDD EdDSA Test",
                    jwks.issuer.clone(),
                    format!("{}/.well-known/jwks.json", jwks.issuer),
                ),
            );
    }

    config_tree.secrets.extend(
        secret_fixtures(surface_config)
            .into_iter()
            .map(|secret| (secret.id.clone(), secret)),
    );
    config_tree
        .api_key_providers
        .extend(
            api_key_provider_fixtures(surface_config)
                .into_iter()
                .map(|provider| (provider.id.clone(), provider)),
        );
    config_tree
        .credential_providers
        .extend(
            credential_provider_fixtures(surface_config)
                .into_iter()
                .map(|provider| (provider.id.clone(), provider)),
        );
    config_tree.policies.extend(
        policy_fixtures(surface_config)
            .into_iter()
            .map(|policy| (policy.id.clone(), policy)),
    );

    if let Some(proxy) = &surface_config.mcp_proxy_target {
        let mut base_url = target_url_under_base_path(mock_url, surface_config);
        if proxy.https_base_url {
            base_url = base_url.replacen("http://", "https://", 1);
        }
        let mut fixture = McpProxyFixture::new(&proxy.proxy_id, base_url);
        if let Some(spec) = &proxy.openapi_spec {
            fixture = fixture.with_openapi_spec(spec.clone());
        }
        if proxy.disabled {
            fixture = fixture.with_disabled();
        }
        config_tree
            .mcp_proxies
            .insert(fixture.proxy_id.clone(), fixture);
    }
    if let Some(proxy) = &surface_config.a2a_proxy_target {
        let mut fixture = A2aProxyFixture::new(
            &proxy.proxy_id,
            &proxy.proxy_id,
            &proxy.secret_id,
            format!("{mock_url}/v3/directline"),
        );
        if proxy.disabled {
            fixture = fixture.with_disabled();
        }
        if proxy.no_answer {
            fixture = fixture.with_fast_timeout();
        }
        config_tree
            .a2a_proxies
            .insert(fixture.proxy_id.clone(), fixture);
    }

    write_gateway_config_tree(base_dir, &config_tree, true);
    if let Some(rego) = &surface_config.gateway_policy {
        config_tree.key = "bdd-gateway".to_string();
        config_tree.root_dir = Some(base_dir.to_path_buf());
        config_tree.policy_opa_entry = Some(rego.clone());
        config_tree.write_self_record();
    }
    if let Some(redis_url) = &surface_config.sign_in_event_stream {
        crate::bdd_support::config::sign_in::write_sign_in_event_integration(
            &base_dir.join("_storage"),
            redis_url,
            surface_config.streams_sign_in_records,
        );
    }
    if surface_config.signs_in_with_saml {
        crate::bdd_support::config::sign_in::sign_in_with_saml(
            base_dir,
            gateway_port,
            &surface_config.saml_settings,
            surface_config.saml_idp_cert_file_holds_another,
        );
    }
    if let Some(limit) = surface_config.human_user_limit {
        crate::bdd_support::config::sign_in::limit_human_users(base_dir, limit);
    }
    if let Some(minutes) = surface_config.session_max_lifetime_minutes {
        crate::bdd_support::config::sign_in::limit_session_lifetime(base_dir, minutes);
    }
    if let Some(issuer) = &surface_config.signs_in_with_oidc {
        crate::bdd_support::config::sign_in::sign_in_with_oidc(
            base_dir,
            gateway_port,
            issuer,
            &surface_config.oidc_settings,
        );
    }
    if let Some(text) = &surface_config.rbac_file_text {
        write_rbac_file(base_dir, text);
    } else if !surface_config
        .rbac_permissions
        .is_empty()
    {
        write_rbac_permissions(base_dir, &surface_config.rbac_permissions);
    }
    if surface_config.starts_standby {
        start_standby(base_dir);
    }
    if surface_config
        .protected_resource
        .is_some()
        || surface_config.mcp_issuer
    {
        add_public_origin(base_dir, 0, PROTECTED_RESOURCE_PUBLIC_ORIGIN);
    }
    if surface_config.mcp_issuer {
        edit_gateway_json(base_dir, |gateway| {
            gateway["sts"]["mcp_issuer"] = serde_json::json!({ "issuer": mcp_issuer() });
        });
    }
    if surface_config.outbound_public_origin {
        add_public_origin(base_dir, 1, PROTECTED_RESOURCE_PUBLIC_ORIGIN);
    }
    if let Some(certificates) = &surface_config.outbound_client_certificates {
        serve_outbound_with_client_certificates(base_dir, certificates);
    }
    if let Some(max_secs) = surface_config.transit_token_max_lifetime_secs {
        set_transit_token_max_lifetime(base_dir, max_secs);
    }
    if let Some(requests) = surface_config.didauth_requests_per_minute {
        edit_gateway_json(base_dir, |gateway| {
            gateway["didauth_throttle"] =
                serde_json::json!({ "enabled": true, "per_ip": { "requests": requests, "window_secs": 60 } });
            gateway["client_ip"] = serde_json::json!({ "trusted_proxies": ["127.0.0.0/8"] });
        });
    }
    if let Some(max_secs) = surface_config.sts_id_jag_max_lifetime_secs {
        edit_gateway_json(base_dir, |gateway| {
            gateway["sts"]["id_jag_max_lifetime_secs"] = serde_json::json!(max_secs);
        });
    }
    write_credential_policy(
        base_dir,
        &surface_config.enforced_credential_rules,
        [
            ("token_request_timeout_secs", surface_config.token_request_timeout_secs),
            ("default_max_consent_age_secs", surface_config.default_max_consent_age_secs),
            ("max_consent_age_ceiling_secs", surface_config.max_consent_age_ceiling_secs),
        ],
        surface_config
            .target_auth_provider
            .as_ref()
            .filter(|provider| provider.token_endpoint_listed_as_insecure)
            .and_then(|provider| {
                provider
                    .token_endpoint
                    .as_deref()
            }),
    );
    if let Some(setup) = &surface_config.control_key_trust_agent {
        write_trust_agent_block(
            base_dir,
            setup,
            surface_config.control_key_rotation_days,
            surface_config.control_key_algorithm,
        );
    }
    if let Some(secs) = surface_config.connection_key_switch_timeout_secs {
        let path = base_dir.join("config.toml");
        let mut config = std::fs::read_to_string(&path).unwrap();
        config.push_str(&format!("\n[vta]\nconnection_key_switch_timeout_secs = {secs}\n"));
        std::fs::write(&path, config).unwrap();
    }
    if let Some(hosting) = surface_config.context_did_webvh_hosting {
        let path = base_dir.join("config.toml");
        let mut config = std::fs::read_to_string(&path).unwrap();
        config.push_str(&format!(
            "\n[vta]\ncontext_did_method = \"did_webvh\"\ncontext_did_hosting = \"{hosting}\"\n\
             context_did_server_id = \"host-1\"\n"
        ));
        std::fs::write(&path, config).unwrap();
    }
    if surface_config.logs_at_info {
        log_info(base_dir);
    } else if surface_config.keeps_gateway_log {
        log_warnings(base_dir);
    }
    if surface_config.writes_log_directory {
        set_log_directory(base_dir);
    }
    if surface_config.logs_no_delegation_events {
        log_no_delegation_events(base_dir);
    }
    if let Some(age_secs) = surface_config.stored_consent_age_secs {
        store_consent(base_dir, surface_config, age_secs);
    }
    if surface_config.serves_dashboard {
        serve_dashboard(base_dir);
    }
    add_gateway_prefixes(base_dir, &surface_config.gateway_prefixes);
    if let Some(algorithm) = surface_config.signing_key_algorithm {
        edit_gateway_json(base_dir, |gateway| {
            gateway["did"]["signing_key_algorithm"] = serde_json::json!(algorithm);
        });
    }
    if let Some(algorithm) = surface_config.key_agreement_algorithm {
        edit_gateway_json(base_dir, |gateway| {
            gateway["did"]["key_agreement_algorithm"] = serde_json::json!(algorithm);
        });
    }
    if !surface_config
        .network_cors
        .is_empty()
    {
        edit_gateway_json(base_dir, |gateway| {
            gateway["cors"] = serde_json::json!(surface_config.network_cors);
        });
    }
}

/// The text of the dashboard build's `index.html`, which every dashboard page serves.
pub const DASHBOARD_PAGE_MARKER: &str = "<title>BDD dashboard</title>";

/// Writes a dashboard build to `www/` and serves it at `/` as the fallback route,
/// as a deployed gateway does.
fn serve_dashboard(base_dir: &Path) {
    let www = base_dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), format!("<!doctype html><html><head>{DASHBOARD_PAGE_MARKER}</head></html>"))
        .unwrap();
    edit_gateway_json(base_dir, |gateway| {
        gateway["routes"]["dashboard"] = serde_json::json!({
            "type": "static", "prefix": "/", "path": www.display().to_string(), "fallback": true
        });
    });
}

/// Adds channel, MCP proxy and redirect prefixes to `gateway.json`.
pub fn add_gateway_prefixes(
    base_dir: &Path,
    prefixes: &[GatewayPrefixFixture],
) {
    if prefixes.is_empty() {
        return;
    }
    edit_gateway_json(base_dir, |gateway| {
        for (index, prefix) in prefixes.iter().enumerate() {
            let id = format!("bdd-prefix-{index}");
            match prefix {
                GatewayPrefixFixture::Channel(path) => push(gateway, "channels", &id, path),
                GatewayPrefixFixture::McpProxy(path) => push(gateway, "mcp_proxies", &id, path),
                GatewayPrefixFixture::Redirect { prefix, target } => {
                    gateway["routes"][id.as_str()] =
                        serde_json::json!({"type": "redirect", "prefix": prefix, "target": target});
                }
            }
        }
    });

    fn push(
        gateway: &mut serde_json::Value,
        list: &str,
        id: &str,
        prefix: &str,
    ) {
        if gateway[list].is_null() {
            gateway[list] = serde_json::json!([]);
        }
        gateway[list]
            .as_array_mut()
            .unwrap_or_else(|| panic!("gateway.json {list} must be a list"))
            .push(serde_json::json!({"id": id, "name": id, "prefix": prefix}));
    }
}

/// Sets `did.signing_key_algorithm` in `gateway.json`, for a gateway started again.
pub fn set_signing_key_algorithm(
    base_dir: &Path,
    algorithm: &str,
) {
    edit_gateway_json(base_dir, |gateway| {
        gateway["did"]["signing_key_algorithm"] = serde_json::json!(algorithm);
    });
}

fn edit_gateway_json(
    base_dir: &Path,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let path = base_dir.join("gateway.json");
    let mut gateway: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut gateway);
    std::fs::write(&path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();
}

/// Appends the `[vta]` table of a gateway configured against `setup.base_url`, with its
/// control key in a file.
fn write_trust_agent_block(
    base_dir: &Path,
    setup: &super::single_surface_fixture::ControlKeyTrustAgentSetup,
    rotation_days: Option<u32>,
    algorithm: Option<&str>,
) {
    let path = base_dir.join("config.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str(&format!(
        "\n[vta]\nenabled = true\nbase_url = \"{}\"\nvta_did = \"{}\"\ncontext_id = \"gateway\"\n\
         signing_key_id = \"gateway-jwt-1\"\ncontrol_did_method = \"{}\"\nauth_key_source = \"file://{}\"\n",
        setup.base_url,
        crate::bdd_support::trust_agent::TRUST_AGENT_DID,
        setup.control_did_method,
        setup.key_path.display(),
    ));
    if let Some(days) = rotation_days {
        config.push_str(&format!("control_key_rotation_days = {days}\n"));
    }
    if let Some(algorithm) = algorithm {
        config.push_str(&format!("control_key_algorithm = \"{algorithm}\"\n"));
    }
    std::fs::write(&path, config).unwrap();
}

/// Lowers the gateway's log level from the harness default `error` to `info`.
fn log_info(base_dir: &Path) {
    let path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains("level = \"error\""), "the gateway config must set the log level");
    std::fs::write(&path, config.replacen("level = \"error\"", "level = \"info\"", 1)).unwrap();
}

/// Writes the stored API keys of `surface_config` whose folders cannot be loaded, last, since it
/// leaves their folders unreadable until the returned guard is dropped.
pub fn write_unloadable_api_keys(
    base_dir: &Path,
    surface_config: &SurfaceConfigBuilder,
) -> UnreadableKeyFolders {
    UnreadableKeyFolders(
        surface_config
            .stored_api_keys
            .iter()
            .filter(|key| !key.loads)
            .map(|key| write_unloadable_api_key_fixture(&base_dir.join("_storage/api_keys"), &key.owner, &key.key_id))
            .collect(),
    )
}

/// Writes the configuration of a second gateway node listening on `port` over the storage of the
/// gateway configured in `base_dir`, and returns its `config.toml`.
pub fn write_second_node_config(
    base_dir: &Path,
    port: u16,
) -> std::path::PathBuf {
    let gateway_path = base_dir.join("gateway.json");
    let second_gateway_path = base_dir.join("gateway-second-node.json");
    let mut gateway: serde_json::Value = serde_json::from_slice(&std::fs::read(&gateway_path).unwrap()).unwrap();
    let origin = format!("http://localhost:{port}");
    gateway["listeners"][0]["port"] = serde_json::json!(port);
    gateway["listeners"][0]["external_urls"] = serde_json::json!([origin]);
    gateway["webauthn"]["external_origin"] = serde_json::json!(origin);
    std::fs::write(&second_gateway_path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();
    let config = std::fs::read_to_string(base_dir.join("config.toml")).unwrap();
    let first = gateway_path
        .display()
        .to_string();
    assert!(config.contains(&first), "the gateway config must name its gateway.json");
    let second_config_path = base_dir.join("config-second-node.toml");
    std::fs::write(
        &second_config_path,
        config.replacen(
            &first,
            &second_gateway_path
                .display()
                .to_string(),
            1,
        ),
    )
    .unwrap();
    second_config_path
}

/// Starts the gateway in Standby mode.
/// Writes `rbac.json` with `permissions` and points the gateway config at it.
fn write_rbac_permissions(
    base_dir: &Path,
    permissions: &[(String, String)],
) {
    let permissions: serde_json::Map<String, serde_json::Value> = permissions
        .iter()
        .map(|(feature, role)| (feature.clone(), serde_json::json!(role)))
        .collect();
    write_rbac_file(base_dir, &serde_json::json!({ "permissions": permissions }).to_string());
}

/// Writes `text` as `rbac.json` and points the gateway config at it.
fn write_rbac_file(
    base_dir: &Path,
    text: &str,
) {
    let rbac_path = base_dir.join("rbac.json");
    std::fs::write(&rbac_path, text).unwrap();
    let config_path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&config_path).unwrap();
    assert!(config.contains("[config_files]\n"), "the gateway config must list its config files");
    std::fs::write(
        &config_path,
        config.replacen("[config_files]\n", &format!("[config_files]\nrbac = \"{}\"\n", rbac_path.display()), 1),
    )
    .unwrap();
}

fn start_standby(base_dir: &Path) {
    let path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("server_mode = \"standby\"\n{config}")).unwrap();
}

/// Lowers the gateway's log level from the harness default `error` to `warn`.
fn log_warnings(base_dir: &Path) {
    let path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains("level = \"error\""), "the gateway config must set the log level");
    std::fs::write(&path, config.replacen("level = \"error\"", "level = \"warn\"", 1)).unwrap();
}

/// Sets `[logging] delegation_events = false`, so the gateway writes no per-call delegation
/// event to its log.
fn log_no_delegation_events(base_dir: &Path) {
    let path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains("[logging]\n"), "the gateway config must have a logging table");
    std::fs::write(&path, config.replacen("[logging]\n", "[logging]\ndelegation_events = false\n", 1)).unwrap();
}

/// Writes to the delegation vault a consent to the surface's OAuth provider given `age_secs`
/// ago, with no end stored, as a gateway under no consent time limit stores one.
fn store_consent(
    base_dir: &Path,
    surface_config: &SurfaceConfigBuilder,
    age_secs: i64,
) {
    let delegation = surface_config
        .credential_delegation
        .as_ref()
        .expect("the surface must require delegated credentials from an OAuth provider");
    let given = (chrono::Utc::now() - chrono::Duration::seconds(age_secs)).to_rfc3339();
    let vault = base_dir.join("_storage/delegation_vault");
    std::fs::create_dir_all(&vault).unwrap();
    let token = serde_json::json!({
        "id": "stored-before-start",
        "agent_did": "did:web:agent.example",
        "user_identity_hash": "sha256:stored-before-start",
        "credential_provider_id": surface_config.provider_record_id(&delegation.provider_id),
        "provider_id": delegation.provider_id,
        "access_token": "stored-before-start",
        "scopes": [],
        "consent_granted_at": given,
        "created_at": given,
        "updated_at": given
    });
    std::fs::write(vault.join("stored-before-start.json"), serde_json::to_string_pretty(&token).unwrap()).unwrap();
}

/// Points the gateway's log directory at `_storage/logs`.
fn set_log_directory(base_dir: &Path) {
    let path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains("[logging]\n"), "the gateway config must have a logging table");
    let log_directory = base_dir.join("_storage/logs");
    let setting = format!("[logging]\nlog_directory = \"{}\"\n", log_directory.display());
    std::fs::write(&path, config.replacen("[logging]\n", &setting, 1)).unwrap();
}

/// Appends a `[credential_policy]` table setting each of `rules` to `enforce` and, when
/// given, each of `seconds` (a key and its number of seconds) and the one token endpoint
/// `insecure_token_endpoints` names.
fn write_credential_policy(
    base_dir: &Path,
    rules: &[String],
    seconds: [(&str, Option<u64>); 3],
    insecure_token_endpoint: Option<&str>,
) {
    let seconds: Vec<(&str, u64)> = seconds
        .into_iter()
        .filter_map(|(key, secs)| Some((key, secs?)))
        .collect();
    if rules.is_empty() && seconds.is_empty() && insecure_token_endpoint.is_none() {
        return;
    }
    let path = base_dir.join("config.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str("\n[credential_policy]\n");
    for rule in rules {
        config.push_str(&format!("{rule} = \"enforce\"\n"));
    }
    for (key, secs) in seconds {
        config.push_str(&format!("{key} = {secs}\n"));
    }
    if let Some(endpoint) = insecure_token_endpoint {
        config.push_str(&format!("insecure_token_endpoints = [\"{endpoint}\"]\n"));
    }
    std::fs::write(&path, config).unwrap();
}

fn set_transit_token_max_lifetime(
    base_dir: &Path,
    max_secs: u64,
) {
    let path = base_dir.join("gateway.json");
    let mut gateway: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    gateway["transit_token_max_lifetime_secs"] = serde_json::json!(max_secs);
    std::fs::write(&path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();
}

/// Serves the outbound listener (the second) over https with the scenario's server certificate,
/// asks each caller for a client certificate during the handshake (`[tls.client_auth] direct`),
/// and stores the CA those certificates are checked against.
fn serve_outbound_with_client_certificates(
    base_dir: &Path,
    certificates: &crate::bdd_support::config::single_surface_fixture::OutboundClientCertificatesFixture,
) {
    let path = base_dir.join("gateway.json");
    let mut gateway: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let listener = &mut gateway["listeners"][1];
    assert_eq!(listener["listener_type"], "outbound", "the second listener must be the outbound one");
    listener["protocol"] = serde_json::json!("https");
    let port = listener["port"]
        .as_u64()
        .expect("outbound listener port");
    listener["external_urls"] = serde_json::json!([format!("https://localhost:{port}")]);
    std::fs::write(&path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();

    let tls_dir = base_dir.join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");
    std::fs::write(&cert_path, &certificates.server_certificate_pem).unwrap();
    std::fs::write(&key_path, &certificates.server_private_key_pem).unwrap();
    let config_path = base_dir.join("config.toml");
    let config = std::fs::read_to_string(&config_path).unwrap();
    assert!(config.contains("\n[tls]\ncert_path = "), "the gateway config must have a tls table");
    let mut lines: Vec<String> = config
        .lines()
        .map(|line| {
            if line.starts_with("cert_path = ") {
                format!("cert_path = \"{}\"", cert_path.display())
            } else if line.starts_with("key_path = ") {
                format!("key_path = \"{}\"", key_path.display())
            } else {
                line.to_string()
            }
        })
        .collect();
    lines.extend(["".to_string(), "[tls.client_auth]".to_string(), "direct = \"optional\"".to_string()]);
    std::fs::write(&config_path, lines.join("\n") + "\n").unwrap();

    let now = chrono::Utc::now().to_rfc3339();
    let ca = serde_json::json!({
        "id": certificates.ca_id,
        "name": certificates.ca_id,
        "certificate_id": certificates.ca_id,
        "description": "BDD client certificate CA",
        "tags": ["bdd"],
        "kind": "ca",
        "certificate_pem": certificates.ca_certificate_pem,
        "private_key_pem": null,
        "expires_at": null,
        "created_at": now,
        "updated_at": now,
        "active": true,
    });
    let certificates_dir = base_dir.join("_storage/certificates");
    std::fs::create_dir_all(&certificates_dir).unwrap();
    std::fs::write(
        certificates_dir.join(format!("{}.json", certificates.ca_id)),
        serde_json::to_string_pretty(&ca).unwrap(),
    )
    .unwrap();
}

/// Adds a public origin to the listener at `listener` (the inbound listener is first, the
/// outbound one second), the origin an MCP resource must be published under.
fn add_public_origin(
    base_dir: &Path,
    listener: usize,
    origin: &str,
) {
    let path = base_dir.join("gateway.json");
    let mut gateway: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    gateway["listeners"][listener]["external_urls"]
        .as_array_mut()
        .expect("listener external_urls")
        .push(serde_json::json!(origin));
    std::fs::write(&path, serde_json::to_string_pretty(&gateway).unwrap()).unwrap();
}

pub struct JwksFiles {
    pub issuer: String,
}

/// Drops a minimal `DidWebVhIdentity` JSON record into the path the runtime
/// reads at boot: `{storage_dir}/identities/didwebvh/{uuid}.json`. The shape
/// matches `crate::identity::didwebvh::DidWebVhIdentity`'s serde layout.
fn write_didwebvh_identity_file(
    storage_dir: &Path,
    identity: &DidWebVhIdentityFixture,
) {
    let didwebvh_dir = storage_dir
        .join("identities")
        .join("didwebvh");
    std::fs::create_dir_all(&didwebvh_dir).expect("create didwebvh identity dir");

    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = serde_json::Map::new();
    if let Some(dna) = &identity.agent_dna {
        metadata.insert("agentDNA".to_string(), serde_json::Value::String(dna.clone()));
    }

    let record = serde_json::json!({
        "id": identity.identity_id.to_string(),
        "did": identity.did,
        "version": 1,
        "created_at": now,
        "updated_at": now,
        "metadata": metadata,
        "active": true,
    });
    std::fs::write(
        didwebvh_dir.join(format!("{}.json", identity.identity_id)),
        serde_json::to_string_pretty(&record).expect("serialise didwebvh identity"),
    )
    .expect("write didwebvh identity file");
}

fn secret_fixtures(surface_config: &SurfaceConfigBuilder) -> Vec<SecretFixture> {
    let mut secrets = Vec::new();
    for auth in surface_config
        .source_auth
        .iter()
        .chain(&surface_config.additional_source_auth)
    {
        if let SurfaceSourceAuthConfig::ApiKey(config) = auth {
            secrets.push(SecretFixture::new(&config.secret_id, &config.valid_key));
        }
    }
    if let Some(SurfaceSourceAuthConfig::ApiKey(config)) = &surface_config.alternate_variant_source_auth {
        secrets.push(SecretFixture::new(&config.secret_id, &config.valid_key));
    }

    if let Some(target_auth) = &surface_config.target_auth
        && let Some(secret_value) = &target_auth.secret_value
    {
        secrets.push(SecretFixture::new(&target_auth.secret_id, secret_value));
    }
    if let Some(proxy) = &surface_config.a2a_proxy_target {
        secrets.push(SecretFixture::new(&proxy.secret_id, &proxy.secret_value));
    }
    if let Some(caller_key) = &surface_config.caller_key
        && let Some(secret_value) = &caller_key.secret_value
    {
        secrets.push(SecretFixture::new(&caller_key.secret_id, secret_value));
    }
    if let Some(response_auth) = &surface_config.response_auth {
        secrets.push(SecretFixture::new(&response_auth.secret_id, &response_auth.secret_value));
    }
    if let Some(provider) = &surface_config.target_auth_provider {
        secrets.extend(target_auth_provider_secrets(provider));
    }
    if let Some(delegation) = &surface_config.credential_delegation {
        match &delegation.provider_kind {
            CredentialProviderKind::OAuth2AuthorizationCode => {
                for provider_id in
                    std::iter::once(&delegation.provider_id).chain(&surface_config.additional_oauth_providers)
                {
                    secrets.push(SecretFixture::new(format!("bdd-{provider_id}-client-id"), "bdd-client-id"));
                    secrets.push(SecretFixture::new(format!("bdd-{provider_id}-client-secret"), "bdd-client-secret"));
                }
                if surface_config.consent_confirmation {
                    secrets.push(SecretFixture::new(CONSENT_CONFIRMATION_CLIENT_ID, OIDC_CLIENT_ID));
                    secrets.push(SecretFixture::new(CONSENT_CONFIRMATION_CLIENT_SECRET, OIDC_CLIENT_SECRET));
                }
            }
            CredentialProviderKind::ApiKey { secret_id, secret_value } => {
                secrets.push(SecretFixture::new(secret_id, secret_value));
            }
            CredentialProviderKind::Unknown | CredentialProviderKind::ClientCredentials => {}
        }
    }
    secrets
}

fn api_key_provider_fixtures(surface_config: &SurfaceConfigBuilder) -> Vec<ApiKeyProviderFixture> {
    let mut api_key_providers = Vec::new();
    for auth in surface_config
        .source_auth
        .iter()
        .chain(&surface_config.additional_source_auth)
    {
        if let SurfaceSourceAuthConfig::ApiKeyProvider(config) = auth {
            let mut provider = ApiKeyProviderFixture::new(
                format!("key-provider-{}-{}", config.agent_id, config.key_id),
                &config.agent_id,
                &config.key_id,
                &config.client_id,
                &config.valid_key,
            );
            if let Some(created_at) = surface_config.api_key_provider_key_created_at {
                provider.created_at = created_at;
            }
            api_key_providers.push(provider);
        }
    }
    api_key_providers
}

fn credential_provider_fixtures(surface_config: &SurfaceConfigBuilder) -> Vec<CredentialProviderFixture> {
    let mut providers: Vec<_> = surface_config
        .target_auth_provider
        .iter()
        .map(target_auth_provider_fixture)
        .collect();
    providers.extend(delegation_provider_fixture(surface_config));
    providers.extend(
        surface_config
            .stored_credential_providers
            .iter()
            .cloned(),
    );
    providers
}

/// The secrets the Target credential provider reads: a JWT bearer provider's signing key, and
/// the client id and client secret a provider stores.
pub fn target_auth_provider_secrets(provider: &SurfaceTargetAuthProviderConfig) -> Vec<SecretFixture> {
    let mut secrets = Vec::new();
    if provider.grant == TargetAuthProviderGrant::JwtBearer {
        let signing_key = if provider.signing_key_is_service_account_file {
            target_auth_service_account_key_file()
        } else {
            target_auth_signing_key()
                .private_pem
                .clone()
        };
        secrets.push(SecretFixture::new(TARGET_AUTH_SIGNING_KEY_SECRET, &signing_key));
    }
    if provider.stores_client_id() {
        secrets.push(SecretFixture::new(TARGET_AUTH_CLIENT_ID_SECRET, TARGET_AUTH_CLIENT_ID_VALUE));
    }
    if provider.seeds_client_secret() {
        secrets.push(SecretFixture::new(TARGET_AUTH_CLIENT_SECRET_SECRET, TARGET_AUTH_CLIENT_SECRET_VALUE));
    }
    secrets
}

pub fn target_auth_provider_fixture(provider: &SurfaceTargetAuthProviderConfig) -> CredentialProviderFixture {
    let now = chrono::Utc::now();
    CredentialProviderFixture {
        id: TARGET_AUTH_PROVIDER_ID.to_string(),
        tenant_id: None,
        name: TARGET_AUTH_PROVIDER_ID.to_string(),
        provider_id: TARGET_AUTH_PROVIDER_ID.to_string(),
        provider_type: match provider.grant {
            TargetAuthProviderGrant::ClientCredentials => "oauth2_client_credentials",
            TargetAuthProviderGrant::AuthorizationCode => "oauth2_authorization_code",
            TargetAuthProviderGrant::JwtBearer => "oauth2_jwt_bearer",
        }
        .to_string(),
        authorization_endpoint: None,
        token_endpoint: Some(
            provider
                .token_endpoint
                .clone()
                .expect("the target credential provider's token endpoint must run before its fixture is written"),
        ),
        client_id_secret_ref: provider
            .stores_client_id()
            .then(|| TARGET_AUTH_CLIENT_ID_SECRET.to_string()),
        client_secret_secret_ref: provider
            .stores_client_secret()
            .then(|| TARGET_AUTH_CLIENT_SECRET_SECRET.to_string()),
        default_scopes: vec![TARGET_AUTH_PROVIDER_SCOPE.to_string()],
        callback_path: if provider.grant == TargetAuthProviderGrant::AuthorizationCode {
            format!("/v1/identity/oauth/callback/{TARGET_AUTH_PROVIDER_ID}")
        } else {
            String::new()
        },
        callback_url: None,
        token_refresh_enabled: false,
        api_key_secret_ref: None,
        authorization_response_issuer: None,
        max_consent_age_secs: None,
        jwt_settings: match provider.grant {
            TargetAuthProviderGrant::JwtBearer => Some(serde_json::json!({
                "jwt_issuer": TARGET_AUTH_JWT_ISSUER,
                "jwt_signing_key_secret_ref": TARGET_AUTH_SIGNING_KEY_SECRET,
                "jwt_key_id": (!provider.signing_key_is_service_account_file).then_some("bdd-target-key-id"),
                "jwt_subject": provider.jwt_subject,
                "client_authentication": provider
                    .client_authentication
                    .map(|method| method.api_value()),
            })),
            TargetAuthProviderGrant::ClientCredentials | TargetAuthProviderGrant::AuthorizationCode => provider
                .client_authentication
                .map(|method| serde_json::json!({ "client_authentication": method.api_value() })),
        },
        consent_confirmation: None,
        created_at: now,
        updated_at: now,
    }
}

fn delegation_provider_fixture(surface_config: &SurfaceConfigBuilder) -> Vec<CredentialProviderFixture> {
    let Some(delegation) = &surface_config.credential_delegation else {
        return Vec::new();
    };
    let now = chrono::Utc::now();
    let provider_id = delegation.provider_id.clone();
    match &delegation.provider_kind {
        CredentialProviderKind::Unknown | CredentialProviderKind::ClientCredentials => Vec::new(),
        CredentialProviderKind::OAuth2AuthorizationCode => {
            let mut providers = vec![oauth_provider_fixture(
                surface_config,
                &provider_id,
                delegation.scopes.clone(),
                surface_config
                    .oauth_authorization_response_issuer
                    .clone(),
                surface_config.oauth_max_consent_age_secs,
            )];
            providers.extend(
                surface_config
                    .additional_oauth_providers
                    .iter()
                    .map(|provider_id| oauth_provider_fixture(surface_config, provider_id, Vec::new(), None, None)),
            );
            providers
        }
        CredentialProviderKind::ApiKey { secret_id, .. } => vec![CredentialProviderFixture {
            id: surface_config.provider_record_id(&provider_id),
            tenant_id: delegation.tenant_id.clone(),
            name: provider_id.clone(),
            provider_id: provider_id.clone(),
            provider_type: "api_key".to_string(),
            authorization_endpoint: None,
            token_endpoint: None,
            client_id_secret_ref: None,
            client_secret_secret_ref: None,
            default_scopes: Vec::new(),
            callback_path: String::new(),
            callback_url: None,
            token_refresh_enabled: false,
            api_key_secret_ref: Some(secret_id.clone()),
            authorization_response_issuer: None,
            max_consent_age_secs: None,
            jwt_settings: None,
            consent_confirmation: None,
            created_at: now,
            updated_at: now,
        }],
    }
}

fn oauth_provider_fixture(
    surface_config: &SurfaceConfigBuilder,
    provider_id: &str,
    default_scopes: Vec<String>,
    authorization_response_issuer: Option<String>,
    max_consent_age_secs: Option<u64>,
) -> CredentialProviderFixture {
    let now = chrono::Utc::now();
    let base_url = surface_config
        .oauth_provider_base_url
        .as_ref()
        .expect("OAuth provider base URL must be configured before writing credential provider fixture");
    let record_id = surface_config.provider_record_id(provider_id);
    let tenant_id = surface_config
        .credential_delegation
        .as_ref()
        .filter(|delegation| delegation.provider_id == provider_id)
        .and_then(|delegation| delegation.tenant_id.clone());
    let own = surface_config
        .credential_delegation
        .as_ref()
        .is_some_and(|delegation| delegation.provider_id == provider_id);
    CredentialProviderFixture {
        id: record_id.clone(),
        tenant_id,
        name: provider_id.to_string(),
        provider_id: provider_id.to_string(),
        provider_type: "oauth2_authorization_code".to_string(),
        authorization_endpoint: Some(format!("{base_url}/authorize")),
        token_endpoint: Some(format!("{base_url}/token")),
        client_id_secret_ref: Some(format!("bdd-{provider_id}-client-id")),
        client_secret_secret_ref: Some(format!("bdd-{provider_id}-client-secret")),
        default_scopes,
        callback_path: format!("/v1/identity/oauth/callback/{record_id}"),
        callback_url: surface_config
            .oauth_callback_base_url
            .as_ref()
            .map(|base| format!("{base}/v1/identity/oauth/callback/{record_id}")),
        token_refresh_enabled: true,
        api_key_secret_ref: None,
        authorization_response_issuer,
        max_consent_age_secs,
        jwt_settings: surface_config
            .oauth_client_authentication
            .filter(|_| own)
            .map(|method| serde_json::json!({ "client_authentication": method.api_value() })),
        consent_confirmation: (own && surface_config.consent_confirmation)
            .then(|| consent_confirmation_json(surface_config)),
        created_at: now,
        updated_at: now,
    }
}

/// The `consent_confirmation` of a provider whose caller signs in at the callers' identity
/// provider, verified by the strategy that verifies the surface's JWT callers.
fn consent_confirmation_json(surface_config: &SurfaceConfigBuilder) -> serde_json::Value {
    let endpoints = surface_config
        .identity_provider_endpoints
        .as_ref()
        .expect("the identity provider must run before a provider that confirms its caller is written");
    serde_json::json!({
        "client_id_secret_ref": CONSENT_CONFIRMATION_CLIENT_ID,
        "client_secret_secret_ref": CONSENT_CONFIRMATION_CLIENT_SECRET,
        "authorization_endpoint": endpoints.authorization_endpoint,
        "token_endpoint": endpoints.token_endpoint,
        "jwt_verification_strategy_id": "bdd-jwt-strategy",
        "require": surface_config.consent_confirmation_required,
    })
}

fn policy_fixtures(surface_config: &SurfaceConfigBuilder) -> Vec<PolicyDefinitionFixture> {
    let mut policies = Vec::new();
    if let Some(policy) = &surface_config.mcp_tool_policy {
        policies.push(PolicyDefinitionFixture::new(
            &policy.policy_definition_id,
            format!("BDD {}", policy.policy_definition_id),
            &policy.rego,
        ));
    }
    if let Some(policy) = &surface_config.mcp_wildcard_tool_policy {
        policies.push(PolicyDefinitionFixture::new(
            &policy.policy_definition_id,
            format!("BDD {}", policy.policy_definition_id),
            &policy.rego,
        ));
    }
    if let Some(policy) = &surface_config.request_policy {
        policies.push(policy.clone());
    }
    if let Some(policy) = &surface_config.response_policy {
        policies.push(policy.clone());
    }
    if let Some(policy) = &surface_config.inbound_policy {
        policies.push(policy.clone());
    }
    if let Some(policy) = &surface_config.mcp_tool_gating_condition_policy {
        policies.push(policy.clone());
    }
    if let Some(policy) = &surface_config.transit_shared_policy {
        policies.push(policy.clone());
    }
    for transit_point in &surface_config.transit_points {
        if let Some(policy) = &transit_point.policy {
            policies.push(policy.clone());
        }
    }
    if let Some(policy) = &surface_config.alternate_variant_inbound_policy {
        policies.push(PolicyDefinitionFixture::new(
            &policy.policy_definition_id,
            format!("BDD {}", policy.policy_definition_id),
            &policy.rego,
        ));
    }
    if let Some(policy) = &surface_config.alternate_variant_target_policy {
        policies.push(PolicyDefinitionFixture::new(
            &policy.policy_definition_id,
            format!("BDD {}", policy.policy_definition_id),
            &policy.rego,
        ));
    }
    policies
}

/// The MCP issuer a gateway written with `mcp_issuer` serves, under its inbound public origin
/// and the `/api` identity mount.
pub fn mcp_issuer() -> String {
    format!("{PROTECTED_RESOURCE_PUBLIC_ORIGIN}/api/oauth2/mcp")
}
