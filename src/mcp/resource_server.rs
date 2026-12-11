use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocols::protected_resource::{self, ResourceTokenError};
use crate::sts::mcp_profile::{McpIssuerProfile, canonical_https_url};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpResourceServerConfig {
    pub resource: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Clone)]
pub struct ResourceServerAuthContext {
    pub issuer: std::sync::Arc<crate::identity::VCIssuer>,
    pub keys: std::sync::Arc<crate::jwt_bearer::JwksClient>,
    pub sts_token_origins: Option<std::sync::Arc<dyn crate::sts::token_origin::StsTokenOrigins>>,
}

#[derive(Clone)]
pub struct TransitMetadataState {
    pub network: std::sync::Arc<crate::config::NetworkConfig>,
    pub surfaces: Vec<std::sync::Arc<std::sync::RwLock<crate::state::OutboundSurfaceState>>>,
    pub port: u16,
}

pub async fn transit_metadata(
    axum::extract::State(state): axum::extract::State<TransitMetadataState>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Response {
    let Some(profile) = state
        .network
        .sts
        .mcp_issuer
        .as_ref()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(suffix) = uri
        .path()
        .strip_prefix("/.well-known/oauth-protected-resource")
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let requested_path = if suffix.is_empty() {
        "/"
    } else {
        suffix
    };
    let origins = state
        .network
        .get_listener_by_port(state.port)
        .map(|listener| listener.external_urls.clone())
        .unwrap_or_default();
    let mut result = None;
    for live in &state.surfaces {
        let Ok(live) = live.read() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let surface = live.surface.clone();
        drop(live);
        if surface.status != crate::config::agent_surface::SurfaceStatus::Active {
            continue;
        }
        for alias in std::iter::once(None).chain(
            surface
                .variants
                .iter()
                .filter(|variant| variant.enabled)
                .map(|variant| Some(variant.alias.as_str())),
        ) {
            let Ok(resolved) = surface.resolve_variant(alias) else {
                continue;
            };
            let Some(transit) = resolved.transit.as_ref() else {
                continue;
            };
            for point in &transit.points {
                let Some(authorization) = point
                    .mcp_http
                    .as_ref()
                    .and_then(|http| http.authorization.as_ref())
                else {
                    continue;
                };
                let listener = point
                    .listen_address
                    .as_deref()
                    .or(transit
                        .outbound_listen_address
                        .as_deref());
                if listener.and_then(|address| {
                    state
                        .network
                        .map_url_to_port_for_type(address, Some("outbound"))
                }) != Some(state.port)
                {
                    continue;
                }
                let base = resolved
                    .access_point
                    .route
                    .trim_end_matches('/');
                let path = point
                    .listen_path
                    .clone()
                    .unwrap_or_else(|| {
                        format!("{}{base}/{}", crate::proxy::outbound_handler::TP_OUTBOUND_PATH_PREFIX, point.alias)
                    });
                if authorization
                    .validate_endpoint(&origins, &path)
                    .is_err()
                {
                    continue;
                }
                let Ok(authorization) = authorization.for_transit_variant(base, point, alias) else {
                    continue;
                };
                if url::Url::parse(&authorization.resource).is_ok_and(|resource| resource.path() != requested_path) {
                    continue;
                }
                let Ok(metadata) = authorization.metadata(profile) else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                if result
                    .replace(metadata)
                    .is_some()
                {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
        }
    }
    match result {
        Some(metadata) => ([(header::CACHE_CONTROL, "no-store")], axum::Json(metadata)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

impl ResourceServerAuthContext {
    pub async fn authenticate_proxy(
        &self,
        proxy: &crate::mcp_proxies::types::McpProxy,
        network: &crate::config::NetworkConfig,
        headers: &axum::http::HeaderMap,
    ) -> Result<Option<crate::source_auth::AuthenticatedIdentity>, ResourceTokenError> {
        let Some(authorization) = proxy
            .mcp_http
            .as_ref()
            .and_then(|http| http.authorization.as_ref())
        else {
            return Ok(None);
        };
        let Some(profile) = network
            .sts
            .mcp_issuer
            .as_ref()
        else {
            return Err(ResourceTokenError::Unavailable);
        };
        authorization
            .validate_endpoint(&network.get_inbound_external_urls(), &proxy.full_path())
            .map_err(|_| ResourceTokenError::Unavailable)?;
        profile
            .validate_network(network)
            .map_err(|_| ResourceTokenError::Unavailable)?;
        let reach = self
            .sts_token_origins
            .as_deref()
            .map(|origins| crate::sts::token_origin::TokenReach {
                origins,
                surface: &proxy.name,
                tenant_id: proxy.tenant_id.as_deref(),
            });
        authorization
            .authenticate(headers, profile, &self.issuer, self.keys.clone(), reach)
            .await
            .map(Some)
    }
}

pub async fn surface_metadata(
    axum::extract::State(state): axum::extract::State<crate::state::MultiSurfaceProxyState>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> Response {
    let Some(profile) = state
        .network_config
        .sts
        .mcp_issuer
        .as_ref()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(suffix) = uri
        .path()
        .strip_prefix("/.well-known/oauth-protected-resource")
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let requested_path = if suffix.is_empty() {
        "/"
    } else {
        suffix
    };
    let surfaces = state
        .channels
        .read()
        .await
        .iter()
        .map(|channel| channel.surface.clone())
        .collect::<Vec<_>>();
    let mut result = None;
    for surface in surfaces {
        if surface.status != crate::config::agent_surface::SurfaceStatus::Active
            || surface.access_point.protocol != crate::config::agent_surface::SurfaceProtocol::Mcp
        {
            continue;
        }
        let Some(authorization) = surface
            .mcp_http
            .as_ref()
            .and_then(|http| http.authorization.as_ref())
        else {
            continue;
        };
        let Ok(resource) = canonical_https_url(&authorization.resource) else {
            continue;
        };
        let prefix = if resource.path() == "/" {
            ""
        } else {
            resource.path()
        };
        let Some(parsed) = crate::proxy::route_variant::parse_route_with_variant(requested_path, prefix) else {
            continue;
        };
        let exact_resource = parsed.tail.is_empty() || (resource.path() == "/" && parsed.tail == "/");
        if !exact_resource {
            continue;
        }
        if let Some(alias) = parsed.alias {
            if !surface
                .variants
                .iter()
                .any(|variant| variant.alias == alias && variant.enabled)
            {
                continue;
            }
        } else if surface
            .default_variant_id
            .as_ref()
            .is_some_and(|id| {
                !surface
                    .variants
                    .iter()
                    .any(|variant| &variant.id == id && variant.enabled)
            })
        {
            continue;
        }
        let Ok(resolved) = surface.resolve_variant(parsed.alias) else {
            continue;
        };
        let Some(authorization) = resolved
            .mcp_http
            .as_ref()
            .and_then(|http| http.authorization.as_ref())
        else {
            continue;
        };
        let Ok(authorization) = authorization.for_variant(parsed.alias) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let origins = state
            .network_config
            .map_url_to_port(
                &resolved
                    .access_point
                    .listen_address,
            )
            .and_then(|port| {
                state
                    .network_config
                    .get_listener_by_port(port)
            })
            .map(|listener| listener.external_urls.clone())
            .unwrap_or_default();
        let expected_path = match parsed.alias {
            Some(alias) => format!("{}${alias}", resolved.access_point.route),
            None => resolved
                .access_point
                .route
                .clone(),
        };
        if expected_path != requested_path
            || authorization
                .validate_endpoint(&origins, &expected_path)
                .is_err()
            || resolved.has_source_auth()
            || profile
                .validate_network(&state.network_config)
                .is_err()
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let Ok(metadata) = authorization.metadata(profile) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        if result
            .replace(metadata)
            .is_some()
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    if let Some(store) = state.mcp_proxy_store.as_ref() {
        use crate::mcp_proxies::McpProxyStore;
        let Ok(proxies) = store.list_all().await else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        for proxy in proxies {
            if proxy.status != crate::mcp_proxies::types::McpProxyStatus::Active || proxy.full_path() != requested_path
            {
                continue;
            }
            let Some(authorization) = proxy
                .mcp_http
                .as_ref()
                .and_then(|http| http.authorization.as_ref())
            else {
                continue;
            };
            if authorization
                .validate_endpoint(
                    &state
                        .network_config
                        .get_inbound_external_urls(),
                    requested_path,
                )
                .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let Ok(metadata) = authorization.metadata(profile) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            if result
                .replace(metadata)
                .is_some()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    }
    match result {
        Some(metadata) => ([(header::CACHE_CONTROL, "no-store")], axum::Json(metadata)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A resource URI an endpoint declares for Resource Server checks.
///
/// `served` says whether the endpoint's runtime check would accept it: the
/// resource's origin must be a public URL of the endpoint's listener and its
/// path the endpoint's own path. A declaration that is not served fails closed
/// at request time, so it grants nothing and never counts as owning the
/// resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDeclaration {
    pub resource: String,
    pub served: bool,
}

/// Every resource a surface declares — the base Access Point, each enabled
/// variant, and their Transit Points, including the protected resource an
/// Access Point's caller authentication publishes — checked against the same origins and
/// paths the Access Point (`src/proxy/handler.rs`) and Transit
/// (`src/proxy/outbound_handler.rs`) runtime checks use.
///
/// STS ownership decisions must cover every audience a token could later be
/// accepted under, not just the base one.
pub fn surface_resource_declarations(
    surface: &crate::config::agent_surface::AgentSurface,
    network: &crate::config::NetworkConfig,
) -> Vec<ResourceDeclaration> {
    let listener_origins = |port: Option<u16>| {
        port.and_then(|port| network.get_listener_by_port(port))
            .map(|listener| listener.external_urls.clone())
            .unwrap_or_default()
    };
    let mut declarations = Vec::new();
    let aliases = std::iter::once(None).chain(
        surface
            .variants
            .iter()
            .filter(|variant| variant.enabled)
            .map(|variant| Some(variant.alias.as_str())),
    );
    for alias in aliases {
        let Ok(resolved) = surface.resolve_variant(alias) else {
            continue;
        };
        if let Some(authorization) = resolved
            .mcp_http
            .as_ref()
            .and_then(|http| http.authorization.as_ref())
            && let Ok(derived) = authorization.for_variant(alias)
        {
            let path = match alias {
                Some(alias) => format!("{}${alias}", resolved.access_point.route),
                None => resolved
                    .access_point
                    .route
                    .clone(),
            };
            let origins = listener_origins(
                network.map_url_to_port(
                    &resolved
                        .access_point
                        .listen_address,
                ),
            );
            declarations.push(ResourceDeclaration {
                served: derived
                    .validate_endpoint(&origins, &path)
                    .is_ok(),
                resource: derived.resource,
            });
        }
        if let Some(protected) = resolved.protected_resource()
            && let Ok(derived) = protected.for_variant(alias)
        {
            declarations.push(ResourceDeclaration {
                served: matches!(
                    protected_resource::access_point_protected_resource(&resolved, alias, network),
                    Some(Ok(_))
                ),
                resource: derived.resource,
            });
        }
        let Some(transit) = resolved.transit.as_ref() else {
            continue;
        };
        let base_route = resolved
            .access_point
            .route
            .trim_end_matches('/');
        for point in &transit.points {
            let Some(authorization) = point
                .mcp_http
                .as_ref()
                .and_then(|http| http.authorization.as_ref())
            else {
                continue;
            };
            let Ok(derived) = authorization.for_transit_variant(base_route, point, alias) else {
                continue;
            };
            // The Transit runtime checks the point's own resource against its
            // unaliased path, then derives the variant resource from it.
            let path = point
                .listen_path
                .clone()
                .unwrap_or_else(|| {
                    format!("{}{base_route}/{}", crate::proxy::outbound_handler::TP_OUTBOUND_PATH_PREFIX, point.alias)
                });
            let origins = listener_origins(
                point
                    .listen_address
                    .as_deref()
                    .or(transit
                        .outbound_listen_address
                        .as_deref())
                    .and_then(|address| network.map_url_to_port_for_type(address, Some("outbound"))),
            );
            declarations.push(ResourceDeclaration {
                served: authorization
                    .validate_endpoint(&origins, &path)
                    .is_ok(),
                resource: derived.resource,
            });
        }
    }
    declarations
}

/// The resource a standalone MCP Proxy declares, checked the way
/// `ResourceServerAuthContext::authenticate_proxy` checks it.
pub fn proxy_resource_declaration(
    proxy: &crate::mcp_proxies::types::McpProxy,
    network: &crate::config::NetworkConfig,
) -> Option<ResourceDeclaration> {
    let authorization = proxy
        .mcp_http
        .as_ref()?
        .authorization
        .as_ref()?;
    Some(ResourceDeclaration {
        resource: authorization.resource.clone(),
        served: authorization
            .validate_endpoint(&network.get_inbound_external_urls(), &proxy.full_path())
            .is_ok(),
    })
}

impl McpResourceServerConfig {
    pub fn for_transit_variant(
        &self,
        surface_route: &str,
        point: &crate::config::agent_surface::TransitPoint,
        alias: Option<&str>,
    ) -> Result<Self, String> {
        let mut authorization = self.for_variant(alias)?;
        if point.listen_path.is_none()
            && let Some(alias) = alias
        {
            let mut resource = canonical_https_url(&authorization.resource).map_err(|error| error.to_string())?;
            resource.set_path(&format!(
                "{}{}${alias}/{}",
                crate::proxy::outbound_handler::TP_OUTBOUND_PATH_PREFIX,
                surface_route.trim_end_matches('/'),
                point.alias
            ));
            authorization.resource = resource.to_string();
        }
        Ok(authorization)
    }

    pub fn for_variant(
        &self,
        alias: Option<&str>,
    ) -> Result<Self, String> {
        self.validate()?;
        let Some(alias) = alias else {
            return Ok(self.clone());
        };
        Ok(Self {
            resource: protected_resource::variant_resource(&self.resource, alias)?,
            scopes: self.scopes.clone(),
        })
    }

    pub fn validate_endpoint(
        &self,
        public_origins: &[String],
        path: &str,
    ) -> Result<(), String> {
        self.validate()?;
        protected_resource::validate_endpoint(&self.resource, public_origins, path)
    }

    /// Verifies the caller's resource token and, with `reach`, refuses one
    /// minted for a managed connection that may not reach the surface.
    pub async fn authenticate(
        &self,
        headers: &axum::http::HeaderMap,
        profile: &McpIssuerProfile,
        issuer: &crate::identity::VCIssuer,
        keys: std::sync::Arc<crate::jwt_bearer::JwksClient>,
        reach: Option<crate::sts::token_origin::TokenReach<'_>>,
    ) -> Result<crate::source_auth::AuthenticatedIdentity, ResourceTokenError> {
        let jwks = issuer
            .token_signing_jwks()
            .await
            .map_err(|_| ResourceTokenError::Unavailable)?;
        self.verify_token(headers, profile, &jwks, keys, reach)
            .await
    }

    async fn verify_token(
        &self,
        headers: &axum::http::HeaderMap,
        profile: &McpIssuerProfile,
        jwks: &Value,
        keys: std::sync::Arc<crate::jwt_bearer::JwksClient>,
        reach: Option<crate::sts::token_origin::TokenReach<'_>>,
    ) -> Result<crate::source_auth::AuthenticatedIdentity, ResourceTokenError> {
        let mut authorization = headers
            .get_all(header::AUTHORIZATION)
            .iter();
        let first = authorization
            .next()
            .ok_or(ResourceTokenError::Missing)?;
        if authorization.next().is_some() {
            return Err(ResourceTokenError::Invalid);
        }
        let authorization = first
            .to_str()
            .map_err(|_| ResourceTokenError::Invalid)?;
        let (scheme, token) = authorization
            .split_once(' ')
            .ok_or(ResourceTokenError::Invalid)?;
        if !scheme.eq_ignore_ascii_case("Bearer")
            || token.is_empty()
            || token.len() > 16 * 1024
            || token
                .bytes()
                .any(|byte| byte.is_ascii_whitespace())
        {
            return Err(ResourceTokenError::Invalid);
        }
        let jose = token
            .split('.')
            .next()
            .and_then(|header| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, header).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .ok_or(ResourceTokenError::Invalid)?;
        let alg = jose
            .get("alg")
            .and_then(Value::as_str);
        if jose
            .get("typ")
            .and_then(Value::as_str)
            != Some("at+jwt")
            || !matches!(alg, Some("EdDSA" | crate::jwt_bearer::ml_dsa::ALG))
        {
            return Err(ResourceTokenError::Invalid);
        }
        let strategy = crate::sts::handlers::gateway_self_trust_strategy(&profile.issuer, jwks)
            .map_err(|_| ResourceTokenError::Unavailable)?;
        let claims = crate::jwt_bearer::JwtBearerVerifier::new(keys)
            .validate(
                token,
                &strategy,
                std::slice::from_ref(&self.resource),
                crate::jwt_bearer::models::AudienceClaim::Aud,
            )
            .await
            .map_err(|_| ResourceTokenError::Invalid)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ResourceTokenError::Unavailable)?
            .as_secs();
        self.validate_verified_claims(profile, &claims, now)?;
        if let Some(reach) = reach {
            reach
                .ensure(&claims)
                .await
                .map_err(|refusal| match refusal {
                    crate::sts::token_origin::ReachRefusal::Unavailable => ResourceTokenError::Unavailable,
                    crate::sts::token_origin::ReachRefusal::Refused => ResourceTokenError::Invalid,
                })?;
        }
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or(ResourceTokenError::Invalid)?
            .to_string();
        Ok(crate::source_auth::AuthenticatedIdentity::JwtBearer {
            subject,
            principal_claim: crate::jwt_bearer::models::DEFAULT_PRINCIPAL_CLAIM.to_string(),
            claims,
            verification: crate::source_auth::JwtVerification::of(
                &strategy,
                std::slice::from_ref(&self.resource),
                crate::jwt_bearer::models::AudienceClaim::Aud,
            ),
            strategy_id: None,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        protected_resource::validate_resource(&self.resource, &self.scopes)
    }

    pub fn metadata_url(&self) -> Result<url::Url, String> {
        self.validate()?;
        protected_resource::metadata_url(&self.resource)
    }

    pub fn metadata(
        &self,
        profile: &McpIssuerProfile,
    ) -> Result<Value, String> {
        self.validate()?;
        profile
            .validate()
            .map_err(|error| error.to_string())?;
        Ok(protected_resource::metadata_document(&self.resource, std::slice::from_ref(&profile.issuer), &self.scopes))
    }

    pub fn validate_verified_claims(
        &self,
        profile: &McpIssuerProfile,
        claims: &Value,
        now: u64,
    ) -> Result<(), ResourceTokenError> {
        self.validate()
            .map_err(|_| ResourceTokenError::Unavailable)?;
        profile
            .validate()
            .map_err(|_| ResourceTokenError::Unavailable)?;
        if claims
            .get("iss")
            .and_then(Value::as_str)
            != Some(profile.issuer.as_str())
            || profile
                .validate_subject(claims, crate::jwt_bearer::models::DEFAULT_PRINCIPAL_CLAIM, now)
                .is_err()
            || !claims
                .get("aud")
                .is_some_and(|audience| match audience {
                    Value::String(audience) => audience == &self.resource,
                    Value::Array(audiences) => {
                        !audiences.is_empty()
                            && audiences
                                .iter()
                                .all(|audience| {
                                    audience
                                        .as_str()
                                        .is_some_and(|value| !value.is_empty())
                                })
                            && audiences
                                .iter()
                                .any(|audience| audience.as_str() == Some(self.resource.as_str()))
                    }
                    _ => false,
                })
        {
            return Err(ResourceTokenError::Invalid);
        }
        let scopes = match claims.get("scope") {
            None => "",
            Some(Value::String(scopes)) => scopes.as_str(),
            _ => return Err(ResourceTokenError::Invalid),
        };
        if self
            .scopes
            .iter()
            .any(|required| {
                !scopes
                    .split(' ')
                    .any(|granted| granted == required)
            })
        {
            return Err(ResourceTokenError::InsufficientScope);
        }
        Ok(())
    }

    pub fn challenge(
        &self,
        error: ResourceTokenError,
    ) -> Response {
        let Ok(metadata) = self.metadata_url() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut response = error
            .status_code()
            .into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if error == ResourceTokenError::Unavailable {
            return response;
        }
        let Some(challenge) = protected_resource::challenge_header(&metadata, error, &self.scopes) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
        response
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::protocols::protected_resource::fixtures::{
        ISSUER, discovery_network, discovery_surface, jwt_bearer_method,
    };

    #[test]
    fn a_declaration_counts_as_served_only_on_its_own_origin_and_path() {
        let network: crate::config::NetworkConfig = serde_json::from_value(json!({
            "did": {"domain": "gateway.example"},
            "webauthn": {"rp_id": "gateway.example", "external_origin": "https://gateway.example"},
            "integration": {"types": [], "categories": []},
            "listeners": [
                {"id": "in", "name": "in", "bind_address": "0.0.0.0", "port": 8443, "protocol": "https",
                    "external_urls": ["https://gateway.example"]},
                {"id": "out", "name": "out", "bind_address": "0.0.0.0", "port": 8444, "protocol": "https",
                    "external_urls": ["https://outbound.example"], "listener_type": "outbound"}
            ],
            "routes": {}
        }))
        .unwrap();
        let point = |alias: &str, resource: &str| {
            json!({"alias": alias, "protocol": "mcp", "target_endpoint": "https://tools.example/mcp",
                "mcp_http": {"authorization": {"resource": resource, "scopes": []}}})
        };
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "s", "name": "s",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "https://tools.example/mcp"},
            "mcp_http": {"authorization": {"resource": "https://gateway.example/mcp", "scopes": []}},
            "variants": [{"id": "beta", "alias": "beta", "name": "Beta", "enabled": true, "overrides": {}}],
            "transit": {"outbound_listen_address": "https://outbound.example", "points": [
                point("partner", "https://outbound.example/outbound/mcp/partner"),
                // Another endpoint's path, and an origin no listener has.
                point("squat", "https://outbound.example/other"),
                point("elsewhere", "https://elsewhere.example/outbound/mcp/elsewhere"),
            ]}
        }))
        .unwrap();
        let served = |resource: &str| ResourceDeclaration {
            resource: resource.into(),
            served: true,
        };
        let refused = |resource: &str| ResourceDeclaration {
            resource: resource.into(),
            served: false,
        };
        assert_eq!(
            surface_resource_declarations(&surface, &network),
            vec![
                served("https://gateway.example/mcp"),
                served("https://outbound.example/outbound/mcp/partner"),
                refused("https://outbound.example/other"),
                refused("https://elsewhere.example/outbound/mcp/elsewhere"),
                served("https://gateway.example/mcp$beta"),
                served("https://outbound.example/outbound/mcp$beta/partner"),
                refused("https://outbound.example/outbound/mcp$beta/squat"),
                refused("https://elsewhere.example/outbound/mcp$beta/elsewhere"),
            ]
        );

        let mut surface = surface;
        surface.access_point.route = "/moved".into();
        assert!(
            !surface_resource_declarations(&surface, &network)[0].served,
            "the resource no longer matches the route"
        );

        let mut proxy = crate::mcp_proxies::types::McpProxy::new(
            "api".into(),
            String::new(),
            "https://api.example".into(),
            "openapi: 3.0.0".into(),
            "/mcp".into(),
            "/api".into(),
        );
        assert_eq!(proxy_resource_declaration(&proxy, &network), None);
        proxy.mcp_http = serde_json::from_value(
            json!({"authorization": {"resource": "https://gateway.example/mcp/api", "scopes": []}}),
        )
        .unwrap();
        assert_eq!(proxy_resource_declaration(&proxy, &network), Some(served("https://gateway.example/mcp/api")));
        proxy.endpoint_path = "/moved".into();
        assert_eq!(proxy_resource_declaration(&proxy, &network), Some(refused("https://gateway.example/mcp/api")));
    }

    #[tokio::test]
    async fn resource_tokens_require_valid_signatures_explicit_type_and_one_bearer() {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let signing = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let encoding = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "key-1", "x": encoding.encode(signing.verifying_key().as_bytes())}]});
        let keys = std::sync::Arc::new(crate::jwt_bearer::JwksClient::new());
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/mcp/".into(),
            scopes: vec!["read".into()],
        };
        let profile = McpIssuerProfile {
            issuer: "https://gateway.example/oauth2/mcp".into(),
        };
        assert_eq!(
            config
                .metadata_url()
                .unwrap()
                .path(),
            "/.well-known/oauth-protected-resource/mcp/"
        );
        let claims = json!({"iss": profile.issuer, "sub": "user", "aud": config.resource, "exp": chrono::Utc::now().timestamp() + 60, "scope": "read"});
        let sign = |typ| {
            let header =
                encoding.encode(serde_json::to_vec(&json!({"alg": "EdDSA", "typ": typ, "kid": "key-1"})).unwrap());
            let payload = encoding.encode(serde_json::to_vec(&claims).unwrap());
            let content = format!("{header}.{payload}");
            let signature = encoding.encode(
                signing
                    .sign(content.as_bytes())
                    .to_bytes(),
            );
            format!("{content}.{signature}")
        };
        let mut headers = axum::http::HeaderMap::new();
        assert_eq!(
            config
                .verify_token(&headers, &profile, &jwks, keys.clone(), None)
                .await,
            Err(ResourceTokenError::Missing)
        );
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", sign("at+jwt"))).unwrap());
        let identity = config
            .verify_token(&headers, &profile, &jwks, keys.clone(), None)
            .await
            .unwrap();
        assert_eq!(identity.jwt_claims().unwrap()["sub"], "user");
        let gateway_keys = crate::sts::handlers::gateway_self_trust_strategy(&profile.issuer, &jwks).unwrap();
        let verification = identity
            .jwt_verification()
            .unwrap();
        assert_eq!(
            verification,
            &crate::source_auth::JwtVerification::of(
                &gateway_keys,
                std::slice::from_ref(&config.resource),
                crate::jwt_bearer::models::AudienceClaim::Aud,
            ),
            "a resource token is bound to the gateway's own signing keys and the resource"
        );
        assert!(
            verification
                .key_source
                .starts_with("inline_jwks:sha256:")
        );
        assert_eq!(verification.audiences, std::slice::from_ref(&config.resource));
        assert!(
            matches!(&identity, crate::source_auth::AuthenticatedIdentity::JwtBearer { strategy_id: None, .. }),
            "no Caller Context strategy verified a Resource Server token: {identity:?}"
        );
        let identity_claims = ["sub".to_string()];
        let keyed = crate::proxy::caller_key::KeyedCaller::of(&identity, &identity_claims)
            .expect("a resource token caller gets a caller key");
        assert_eq!((keyed.issuer, keyed.claim, keyed.value), (profile.issuer.as_str(), "sub", "user"));
        assert_eq!(keyed.verification, verification);
        headers.append(header::AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        assert_eq!(
            config
                .verify_token(&headers, &profile, &jwks, keys.clone(), None)
                .await,
            Err(ResourceTokenError::Invalid)
        );
        for token in [
            sign("oauth-id-jag+jwt"),
            sign("JWT"),
            format!(
                "{}.bad",
                sign("at+jwt")
                    .rsplit_once('.')
                    .unwrap()
                    .0
            ),
        ] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
            assert_eq!(
                config
                    .verify_token(&headers, &profile, &jwks, keys.clone(), None)
                    .await,
                Err(ResourceTokenError::Invalid)
            );
        }
    }

    /// A resource token the trust agent signs with an ML-DSA-87 key is
    /// accepted under that key's AKP JWK, and its `Authorization` header stays
    /// within the default MCP header budget; one naming another algorithm for
    /// that key, or with a forged signature, is refused.
    #[tokio::test]
    async fn ml_dsa_87_resource_tokens_verify_and_fit_the_default_header_budget() {
        use crate::jwt_bearer::ml_dsa::test_key::{key, sign};

        let (seed, public) = key(5);
        let (forger, _) = key(6);
        let issuer = "https://gateway.example/oauth2/mcp";
        let kid =
            "did:webvh:QmXq4bS5uXbYvXqU8fJyZpWJ8xKfSPLqZ4oD7wWZ8bWbUP:gateway.example.com:vta-issuer:orders#key-0";
        let jwks = json!({ "keys": [crate::jwt_bearer::ml_dsa::public_jwk(&public, kid)] });
        let keys = std::sync::Arc::new(crate::jwt_bearer::JwksClient::new());
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/mcp/".into(),
            scopes: vec!["read".into()],
        };
        let profile = McpIssuerProfile { issuer: issuer.into() };
        let claims = json!({
            "iss": issuer, "sub": "did:example:user", "aud": config.resource, "client_id": "alpha",
            "exp": chrono::Utc::now().timestamp() + 300, "iat": chrono::Utc::now().timestamp(),
            "jti": uuid::Uuid::new_v4().to_string(), "scope": "read",
        });
        let header = |alg: &str| json!({ "alg": alg, "typ": "at+jwt", "kid": kid });
        let bearer = |token: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
            headers
        };

        let token = sign(&seed, &header("ML-DSA-87"), &claims);
        let headers = bearer(&token);
        let identity = config
            .verify_token(&headers, &profile, &jwks, keys.clone(), None)
            .await
            .expect("an ML-DSA-87 resource token verifies");
        assert_eq!(identity.jwt_claims().unwrap()["sub"], "did:example:user");
        let limits = crate::mcp::modern_http::HttpLimits::from(&crate::config::McpHttpConfig::default());
        assert!(token.len() < 8 * 1024, "an ML-DSA-87 token is about 7 KB: {}", token.len());
        assert!(
            crate::mcp::modern_http::validate_header_budget(&headers, limits).is_ok(),
            "the token fits the default {} byte MCP header budget",
            limits.max_header_bytes
        );

        for refused in [
            sign(&seed, &header("EdDSA"), &claims),
            sign(&seed, &header("ML-DSA-65"), &claims),
            sign(&seed, &header("none"), &claims),
            sign(&forger, &header("ML-DSA-87"), &claims),
        ] {
            assert_eq!(
                config
                    .verify_token(&bearer(&refused), &profile, &jwks, keys.clone(), None)
                    .await,
                Err(ResourceTokenError::Invalid)
            );
        }
    }

    /// The origin of each test token: `alpha` belongs to `tenant-a`, `global`
    /// to no tenant, and `broken` cannot be read.
    struct TenantOrigins;

    #[async_trait::async_trait]
    impl crate::sts::token_origin::StsTokenOrigins for TenantOrigins {
        async fn origin(
            &self,
            claims: &Value,
        ) -> anyhow::Result<crate::sts::token_origin::TokenOrigin> {
            use crate::sts::token_origin::TokenOrigin;
            Ok(match claims["client_id"].as_str() {
                Some("alpha") => TokenOrigin::Connection {
                    tenant_id: Some("tenant-a".into()),
                },
                Some("global") => TokenOrigin::Connection { tenant_id: None },
                Some("broken") => anyhow::bail!("unreadable"),
                _ => TokenOrigin::UnknownConnection,
            })
        }
    }

    #[tokio::test]
    async fn a_resource_token_is_accepted_only_from_a_connection_that_may_reach_the_surface() {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let signing = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let encoding = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "key-1", "x": encoding.encode(signing.verifying_key().as_bytes())}]});
        let keys = std::sync::Arc::new(crate::jwt_bearer::JwksClient::new());
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/mcp/".into(),
            scopes: vec!["read".into()],
        };
        let profile = McpIssuerProfile {
            issuer: "https://gateway.example/oauth2/mcp".into(),
        };
        let bearer = |client_id: Option<&str>| {
            let mut claims = json!({"iss": profile.issuer, "sub": "user", "aud": config.resource, "exp": chrono::Utc::now().timestamp() + 60, "scope": "read"});
            if let Some(client_id) = client_id {
                claims["client_id"] = json!(client_id);
            }
            let header =
                encoding.encode(serde_json::to_vec(&json!({"alg": "EdDSA", "typ": "at+jwt", "kid": "key-1"})).unwrap());
            let payload = encoding.encode(serde_json::to_vec(&claims).unwrap());
            let content = format!("{header}.{payload}");
            let signature = encoding.encode(
                signing
                    .sign(content.as_bytes())
                    .to_bytes(),
            );
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {content}.{signature}")).unwrap(),
            );
            headers
        };
        let verify = |client_id: Option<&'static str>, tenant_id: Option<&'static str>| {
            let (config, profile, jwks, keys) = (&config, &profile, &jwks, keys.clone());
            let headers = bearer(client_id);
            async move {
                let reach = crate::sts::token_origin::TokenReach {
                    origins: &TenantOrigins,
                    surface: "surface-b",
                    tenant_id,
                };
                config
                    .verify_token(&headers, profile, jwks, keys, Some(reach))
                    .await
                    .map(|identity| identity.jwt_claims().unwrap()["sub"].clone())
            }
        };

        assert_eq!(verify(Some("alpha"), Some("tenant-a")).await, Ok(json!("user")));
        assert_eq!(verify(Some("alpha"), None).await, Ok(json!("user")));
        assert_eq!(verify(Some("global"), Some("tenant-b")).await, Ok(json!("user")));
        assert_eq!(verify(Some("alpha"), Some("tenant-b")).await, Err(ResourceTokenError::Invalid));
        assert_eq!(verify(Some("deleted"), Some("tenant-a")).await, Err(ResourceTokenError::Invalid));
        assert_eq!(verify(None, Some("tenant-a")).await, Err(ResourceTokenError::Invalid));
        assert_eq!(verify(Some("broken"), Some("tenant-a")).await, Err(ResourceTokenError::Unavailable));
    }

    #[test]
    fn protected_resource_metadata_and_challenges_use_only_canonical_configuration() {
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/surfaces/alpha".into(),
            scopes: vec!["read".into(), "write".into()],
        };
        let profile = McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        assert!(
            config
                .validate_endpoint(&["https://gateway.example".into()], "/surfaces/alpha")
                .is_ok()
        );
        assert!(
            config
                .validate_endpoint(&["https://other.example".into()], "/surfaces/alpha")
                .is_err()
        );
        assert!(
            config
                .validate_endpoint(&["https://gateway.example".into()], "/surfaces/beta")
                .is_err()
        );
        assert_eq!(
            config
                .for_variant(Some("review"))
                .unwrap()
                .resource,
            "https://gateway.example/surfaces/alpha$review"
        );
        assert_eq!(
            config
                .metadata_url()
                .unwrap()
                .as_str(),
            "https://gateway.example/.well-known/oauth-protected-resource/surfaces/alpha"
        );
        let metadata = config
            .metadata(&profile)
            .unwrap();
        assert_eq!(metadata["resource"], config.resource);
        assert_eq!(metadata["authorization_servers"], json!([profile.issuer]));
        assert_eq!(metadata["bearer_methods_supported"], json!(["header"]));
        let missing = config.challenge(ResourceTokenError::Missing);
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !missing.headers()[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("invalid_token")
        );
        let forbidden = config.challenge(ResourceTokenError::InsufficientScope);
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(
            forbidden.headers()[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("scope=\"read write\"")
        );
        let unavailable = config.challenge(ResourceTokenError::Unavailable);
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !unavailable
                .headers()
                .contains_key(header::WWW_AUTHENTICATE)
        );
    }

    #[test]
    fn transit_resource_variants_use_the_registered_endpoint_path() {
        let mut point: crate::config::agent_surface::TransitPoint = serde_json::from_value(json!({
            "alias": "partner-a", "protocol": "mcp", "target_endpoint": "https://target.example/mcp"
        }))
        .unwrap();
        for (path, custom, expected) in [
            ("/outbound/mcp/partner-a", None, "/outbound/mcp$review/partner-a"),
            ("/custom/mcp", Some("/custom/mcp"), "/custom/mcp$review"),
        ] {
            point.listen_path = custom.map(str::to_string);
            let config = McpResourceServerConfig {
                resource: format!("https://outbound.example{path}"),
                scopes: vec!["read".into()],
            };
            assert_eq!(
                config
                    .for_transit_variant("/mcp/", &point, None)
                    .unwrap(),
                config
            );
            let variant = config
                .for_transit_variant("/mcp/", &point, Some("review"))
                .unwrap();
            assert_eq!(variant.resource, format!("https://outbound.example{expected}"));
            assert_eq!(variant.scopes, config.scopes);
            assert_eq!(
                variant
                    .metadata_url()
                    .unwrap()
                    .path(),
                format!("/.well-known/oauth-protected-resource{expected}")
            );
            for invalid in ["", "other/path", "review$other", "UPPERCASE"] {
                assert!(
                    config
                        .for_transit_variant("/mcp/", &point, Some(invalid))
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn resource_gate_rejects_wrong_issuer_audience_expiry_and_scope() {
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/surfaces/alpha".into(),
            scopes: vec!["read".into()],
        };
        let profile = McpIssuerProfile {
            issuer: "https://gateway.example/api/oauth2/mcp".into(),
        };
        let claims =
            json!({"iss": profile.issuer, "sub": "user", "aud": config.resource, "exp": 100, "scope": "read write"});
        assert_eq!(config.validate_verified_claims(&profile, &claims, 10), Ok(()));
        for (field, value) in [
            ("iss", json!("https://other.example/oauth2/mcp")),
            ("aud", json!("https://other.example/mcp")),
            ("exp", json!(10)),
            ("sub", json!("")),
            ("nbf", json!(11)),
        ] {
            let mut changed = claims.clone();
            changed[field] = value;
            assert_eq!(
                config.validate_verified_claims(&profile, &changed, 10),
                Err(ResourceTokenError::Invalid),
                "{field}"
            );
        }
        let mut changed = claims;
        changed["scope"] = json!("write");
        assert_eq!(config.validate_verified_claims(&profile, &changed, 10), Err(ResourceTokenError::InsufficientScope));
    }

    #[test]
    fn a_protected_resource_is_declared_like_the_access_point_resource() {
        let network = discovery_network();
        let served = discovery_surface(
            jwt_bearer_method(),
            Some(json!({"resource": "https://gateway.example/mcp/alpha", "authorization_servers": [ISSUER]})),
        );
        assert_eq!(
            surface_resource_declarations(&served, &network),
            vec![
                ResourceDeclaration {
                    resource: "https://gateway.example/mcp/alpha".into(),
                    served: true
                },
                ResourceDeclaration {
                    resource: "https://gateway.example/mcp/alpha$beta".into(),
                    served: true
                },
            ]
        );
        let elsewhere = discovery_surface(
            jwt_bearer_method(),
            Some(json!({"resource": "https://other.example/mcp/alpha", "authorization_servers": [ISSUER]})),
        );
        assert!(
            surface_resource_declarations(&elsewhere, &network)
                .iter()
                .all(|declaration| !declaration.served)
        );
    }

    /// The installed token-signing authority, standing in for a trust agent:
    /// its key is not the gateway's local one.
    struct AgentAuthority {
        jwks: Value,
    }

    #[async_trait::async_trait]
    impl crate::identity::authority::CredentialAuthority for AgentAuthority {
        async fn issuer_did(&self) -> anyhow::Result<String> {
            Ok("did:key:zAgentContext".into())
        }

        async fn issuer_jwks(&self) -> anyhow::Result<Value> {
            Ok(self.jwks.clone())
        }

        async fn sign_token(
            &self,
            _claims: &Value,
        ) -> anyhow::Result<String> {
            unimplemented!("tokens are signed by the test")
        }

        async fn sign_token_typ(
            &self,
            _claims: &Value,
            _typ: &str,
        ) -> anyhow::Result<String> {
            unimplemented!("tokens are signed by the test")
        }
    }

    /// An MCP access token the gateway signed through a trust agent carries
    /// that agent's key, so the gateway's own Resource Server verifies it
    /// against the signing authority's JWKS rather than the local key alone.
    #[tokio::test]
    async fn a_resource_token_signed_through_a_trust_agent_is_accepted_by_the_gateways_own_resource_server() {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let agent_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let encoding = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let config = McpResourceServerConfig {
            resource: "https://gateway.example/mcp/".into(),
            scopes: vec!["read".into()],
        };
        let profile = McpIssuerProfile {
            issuer: "https://gateway.example/oauth2/mcp".into(),
        };
        let claims = json!({"iss": profile.issuer, "sub": "user", "aud": config.resource, "exp": chrono::Utc::now().timestamp() + 60, "scope": "read"});
        let header =
            encoding.encode(serde_json::to_vec(&json!({"alg": "EdDSA", "typ": "at+jwt", "kid": "agent-key"})).unwrap());
        let content = format!("{header}.{}", encoding.encode(serde_json::to_vec(&claims).unwrap()));
        let token = format!(
            "{content}.{}",
            encoding.encode(
                agent_key
                    .sign(content.as_bytes())
                    .to_bytes()
            )
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
        let keys = std::sync::Arc::new(crate::jwt_bearer::JwksClient::new());
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;

        assert_eq!(
            config
                .authenticate(&headers, &profile, &issuer, keys.clone(), None)
                .await
                .err(),
            Some(ResourceTokenError::Invalid),
            "the local key did not sign it"
        );

        issuer
            .set_signing_authority(std::sync::Arc::new(AgentAuthority {
                jwks: json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "agent-key", "x": encoding.encode(agent_key.verifying_key().as_bytes())}]}),
            }))
            .await;
        let identity = config
            .authenticate(&headers, &profile, &issuer, keys, None)
            .await
            .expect("a token from the signing authority is the gateway's own");
        assert_eq!(identity.jwt_claims().unwrap()["sub"], "user");
    }
}
