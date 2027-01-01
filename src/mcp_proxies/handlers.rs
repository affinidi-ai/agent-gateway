use axum::http::HeaderMap;
use axum::{Extension, Json, extract::Path, http::StatusCode};
use bytes::Bytes;
use reqwest::header::{HeaderMap as ReqwestHeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use super::McpProxyStore;
use super::types::{CreateMcpProxyRequest, McpProxy, McpProxyAnswer, McpProxyWriteResponse, UpdateMcpProxyRequest};
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::mcp::sse_server::SseSessionManager;
use crate::observability::loggable;
use crate::proxy::mirror;
use crate::tenancy::{
    PatTenantContext, ResourceKind, can_access, can_mutate, scope_allows_resource, tenant_for_create,
};
use crate::{channel_info, channel_warn};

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

fn mcp_proxy_allowed(
    proxy: &McpProxy,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> bool {
    can_access(proxy.tenant_id.as_deref(), context)
        && scope_allows_resource(scope, context, ResourceKind::McpProxies, &proxy.id)
}

/// A caller-chosen proxy id. It names the record's file on disk and is embedded
/// in `TENANT:{tenant}:mcp-proxies:{id}` scope targets, so path separators, dots
/// and colons are all excluded.
pub fn is_valid_mcp_proxy_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// Trim a `managed_by` label, treating blank as none. Bounded and printable
/// because the dashboard renders it.
fn normalise_managed_by(raw: Option<String>) -> Result<Option<String>, (StatusCode, String)> {
    let Some(label) = raw
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    else {
        return Ok(None);
    };
    if label.chars().count() > 64
        || label
            .chars()
            .any(char::is_control)
    {
        return Err((StatusCode::BAD_REQUEST, "managed_by must be at most 64 printable characters".to_string()));
    }
    Ok(Some(label.to_string()))
}

/// May this caller change or delete the proxy? Reading an operator's proxy is
/// allowed so a tenant surface can front it; rewriting it is not.
fn mcp_proxy_writable(
    proxy: &McpProxy,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> bool {
    can_mutate(proxy.tenant_id.as_deref(), context)
        && scope_allows_resource(scope, context, ResourceKind::McpProxies, &proxy.id)
}

/// May this caller send the secret to an endpoint it chose? A tenant context may use only its
/// own tenant's secrets, whatever `tenant_credential_isolation` says, since nothing is stored
/// that a stricter rule would break.
fn discovery_secret_allowed(
    tenant_id: Option<&str>,
    secret_id: &str,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> bool {
    context.is_none_or(|context| tenant_id == Some(context.tenant_id.as_str()))
        && scope_allows_resource(scope, context, ResourceKind::Secrets, secret_id)
}

// Import rmcp-openapi for MCP Server functionality
use rmcp_openapi::Server as McpServer;
use url::Url;

/// Flatten `request_body` out of an MCP tool's inputSchema.
///
/// rmcp-openapi wraps POST request body properties under a `request_body` key.
/// This lifts those properties to the top level so MCP clients see a flat schema.
/// Other parameters (query, path, header) are left untouched.
fn flatten_input_schema(schema: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = schema.as_object() else {
        return schema.clone();
    };

    let Some(properties) = obj
        .get("properties")
        .and_then(|p| p.as_object())
    else {
        return schema.clone();
    };

    // Check if there's a request_body property
    let Some(rb_schema) = properties.get("request_body") else {
        return schema.clone();
    };

    // Get the request_body's own properties
    let Some(rb_props) = rb_schema
        .get("properties")
        .and_then(|p| p.as_object())
    else {
        return schema.clone();
    };

    // Build new properties: everything except request_body, plus request_body's children
    let mut new_properties = serde_json::Map::new();
    for (key, val) in properties {
        if key != "request_body" {
            new_properties.insert(key.clone(), val.clone());
        }
    }
    for (key, val) in rb_props {
        new_properties.insert(key.clone(), val.clone());
    }

    // Build new required: merge top-level (minus request_body) with request_body's required
    let mut new_required: Vec<serde_json::Value> = obj
        .get("required")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|v| v.as_str() != Some("request_body"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    if let Some(rb_required) = rb_schema
        .get("required")
        .and_then(|r| r.as_array())
    {
        for req in rb_required {
            if !new_required.contains(req) {
                new_required.push(req.clone());
            }
        }
    }

    let mut new_schema = obj.clone();
    new_schema.insert("properties".to_string(), serde_json::Value::Object(new_properties));
    if !new_required.is_empty() {
        new_schema.insert("required".to_string(), serde_json::Value::Array(new_required));
    } else {
        new_schema.remove("required");
    }

    serde_json::Value::Object(new_schema)
}

fn modern_input_schema(
    schema: &serde_json::Value,
    flatten: bool,
) -> Result<serde_json::Value, String> {
    crate::mcp::tool_headers::ToolHeaderBindings::compile(schema)?;
    if !flatten {
        return Ok(schema.clone());
    }
    let Some(properties) = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(schema.clone());
    };
    let Some(body) = properties.get("request_body") else {
        return Ok(schema.clone());
    };
    let body = body
        .as_object()
        .ok_or("Cannot flatten a non-object request body schema")?;
    let body_properties = body
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .ok_or("Cannot flatten a request body without static properties")?;
    if body
        .get("type")
        .and_then(serde_json::Value::as_str)
        != Some("object")
        || body.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type" | "properties" | "required" | "title" | "description" | "additionalProperties"
            )
        })
    {
        return Err("Cannot flatten a request body with non-property constraints or annotations".to_string());
    }
    if body_properties
        .keys()
        .any(|key| properties.contains_key(key) || key == "timeout_seconds")
    {
        return Err("Cannot flatten colliding request body and tool parameter names".to_string());
    }
    let required_body = schema
        .get("required")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|required| {
            required
                .iter()
                .any(|name| name.as_str() == Some("request_body"))
        });
    if !required_body
        && body
            .get("required")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|required| !required.is_empty())
    {
        return Err("Cannot flatten required properties of an optional request body".to_string());
    }
    let mut flattened = flatten_input_schema(schema);
    flattened["additionalProperties"] = body
        .get("additionalProperties")
        .cloned()
        .unwrap_or(serde_json::Value::Bool(true));
    crate::mcp::tool_headers::ToolHeaderBindings::compile(&flattened)?;
    Ok(flattened)
}

fn modern_tool_input_schema(
    server: &McpServer,
    metadata: &rmcp_openapi::ToolMetadata,
    flatten: bool,
) -> Result<serde_json::Value, String> {
    let mut schema = metadata.parameters.clone();
    let content_type =
        super::modern_rest::request_content_type(&server.openapi_spec, metadata).map_err(|error| error.to_string())?;
    let path = server
        .openapi_spec
        .get("paths")
        .and_then(|paths| paths.get(&metadata.path))
        .map(|path| super::modern_rest::local_reference(&server.openapi_spec, path))
        .transpose()
        .map_err(|error| error.to_string())?;
    let operation = path.and_then(|path| {
        path.get(
            metadata
                .method
                .to_ascii_lowercase(),
        )
    });
    if let Some(properties) = schema
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut)
    {
        for parameter in [path, operation]
            .into_iter()
            .flatten()
            .filter_map(|container| {
                container
                    .get("parameters")
                    .and_then(serde_json::Value::as_array)
            })
            .flatten()
        {
            let parameter = super::modern_rest::local_reference(&server.openapi_spec, parameter)
                .map_err(|error| error.to_string())?;
            let Some(source_schema) = parameter.get("schema") else { continue };
            let name = parameter
                .get("name")
                .and_then(serde_json::Value::as_str);
            let location = parameter
                .get("in")
                .and_then(serde_json::Value::as_str);
            if let Some((key, _)) = metadata
                .parameter_mappings
                .iter()
                .find(|(_, mapping)| {
                    Some(mapping.original_name.as_str()) == name && Some(mapping.location.as_str()) == location
                })
                && properties.contains_key(key)
            {
                properties.insert(key.clone(), source_schema.clone());
            }
        }
    }
    let request_schema = operation
        .and_then(|operation| operation.get("requestBody"))
        .map(|body| super::modern_rest::local_reference(&server.openapi_spec, body))
        .transpose()
        .map_err(|error| error.to_string())?
        .and_then(|body| body.get("content"))
        .and_then(|content| content.get(&content_type))
        .and_then(|content| content.get("schema"));
    if let Some(request_schema) = request_schema
        && content_type != "multipart/form-data"
        && let Some(properties) = schema
            .get_mut("properties")
            .and_then(serde_json::Value::as_object_mut)
        && properties.contains_key("request_body")
    {
        properties.insert("request_body".to_string(), request_schema.clone());
    }
    let mut schema = modern_input_schema(&schema, flatten)?;
    super::modern_rest::retain_component_schemas(&mut schema, &server.openapi_spec)
        .map_err(|error| error.to_string())?;
    super::modern_rest::compile_schema(&schema).map_err(|error| error.to_string())?;
    Ok(schema)
}

/// If a tool expects `request_body` but the caller sent flat arguments,
/// wrap them into `{"request_body": {...}}` so rmcp-openapi can route them
/// to the HTTP POST body correctly.
fn wrap_request_body_if_needed(
    server: &McpServer,
    tool_name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    // Already has request_body — pass through
    if arguments
        .get("request_body")
        .is_some()
    {
        return arguments;
    }

    // Check if this tool has a request_body parameter mapping
    let has_request_body = server
        .get_tool_metadata(tool_name)
        .map(|m| {
            m.parameters
                .get("properties")
                .and_then(|p| p.get("request_body"))
                .is_some()
        })
        .unwrap_or(false);

    if !has_request_body {
        return arguments;
    }

    // Separate known non-body params from body params
    let metadata = match server.get_tool_metadata(tool_name) {
        Some(m) => m,
        None => return arguments,
    };

    let args_obj = match arguments.as_object() {
        Some(o) => o,
        None => return arguments,
    };

    // Collect parameter names that are NOT request_body (query, path, header, cookie params)
    let non_body_params: Vec<String> = metadata
        .parameter_mappings
        .iter()
        .filter(|(k, m)| *k != "request_body" && m.location != "body")
        .map(|(k, _)| k.clone())
        .collect();

    let mut wrapper = serde_json::Map::new();
    let mut body = serde_json::Map::new();

    for (key, val) in args_obj {
        if key == "timeout_seconds" || non_body_params.contains(key) {
            wrapper.insert(key.clone(), val.clone());
        } else {
            body.insert(key.clone(), val.clone());
        }
    }

    if !body.is_empty() {
        wrapper.insert("request_body".to_string(), serde_json::Value::Object(body));
    }

    serde_json::Value::Object(wrapper)
}

/// Global MCP Server manager - keeps track of running MCP servers
pub struct McpServerManager {
    servers: RwLock<HashMap<String, RegisteredCatalogs>>,
}

impl Default for McpServerManager {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct RegisteredCatalogs {
    legacy: Option<Arc<RwLock<McpServer>>>,
    modern: Arc<RwLock<McpServer>>,
    warning: Option<String>,
    /// Why the legacy catalog could not be loaded, when it could not.
    legacy_error: Option<String>,
}

/// What a proxy's parsed catalogs depend on: the proxy's base URL and the digest of its
/// OpenAPI spec. Nothing else of the proxy is read when they are parsed.
#[derive(PartialEq, Eq)]
struct CatalogInputs {
    base_url: String,
    spec_digest: [u8; 32],
}

impl CatalogInputs {
    fn of(proxy: &McpProxy) -> Self {
        use sha2::Digest;
        Self {
            base_url: proxy.base_url.clone(),
            spec_digest: sha2::Sha256::digest(proxy.openapi_spec.as_bytes()).into(),
        }
    }
}

/// One proxy's catalogs for one set of [`CatalogInputs`], or why its spec or base URL was refused:
/// empty until the first request parses them. Other requests for the same slot wait on the cell
/// without holding a runtime worker.
struct CatalogSlot {
    inputs: CatalogInputs,
    catalogs: tokio::sync::OnceCell<Result<RegisteredCatalogs, String>>,
}

/// Every proxy's catalog slot, by proxy id. The parsed servers are never changed after they are
/// built, so every request shares them.
static PARSED_CATALOGS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Arc<CatalogSlot>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// How many times each proxy's spec was parsed, by proxy id.
#[cfg(test)]
static CATALOG_PARSES: std::sync::LazyLock<std::sync::Mutex<HashMap<String, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// The catalogs of `proxy`, parsed from its spec once and served from [`PARSED_CATALOGS`]
/// while its id, base URL and spec stay the same; a proxy whose base URL or spec changed is
/// parsed again. The parse runs on a blocking thread, and requests that find the catalogs
/// unparsed wait for it on the proxy's own slot, so its spec is parsed once between them while
/// other proxies' lookups go on. A spec or base URL that is refused is refused the same way every
/// time, so the refusal is kept like the catalogs are: a stored proxy whose spec is refused costs
/// one parse, not one for each request. A parse that panicked or was cancelled is an error and is
/// not kept: the lookup removes its empty slot ([`EvictUnfilled`]). An operator's create or update
/// that is refused was never stored, and drops its refusal ([`forget_refusal`]).
async fn parsed_catalogs(proxy: &McpProxy) -> Result<RegisteredCatalogs, String> {
    let slot = catalog_slot(proxy);
    let _unfilled = EvictUnfilled {
        proxy_id: &proxy.id,
        slot: &slot,
    };
    slot.catalogs
        .get_or_try_init(|| {
            let proxy = proxy.clone();
            async move {
                super::spec_parse::on_a_parse_slot(move || parse_catalogs(&proxy))
                    .await
                    .map_err(|error| format!("Failed to parse OpenAPI spec: {error}"))
            }
        })
        .await?
        .clone()
}

/// Drops the refusal kept for `proxy`'s current inputs: an operator's create or update that was
/// refused is not stored, so nothing will look it up again. Catalogs, and a slot another lookup is
/// still filling, stay.
fn forget_refusal(proxy: &McpProxy) {
    let inputs = CatalogInputs::of(proxy);
    let mut slots = PARSED_CATALOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slots
        .get(&proxy.id)
        .is_some_and(|slot| slot.inputs == inputs && matches!(slot.catalogs.get(), Some(Err(_))))
    {
        slots.remove(&proxy.id);
    }
}

/// The slot `proxy`'s catalogs are kept in: the one in [`PARSED_CATALOGS`] while it was made
/// for the proxy's current [`CatalogInputs`], else a new empty one that replaces it.
fn catalog_slot(proxy: &McpProxy) -> Arc<CatalogSlot> {
    let inputs = CatalogInputs::of(proxy);
    let mut slots = PARSED_CATALOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match slots.get(&proxy.id) {
        Some(slot) if slot.inputs == inputs => slot.clone(),
        _ => {
            let slot = Arc::new(CatalogSlot {
                inputs,
                catalogs: tokio::sync::OnceCell::new(),
            });
            slots.insert(proxy.id.clone(), slot.clone());
            slot
        }
    }
}

/// Removes `proxy_id`'s entry from [`PARSED_CATALOGS`] while it still holds `slot`, so a newer
/// slot written for the same id meanwhile is kept.
fn evict_if_current(
    proxy_id: &str,
    slot: &Arc<CatalogSlot>,
) {
    let mut slots = PARSED_CATALOGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slots
        .get(proxy_id)
        .is_some_and(|current| Arc::ptr_eq(current, slot))
    {
        slots.remove(proxy_id);
    }
}

/// Removes its slot from [`PARSED_CATALOGS`] when dropped while the slot is still empty: the
/// lookup that held it failed or was cancelled before any parse filled it.
struct EvictUnfilled<'lookup> {
    proxy_id: &'lookup str,
    slot: &'lookup Arc<CatalogSlot>,
}

impl Drop for EvictUnfilled<'_> {
    fn drop(&mut self) {
        if !self
            .slot
            .catalogs
            .initialized()
        {
            evict_if_current(self.proxy_id, self.slot);
        }
    }
}

/// Parses `proxy`'s spec into its catalogs: one for both revisions, or, when the spec's schemas
/// cannot serve the legacy catalog, the modern catalog alone with a warning.
fn parse_catalogs(proxy: &McpProxy) -> Result<RegisteredCatalogs, String> {
    #[cfg(test)]
    {
        *CATALOG_PARSES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(proxy.id.clone())
            .or_default() += 1;
    }
    let openapi_json: serde_json::Value = super::spec_parse::parse_spec(&proxy.openapi_spec)
        .map_err(|e| format!("Failed to parse OpenAPI spec: {}", e))?;
    let base_url = Url::parse(&proxy.base_url).map_err(|e| format!("Invalid base URL: {}", e))?;
    let mut server = McpServer::builder()
        .openapi_spec(openapi_json)
        .base_url(base_url)
        .build();
    match server.load_openapi_spec() {
        Ok(()) => {
            let server = Arc::new(RwLock::new(server));
            Ok(RegisteredCatalogs {
                legacy: Some(server.clone()),
                modern: server,
                warning: None,
                legacy_error: None,
            })
        }
        Err(error) => {
            let original = server.openapi_spec.clone();
            server.openapi_spec = super::modern_rest::routing_spec(&original).map_err(|error| error.to_string())?;
            server
                .load_openapi_spec()
                .map_err(|error| format!("Failed to load modern tool routing: {error}"))?;
            server.openapi_spec = original;
            warn!(proxy_id = %proxy.id, error = %error, "OpenAPI schema is unavailable to the legacy tool catalog");
            Ok(RegisteredCatalogs {
                legacy: None,
                modern: Arc::new(RwLock::new(server)),
                warning: Some(format!(
                    "OpenAPI spec is unavailable to the MCP session tool catalog, so {legacy} clients cannot use this proxy: {error}",
                    legacy = crate::mcp::request_validation::SESSION_VERSIONS.join(", ")
                )),
                legacy_error: Some(format!("Failed to load OpenAPI spec: {error}")),
            })
        }
    }
}

impl McpServerManager {
    pub fn new() -> Self {
        Self {
            servers: RwLock::new(HashMap::new()),
        }
    }

    /// Create and register a new MCP Server for the given proxy, from its catalogs parsed once
    /// ([`parsed_catalogs`]). Returns a warning when only the modern catalog could be registered.
    pub async fn create_server(
        &self,
        proxy: &McpProxy,
    ) -> Result<Option<String>, String> {
        let catalogs = parsed_catalogs(proxy).await?;
        let warning = catalogs.warning.clone();
        self.servers
            .write()
            .await
            .insert(proxy.id.clone(), catalogs);

        info!("✓ Created MCP Server for proxy '{}' at endpoint '{}'", proxy.name, proxy.endpoint_path);
        Ok(warning)
    }

    /// Remove an MCP Server
    pub async fn remove_server(
        &self,
        proxy_id: &str,
    ) {
        let mut servers = self.servers.write().await;
        servers.remove(proxy_id);
        PARSED_CATALOGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(proxy_id);
        info!("Removed MCP Server for proxy ID: {}", proxy_id);
    }

    /// Get an MCP Server by proxy ID
    #[allow(dead_code)]
    pub async fn get_server(
        &self,
        proxy_id: &str,
    ) -> Option<Arc<RwLock<McpServer>>> {
        let servers = self.servers.read().await;
        servers
            .get(proxy_id)
            .and_then(|catalogs| catalogs.legacy.clone())
    }

    async fn get_catalogs(
        &self,
        proxy_id: &str,
    ) -> Option<RegisteredCatalogs> {
        self.servers
            .read()
            .await
            .get(proxy_id)
            .cloned()
    }

    /// The converter warning of the catalogs currently registered for a proxy.
    async fn catalog_warning(
        &self,
        proxy_id: &str,
    ) -> Option<String> {
        self.get_catalogs(proxy_id)
            .await
            .and_then(|catalogs| catalogs.warning)
    }

    /// Reload a server (useful when proxy config changes)
    pub async fn reload_server(
        &self,
        proxy: &McpProxy,
    ) -> Result<Option<String>, String> {
        self.create_server(proxy)
            .await
    }
}

/// List all MCP Proxies, each with its `grant_pin`.
pub async fn list_mcp_proxies<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<McpProxyAnswer>>, (StatusCode, String)> {
    let mut proxies = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let context = tenant_context(&context);
    let scope = resource_scope(&scope);
    proxies.retain(|proxy| mcp_proxy_allowed(proxy, context, scope));
    Ok(Json(
        proxies
            .into_iter()
            .map(McpProxyAnswer::from)
            .collect(),
    ))
}

/// Get a specific MCP Proxy by ID, with its `grant_pin`.
pub async fn get_mcp_proxy<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<McpProxyAnswer>, (StatusCode, String)> {
    let proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()))?;
    if !mcp_proxy_allowed(&proxy, tenant_context(&context), resource_scope(&scope)) {
        return Err((StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()));
    }
    Ok(Json(proxy.into()))
}

#[derive(Debug, Deserialize)]
pub struct DiscoverMcpToolsRequest {
    pub target_endpoint: Option<String>,
    pub mcp_proxy_id: Option<String>,
    pub target_auth: Option<DiscoverTargetAuthConfig>,
    #[serde(default)]
    pub surface_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DiscoverTargetAuthConfig {
    pub enabled: bool,
    pub method: Option<String>,
    pub secret_id: Option<String>,
    pub header_name: Option<String>,
    pub header_format: Option<String>,
    pub fallback: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct DiscoverMcpTool {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DiscoverMcpToolsResponse {
    pub tools: Vec<DiscoverMcpTool>,
}

pub async fn discover_mcp_tools<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(manager): Extension<Arc<McpServerManager>>,
    Extension(secrets_store): Extension<Option<Arc<dyn crate::secrets::SecretsStore>>>,
    Extension(surface_store): Extension<Option<Arc<dyn crate::surfaces::AgentSurfaceStore>>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(request): Json<DiscoverMcpToolsRequest>,
) -> Result<Json<DiscoverMcpToolsResponse>, (StatusCode, String)> {
    let tools = if let Some(surface_id) = non_blank(request.surface_id.as_deref()) {
        let surface =
            authorized_mcp_surface(&surface_store, surface_id, tenant_context(&context), resource_scope(&scope))
                .await?;
        let endpoint = surface
            .target_endpoint()
            .trim();
        if non_blank(
            request
                .target_endpoint
                .as_deref(),
        )
        .is_some_and(|draft| draft != endpoint)
        {
            return Err((
                StatusCode::CONFLICT,
                "The Target differs from the saved surface. Save the surface to discover its tools.".to_string(),
            ));
        }
        if let Some(proxy_id) = non_blank(endpoint.strip_prefix("proxy://")) {
            discover_proxy_tools(&store, &manager, proxy_id, tenant_context(&context), resource_scope(&scope)).await?
        } else if endpoint.starts_with("fabric://") {
            return Err((
                StatusCode::BAD_REQUEST,
                "Tool discovery is not supported for fabric:// MCP targets".to_string(),
            ));
        } else {
            let unbuilt = crate::mcp::sse_transport::ResponseCheck {
                surface: &surface,
                secrets: secrets_store.as_ref(),
                stamp: None,
            };
            let tls = crate::proxy::response_auth::hop_tls(
                &surface,
                endpoint,
                crate::proxy::server::get_certificates_store().as_ref(),
            )
            .await
            .map_err(|failure| refused_discovery(Some(unbuilt), failure))?;
            let check = crate::mcp::sse_transport::ResponseCheck {
                stamp: tls
                    .as_ref()
                    .map(|tls| tls.stamp),
                ..unbuilt
            };
            let tls = tls.map(|tls| tls.config);
            let pinned_client = pin_discovery_client(endpoint, move |url, timeout| {
                crate::egress::pinned_forward_client_with_tls(url, timeout, tls.as_deref())
            })
            .await?;
            discover_remote_tools(
                &pinned_client,
                endpoint,
                surface.target_auth(),
                &secrets_store,
                tenant_context(&context),
                resource_scope(&scope),
                Some(check),
            )
            .await?
        }
    } else if let Some(proxy_id) = resolve_proxy_id(&request) {
        discover_proxy_tools(&store, &manager, &proxy_id, tenant_context(&context), resource_scope(&scope)).await?
    } else {
        if scope.is_some() {
            return Err((
                StatusCode::FORBIDDEN,
                "Resource-scoped access tokens must discover tools through an authorized MCP Proxy".to_string(),
            ));
        }
        let target_endpoint = request
            .target_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                (StatusCode::BAD_REQUEST, "Either mcp_proxy_id or target_endpoint is required".to_string())
            })?;

        if target_endpoint.starts_with("fabric://") {
            return Err((
                StatusCode::BAD_REQUEST,
                "Tool discovery is not supported for fabric:// MCP targets".to_string(),
            ));
        }
        let target_endpoint = crate::url_validation::validate_resolved_url(target_endpoint)
            .map_err(|error| (StatusCode::BAD_REQUEST, format!("Invalid MCP target endpoint: {error}")))?;

        let pinned_client = pin_discovery_client(target_endpoint.as_str(), crate::egress::pinned_strict_client).await?;
        let target_auth = request
            .target_auth
            .as_ref()
            .filter(|auth| auth.enabled)
            .map(to_backend_target_auth_config)
            .transpose()?;

        discover_remote_tools(
            &pinned_client,
            target_endpoint.as_str(),
            target_auth.as_ref(),
            &secrets_store,
            tenant_context(&context),
            resource_scope(&scope),
            None,
        )
        .await?
    };

    Ok(Json(DiscoverMcpToolsResponse { tools }))
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The saved MCP surface `surface_id`, when the caller may read it. A surface
/// the caller cannot see answers the same `404` as a missing one.
async fn authorized_mcp_surface(
    surface_store: &Option<Arc<dyn crate::surfaces::AgentSurfaceStore>>,
    surface_id: &str,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> Result<crate::config::agent_surface::AgentSurface, (StatusCode, String)> {
    let store = surface_store
        .as_ref()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Agent surface store is not configured".to_string()))?;
    let surface = store
        .get(surface_id)
        .await
        .map_err(|error| {
            error!(%error, "Failed to load surface for MCP tool discovery");
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to load surface".to_string())
        })?
        .filter(|surface| {
            can_access(surface.tenant_id.as_deref(), context)
                && scope_allows_resource(scope, context, ResourceKind::Surfaces, &surface.surface_id)
        })
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Surface not found".to_string()))?;
    if surface.channel_protocol() != crate::config::ChannelProtocol::Mcp {
        return Err((StatusCode::BAD_REQUEST, "Tool discovery needs an MCP surface".to_string()));
    }
    Ok(surface)
}

/// The answer to a tool discovery whose Target response failed the surface's Response
/// authentication with `failure`. The reason is logged, never sent.
fn refused_discovery(
    check: Option<crate::mcp::sse_transport::ResponseCheck<'_>>,
    failure: crate::proxy::response_auth::ResponseAuthFailure,
) -> (StatusCode, String) {
    warn!(
        surface = check.map_or("", |check| check
            .surface
            .surface_id
            .as_str()),
        reason = failure.reason(),
        "MCP tool discovery refused a Target response that failed Response authentication"
    );
    (StatusCode::BAD_GATEWAY, DISCOVERY_REFUSED_MESSAGE.to_string())
}

const DISCOVERY_REFUSED_MESSAGE: &str =
    "The Target's response was refused: it failed the surface's Response authentication";

/// Build a per-request pinned, redirect-disabled client for MCP tool discovery.
///
/// A caller-supplied `target_endpoint` is pinned with the Strict policy; a
/// saved surface's Target with the forward step's policy and the TLS settings of
/// its Response authentication, so discovery reaches exactly what the surface
/// forwards to. Resolves DNS once and pins the
/// connection to the vetted address so the host cannot rebind to an
/// internal/metadata IP between validation and connect (SSRF rebinding TOCTOU).
/// The resolved IP stays log-only; the caller-facing error keeps the generic
/// "Invalid MCP target endpoint" message.
async fn pin_discovery_client(
    target_endpoint: &str,
    pin: impl FnOnce(
        &str,
        std::time::Duration,
    ) -> Result<(reqwest::Client, crate::egress::PinnedTarget), crate::egress::EgressError>
    + Send
    + 'static,
) -> Result<reqwest::Client, (StatusCode, String)> {
    let raw = target_endpoint.to_string();
    let pinned = tokio::task::spawn_blocking(move || {
        pin(&raw, std::time::Duration::from_secs(crate::http_client::EXTERNAL_TIMEOUT_SECS))
    })
    .await
    .map_err(|error| {
        error!(%error, "MCP discovery pin task failed");
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to resolve MCP target endpoint".to_string())
    })?;

    match pinned {
        Ok((client, target)) => {
            debug!(addrs = ?target.addrs, "Pinned MCP discovery client to vetted address");
            Ok(client)
        }
        Err(error) => {
            warn!(%error, "MCP discovery target endpoint blocked by egress policy");
            Err((StatusCode::BAD_REQUEST, "Invalid MCP target endpoint".to_string()))
        }
    }
}

fn resolve_proxy_id(request: &DiscoverMcpToolsRequest) -> Option<String> {
    request
        .mcp_proxy_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            request
                .target_endpoint
                .as_deref()
                .and_then(|target| target.strip_prefix("proxy://"))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
        })
}

async fn discover_proxy_tools<S: McpProxyStore>(
    store: &Arc<S>,
    manager: &Arc<McpServerManager>,
    proxy_id: &str,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> Result<Vec<DiscoverMcpTool>, (StatusCode, String)> {
    let proxy = store
        .get(proxy_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()))?;
    if !mcp_proxy_allowed(&proxy, context, scope) {
        return Err((StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()));
    }

    if manager
        .get_catalogs(proxy_id)
        .await
        .is_none()
    {
        manager
            .create_server(&proxy)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Failed to initialize MCP proxy: {}", e)))?;
    }

    let catalogs = manager
        .get_catalogs(proxy_id)
        .await
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "MCP proxy server is not available".to_string()))?;

    let server = catalogs.modern.read().await;
    let mut tools = server
        .get_tool_names()
        .into_iter()
        .filter_map(|tool_name| {
            server
                .get_tool_metadata(&tool_name)
                .map(|metadata| DiscoverMcpTool {
                    name: metadata.name.clone(),
                    description: metadata.description.clone(),
                    read_only: None,
                })
        })
        .collect::<Vec<_>>();

    tools.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(tools)
}

async fn discover_remote_tools(
    client: &reqwest::Client,
    target_endpoint: &str,
    target_auth: Option<&crate::config::TargetAuthConfig>,
    secrets_store: &Option<Arc<dyn crate::secrets::SecretsStore>>,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
    check: Option<crate::mcp::sse_transport::ResponseCheck<'_>>,
) -> Result<Vec<DiscoverMcpTool>, (StatusCode, String)> {
    let channel_name = "mcp-tool-discovery";
    let extra_headers = build_discovery_headers(target_auth, secrets_store, context, scope, channel_name).await?;
    let send =
        |request| send_discovery_request(client, target_endpoint, request, channel_name, extra_headers.as_ref(), check);

    let initialize_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "init",
        "method": "initialize",
        "params": {
            "protocolVersion": crate::mcp::MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "agent-gateway",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    let initialize_response = send(initialize_request).await?;
    ensure_jsonrpc_success(&initialize_response)?;

    let initialized_notification = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    if let Err(refused @ DiscoveryError::Refused(..)) = send(initialized_notification).await {
        return Err(refused.into());
    }

    let tool_list_response = send(serde_json::json!({
        "jsonrpc": "2.0",
        "id": "tools-list",
        "method": "tools/list",
        "params": {}
    }))
    .await?;
    tools_from_list_response(&ensure_jsonrpc_success(&tool_list_response)?)
}

fn tools_from_list_response(response: &serde_json::Value) -> Result<Vec<DiscoverMcpTool>, (StatusCode, String)> {
    let mut tools = response
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(|tools| tools.as_array())
        .ok_or_else(|| (StatusCode::BAD_GATEWAY, "MCP server returned an invalid tools/list response".to_string()))?
        .iter()
        .filter_map(|tool| {
            tool.get("name")
                .and_then(|name| name.as_str())
                .map(|name| DiscoverMcpTool {
                    name: name.to_string(),
                    description: tool
                        .get("description")
                        .and_then(|description| description.as_str())
                        .map(ToOwned::to_owned),
                    read_only: tool
                        .pointer("/annotations/readOnlyHint")
                        .and_then(|hint| hint.as_bool()),
                })
        })
        .collect::<Vec<_>>();

    tools.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(tools)
}

/// Why one discovery request got no answer: the Target's response failed the surface's Response
/// authentication, or the exchange failed otherwise. Each carries the answer to the management
/// caller.
enum DiscoveryError {
    Refused(StatusCode, String),
    Failed(StatusCode, String),
}

impl From<DiscoveryError> for (StatusCode, String) {
    fn from(error: DiscoveryError) -> Self {
        match error {
            DiscoveryError::Refused(status, message) | DiscoveryError::Failed(status, message) => (status, message),
        }
    }
}

fn refused(
    check: Option<crate::mcp::sse_transport::ResponseCheck<'_>>,
    failure: crate::proxy::response_auth::ResponseAuthFailure,
) -> DiscoveryError {
    let (status, message) = refused_discovery(check, failure);
    DiscoveryError::Refused(status, message)
}

async fn send_discovery_request(
    client: &reqwest::Client,
    target_endpoint: &str,
    request: serde_json::Value,
    channel_name: &str,
    extra_headers: Option<&ReqwestHeaderMap>,
    check: Option<crate::mcp::sse_transport::ResponseCheck<'_>>,
) -> Result<String, DiscoveryError> {
    let request_body = Bytes::from(request.to_string());
    // Discovery has no surface timeouts; the pinned client's
    // EXTERNAL_TIMEOUT_SECS already bounds the whole exchange.
    let limits = crate::proxy::upstream_body::UpstreamBodyLimits::new(
        crate::config::A2aConfig::default().max_body_size,
        None,
        crate::http_client::EXTERNAL_TIMEOUT_SECS,
    );

    match crate::mcp::sse_transport::send_mcp_request(
        client,
        target_endpoint,
        request_body.clone(),
        extra_headers,
        limits,
        check,
    )
    .await
    {
        Ok(crate::mcp::sse_transport::UpstreamMcpResponse::Json { status, body, .. }) => {
            if status.is_success() {
                return Ok(String::from_utf8_lossy(&body).to_string());
            }

            if matches!(status.as_u16(), 400 | 404 | 405) {
                return crate::mcp::sse_transport::send_via_persistent_sse(
                    client,
                    target_endpoint,
                    request_body.as_ref(),
                    channel_name,
                    crate::config::A2aConfig::default().max_body_size,
                    check,
                    None,
                )
                .await
                .map_err(|e| match e {
                    crate::mcp::sse_transport::LegacySseError::Unauthenticated(failure) => refused(check, failure),
                    e => DiscoveryError::Failed(
                        StatusCode::BAD_GATEWAY,
                        format!("Failed to communicate with MCP server over SSE: {}", e),
                    ),
                });
            }

            Err(DiscoveryError::Failed(StatusCode::BAD_GATEWAY, format!("MCP server returned {}", status)))
        }
        Ok(crate::mcp::sse_transport::UpstreamMcpResponse::SseStream { status, response, .. }) => {
            if !status.is_success() {
                return Err(DiscoveryError::Failed(StatusCode::BAD_GATEWAY, format!("MCP server returned {}", status)));
            }

            crate::mcp::sse_transport::consume_sse_response(response, &request_body, limits)
                .await
                .map_err(|e| {
                    let status = match &e {
                        crate::mcp::sse_transport::SseConsumeError::Body(body_error) => {
                            body_error
                                .status_and_message()
                                .0
                        }
                        crate::mcp::sse_transport::SseConsumeError::NoResponse => StatusCode::BAD_GATEWAY,
                    };
                    DiscoveryError::Failed(status, format!("Failed to read MCP SSE response: {}", e))
                })
        }
        Err(crate::mcp::sse_transport::McpRequestError::Unauthenticated(failure)) => Err(refused(check, failure)),
        Err(crate::mcp::sse_transport::McpRequestError::Body(e)) => {
            Err(DiscoveryError::Failed(e.status_and_message().0, format!("Failed to reach MCP server: {}", e)))
        }
    }
}

async fn build_discovery_headers(
    target_auth: Option<&crate::config::TargetAuthConfig>,
    secrets_store: &Option<Arc<dyn crate::secrets::SecretsStore>>,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
    channel_name: &str,
) -> Result<Option<ReqwestHeaderMap>, (StatusCode, String)> {
    let Some(backend_target_auth) = target_auth else {
        return Ok(None);
    };

    let crate::config::TargetAuthMethod::StaticSecret {
        secret_id,
        header_name,
        header_format,
    } = &backend_target_auth.method
    else {
        return Ok(None);
    };
    let store = secrets_store
        .as_ref()
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Secrets store is not configured".to_string()))?;
    let secret = match store
        .get_by_secret_id(secret_id)
        .await
    {
        Ok(Some(secret)) => secret,
        Ok(None) => {
            return discovery_auth_resolution_failure(
                backend_target_auth,
                channel_name,
                format!("Secret with secret_id '{secret_id}' not found"),
            );
        }
        Err(error) => {
            return discovery_auth_resolution_failure(
                backend_target_auth,
                channel_name,
                format!("Failed to load secret '{secret_id}': {error}"),
            );
        }
    };
    if !discovery_secret_allowed(secret.tenant_id.as_deref(), &secret.secret_id, context, scope) {
        return Err((StatusCode::BAD_REQUEST, "Target auth secret is not accessible".to_string()));
    }

    let mut headers = ReqwestHeaderMap::new();
    let header_name = HeaderName::try_from(header_name.as_str())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid target auth header name: {e}")))?;
    let header_value = HeaderValue::try_from(header_format.replace("{value}", &secret.value))
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid target auth header value: {e}")))?;
    headers.insert(header_name, header_value);
    debug!(channel = channel_name, secret_id = %secret_id, "Resolved authorized target auth secret");
    Ok(Some(headers))
}

fn discovery_auth_resolution_failure(
    target_auth: &crate::config::TargetAuthConfig,
    channel_name: &str,
    error: String,
) -> Result<Option<ReqwestHeaderMap>, (StatusCode, String)> {
    match target_auth.fallback {
        crate::config::TargetAuthFallback::Reject => {
            Err((StatusCode::BAD_GATEWAY, format!("Failed to resolve target auth for MCP discovery: {error}")))
        }
        crate::config::TargetAuthFallback::Passthrough => {
            warn!(channel = channel_name, %error, "Proceeding with MCP discovery without target auth due to passthrough fallback");
            Ok(None)
        }
    }
}

fn to_backend_target_auth_config(
    target_auth: &DiscoverTargetAuthConfig
) -> Result<crate::config::TargetAuthConfig, (StatusCode, String)> {
    let method = target_auth
        .method
        .as_deref()
        .unwrap_or("static_secret");
    if method != "static_secret" {
        return Err((StatusCode::BAD_REQUEST, format!("Unsupported target auth method for MCP discovery: {}", method)));
    }

    let secret_id = target_auth
        .secret_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "Target auth secret_id is required for MCP discovery".to_string()))?;

    let fallback = match target_auth
        .fallback
        .as_deref()
        .unwrap_or("reject")
    {
        "reject" => crate::config::TargetAuthFallback::Reject,
        "passthrough" => crate::config::TargetAuthFallback::Passthrough,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unsupported target auth fallback for MCP discovery: {}", other),
            ));
        }
    };

    Ok(crate::config::TargetAuthConfig {
        method: crate::config::TargetAuthMethod::StaticSecret {
            secret_id: secret_id.to_string(),
            header_name: target_auth
                .header_name
                .clone()
                .unwrap_or_else(|| "Authorization".to_string()),
            header_format: target_auth
                .header_format
                .clone()
                .unwrap_or_else(|| "{value}".to_string()),
        },
        auth_type: None,
        target_identifier: None,
        fallback,
    })
}

fn ensure_jsonrpc_success(response: &str) -> Result<serde_json::Value, (StatusCode, String)> {
    if response.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }

    let response_json: serde_json::Value = serde_json::from_str(response)
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("MCP server returned invalid JSON: {}", e)))?;

    if let Some(error) = response_json.get("error") {
        let message = error
            .get("message")
            .and_then(|message| message.as_str())
            .unwrap_or("Unknown MCP error");
        return Err((StatusCode::BAD_GATEWAY, format!("MCP server returned an error: {}", message)));
    }

    Ok(response_json)
}

/// The proxy's `mcp_http.authorization.resource` must be its own public URL
/// (an inbound public origin plus `channel_prefix` + `endpoint_path`), and no
/// other stored surface or MCP Proxy may serve it
/// (`crate::sts::resource_owners`).
async fn ensure_proxy_may_declare_resource(
    owners: &crate::sts::resource_owners::ApplianceResourceOwners,
    proxy: &McpProxy,
) -> Result<(), (StatusCode, String)> {
    use crate::sts::resource_owners::{ResourceDeclarationError, ResourceEndpoint};
    let declarations: Vec<_> = crate::mcp::resource_server::proxy_resource_declaration(proxy, owners.network())
        .into_iter()
        .collect();
    owners
        .ensure_endpoint_may_declare(&ResourceEndpoint::McpProxy(proxy.id.clone()), &declarations)
        .await
        .map_err(|error| match error {
            ResourceDeclarationError::Unavailable => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
            _ => (StatusCode::BAD_REQUEST, error.to_string()),
        })
}

/// Create a new MCP Proxy
pub async fn create_mcp_proxy<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(manager): Extension<Arc<McpServerManager>>,
    Extension(notification_store): Extension<Option<Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(resource_owners): Extension<Arc<crate::sts::resource_owners::ApplianceResourceOwners>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut request): Json<CreateMcpProxyRequest>,
) -> Result<Json<McpProxyWriteResponse>, (StatusCode, String)> {
    request.tenant_id = tenant_for_create(request.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    crate::config::enforce_add("proxies.mcp")
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e.message()))?;
    // Validate the endpoint path
    if !request
        .endpoint_path
        .starts_with('/')
    {
        return Err((StatusCode::BAD_REQUEST, "Endpoint path must start with '/'".to_string()));
    }

    // Block cloud-metadata and loopback URLs (SSRF protection)
    if let Err(e) = crate::url_validation::validate_resolved_url(&request.base_url) {
        return Err((StatusCode::BAD_REQUEST, e));
    }

    let requested_id = request.id.take();
    let managed_by = normalise_managed_by(request.managed_by.take())?;
    if let Some(id) = requested_id.as_deref()
        && !is_valid_mcp_proxy_id(id)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "MCP Proxy id must be 1-128 letters, digits, '-' or '_', starting with a letter or digit".to_string(),
        ));
    }

    // Create the MCP Proxy
    let mut proxy = McpProxy::new(
        request.name,
        request.description,
        request.base_url,
        request.openapi_spec,
        request.channel_prefix,
        request.endpoint_path,
    );
    proxy.tenant_id = request.tenant_id;
    if let Some(id) = requested_id {
        proxy.id = id;
    }
    if !scope_allows_resource(resource_scope(&scope), tenant_context(&context), ResourceKind::McpProxies, &proxy.id) {
        return Err((StatusCode::FORBIDDEN, "MCP Proxy is outside this token's permitted scope".into()));
    }
    // The store's create overwrites, so an existing id must be refused here or
    // a caller could replace someone else's proxy by naming it.
    if store
        .get(&proxy.id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .is_some()
    {
        return Err((StatusCode::CONFLICT, format!("MCP Proxy with ID '{}' already exists", proxy.id)));
    }
    proxy.flatten_post_params = request.flatten_post_params;
    proxy.direct_access = request
        .direct_access
        .unwrap_or(true);
    proxy.managed_by = managed_by;
    if let Some(config) = &request.mcp_http {
        config
            .validate()
            .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    }
    proxy.mcp_http = request.mcp_http;
    ensure_proxy_may_declare_resource(&resource_owners, &proxy).await?;

    // Try to create the MCP Server first
    let warnings = manager
        .create_server(&proxy)
        .await
        .map_err(|e| {
            forget_refusal(&proxy);
            (StatusCode::BAD_REQUEST, format!("Failed to create MCP Server: {}", e))
        })?
        .into_iter()
        .collect();

    // A proxy that cannot be stored keeps no server and no parsed catalogs.
    if let Err(error) = store.create(&proxy).await {
        manager
            .remove_server(&proxy.id)
            .await;
        return Err((StatusCode::INTERNAL_SERVER_ERROR, error.to_string()));
    }

    // Trigger MCP proxy created event
    if let Some(ref notif_store) = notification_store {
        let proxy_clone = proxy.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let status_str = match proxy_clone.status {
                crate::mcp_proxies::types::McpProxyStatus::Active => "Active".to_string(),
                crate::mcp_proxies::types::McpProxyStatus::Disabled => "Inactive".to_string(),
            };
            let mcp_proxy_trigger = crate::integrations::mcp_proxy_integration_triggers::McpProxy {
                id: proxy_clone.id.clone(),
                name: proxy_clone.name.clone(),
                description: proxy_clone
                    .description
                    .clone(),
                base_url: proxy_clone.base_url.clone(),
                channel_prefix: proxy_clone
                    .channel_prefix
                    .clone(),
                endpoint_path: proxy_clone
                    .endpoint_path
                    .clone(),
                status: status_str,
                created_at: Some(
                    proxy_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    proxy_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mcp_proxy_integration_triggers::trigger_mcp_proxy_created(&notif, &mcp_proxy_trigger)
                .await;
        });
    }

    Ok(Json(McpProxyWriteResponse::new(proxy, warnings)))
}

/// Update an MCP Proxy
pub async fn update_mcp_proxy<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(manager): Extension<Arc<McpServerManager>>,
    Extension(notification_store): Extension<Option<Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(resource_owners): Extension<Arc<crate::sts::resource_owners::ApplianceResourceOwners>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(request): Json<UpdateMcpProxyRequest>,
) -> Result<Json<McpProxyWriteResponse>, (StatusCode, String)> {
    let mut proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()))?;
    if !mcp_proxy_allowed(&proxy, tenant_context(&context), resource_scope(&scope)) {
        return Err((StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()));
    }
    if !mcp_proxy_writable(&proxy, tenant_context(&context), resource_scope(&scope)) {
        return Err((StatusCode::FORBIDDEN, "MCP Proxy is outside this token's permitted scope".into()));
    }

    let old_proxy = proxy.clone();

    let mut needs_reload = false;

    // Update fields
    if let Some(name) = request.name {
        proxy.name = name;
    }
    if let Some(description) = request.description {
        proxy.description = description;
    }
    if let Some(base_url) = request.base_url {
        // Block cloud-metadata and loopback URLs (SSRF protection)
        if let Err(e) = crate::url_validation::validate_resolved_url(&base_url) {
            return Err((StatusCode::BAD_REQUEST, e));
        }
        proxy.base_url = base_url;
        needs_reload = true;
    }
    if let Some(openapi_spec) = request.openapi_spec {
        proxy.openapi_spec = openapi_spec;
        needs_reload = true;
    }
    if let Some(status) = request.status {
        proxy.status = status;
    }
    if let Some(channel_prefix) = request.channel_prefix {
        proxy.channel_prefix = channel_prefix;
    }
    if let Some(endpoint_path) = request.endpoint_path {
        if !endpoint_path.starts_with('/') {
            return Err((StatusCode::BAD_REQUEST, "Endpoint path must start with '/'".to_string()));
        }
        proxy.endpoint_path = endpoint_path;
    }
    if let Some(flatten_post_params) = request.flatten_post_params {
        proxy.flatten_post_params = flatten_post_params;
    }
    if let Some(direct_access) = request.direct_access {
        proxy.direct_access = direct_access;
    }
    if request.managed_by.is_some() {
        proxy.managed_by = normalise_managed_by(request.managed_by)?;
    }
    if let Some(config) = request.mcp_http {
        config
            .validate()
            .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
        proxy.mcp_http = Some(config);
    }
    // Also re-checked when only the path changes: the kept resource must
    // still be this proxy's own URL.
    ensure_proxy_may_declare_resource(&resource_owners, &proxy).await?;

    proxy.updated_at = chrono::Utc::now();

    // Reload the MCP Server if needed
    let warning = if needs_reload {
        manager
            .reload_server(&proxy)
            .await
            .map_err(|e| {
                forget_refusal(&proxy);
                (StatusCode::BAD_REQUEST, format!("Failed to reload MCP Server: {}", e))
            })?
    } else {
        manager
            .catalog_warning(&proxy.id)
            .await
    };
    let warnings = warning
        .into_iter()
        .collect::<Vec<_>>();

    store
        .update(&proxy)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Trigger MCP proxy updated event
    if let Some(ref notif_store) = notification_store {
        let old_proxy_clone = old_proxy.clone();
        let new_proxy_clone = proxy.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let old_status_str = match old_proxy_clone.status {
                crate::mcp_proxies::types::McpProxyStatus::Active => "Active".to_string(),
                crate::mcp_proxies::types::McpProxyStatus::Disabled => "Inactive".to_string(),
            };
            let new_status_str = match new_proxy_clone.status {
                crate::mcp_proxies::types::McpProxyStatus::Active => "Active".to_string(),
                crate::mcp_proxies::types::McpProxyStatus::Disabled => "Inactive".to_string(),
            };
            let old_mcp_proxy = crate::integrations::mcp_proxy_integration_triggers::McpProxy {
                id: old_proxy_clone.id.clone(),
                name: old_proxy_clone.name.clone(),
                description: old_proxy_clone
                    .description
                    .clone(),
                base_url: old_proxy_clone
                    .base_url
                    .clone(),
                channel_prefix: old_proxy_clone
                    .channel_prefix
                    .clone(),
                endpoint_path: old_proxy_clone
                    .endpoint_path
                    .clone(),
                status: old_status_str,
                created_at: Some(
                    old_proxy_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    old_proxy_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            let new_mcp_proxy = crate::integrations::mcp_proxy_integration_triggers::McpProxy {
                id: new_proxy_clone.id.clone(),
                name: new_proxy_clone.name.clone(),
                description: new_proxy_clone
                    .description
                    .clone(),
                base_url: new_proxy_clone
                    .base_url
                    .clone(),
                channel_prefix: new_proxy_clone
                    .channel_prefix
                    .clone(),
                endpoint_path: new_proxy_clone
                    .endpoint_path
                    .clone(),
                status: new_status_str,
                created_at: Some(
                    new_proxy_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    new_proxy_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mcp_proxy_integration_triggers::trigger_mcp_proxy_updated(
                &notif,
                &old_mcp_proxy,
                &new_mcp_proxy,
            )
            .await;
        });
    }

    Ok(Json(McpProxyWriteResponse::new(proxy, warnings)))
}

/// Delete an MCP Proxy
pub async fn delete_mcp_proxy<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(manager): Extension<Arc<McpServerManager>>,
    Extension(notification_store): Extension<Option<Arc<crate::integrations::FileSystemNotificationStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Check if the proxy exists
    let proxy = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()))?;
    if !mcp_proxy_allowed(&proxy, tenant_context(&context), resource_scope(&scope)) {
        return Err((StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()));
    }
    if !mcp_proxy_writable(&proxy, tenant_context(&context), resource_scope(&scope)) {
        return Err((StatusCode::FORBIDDEN, "MCP Proxy is outside this token's permitted scope".into()));
    }

    // Remove the MCP Server
    manager
        .remove_server(&id)
        .await;

    // Delete from storage
    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Trigger MCP proxy deleted event
    if let Some(ref notif_store) = notification_store {
        let proxy_clone = proxy.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let status_str = match proxy_clone.status {
                crate::mcp_proxies::types::McpProxyStatus::Active => "Active".to_string(),
                crate::mcp_proxies::types::McpProxyStatus::Disabled => "Inactive".to_string(),
            };
            let mcp_proxy_trigger = crate::integrations::mcp_proxy_integration_triggers::McpProxy {
                id: proxy_clone.id.clone(),
                name: proxy_clone.name.clone(),
                description: proxy_clone
                    .description
                    .clone(),
                base_url: proxy_clone.base_url.clone(),
                channel_prefix: proxy_clone
                    .channel_prefix
                    .clone(),
                endpoint_path: proxy_clone
                    .endpoint_path
                    .clone(),
                status: status_str,
                created_at: Some(
                    proxy_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    proxy_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mcp_proxy_integration_triggers::trigger_mcp_proxy_deleted(&notif, &mcp_proxy_trigger)
                .await;
        });
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Validate OpenAPI spec without creating a proxy
#[derive(Debug, Deserialize)]
pub struct ValidateSpecRequest {
    pub openapi_spec: String,
    pub base_url: String,
}

#[derive(Debug, Serialize)]
pub struct ValidateSpecResponse {
    pub valid: bool,
    pub error: Option<String>,
    pub tools_count: Option<usize>,
}

pub async fn validate_openapi_spec(
    Json(request): Json<ValidateSpecRequest>
) -> Result<Json<ValidateSpecResponse>, (StatusCode, String)> {
    let not_run = || (StatusCode::INTERNAL_SERVER_ERROR, "Failed to parse OpenAPI spec".to_string());
    let ValidateSpecRequest { openapi_spec, base_url } = request;
    // Resolving the host takes as long as its name server takes, so it is done before the wait for
    // a parse slot, never while holding one.
    let base_url = tokio::task::spawn_blocking(move || checked_base_url(&base_url))
        .await
        .map_err(|_| not_run())?;
    super::spec_parse::on_a_parse_slot(move || validated_spec(&openapi_spec, base_url))
        .await
        .map(Json)
        .map_err(|_| not_run())
}

/// The base URL of a validate request, refused when it is not a URL or, as SSRF protection, when
/// its host is or resolves to a cloud metadata or loopback address. Blocks while it resolves.
fn checked_base_url(base_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(base_url).map_err(|e| format!("Invalid base URL: {}", e))?;
    crate::url_validation::validate_resolved_url(base_url)?;
    Ok(parsed)
}

/// What validate answers for `spec`: the spec is parsed and its tool catalog built, as create and
/// update do, before a refused `base_url` is reported, so an unreadable spec is named first. It
/// runs on the calling thread: call it through [`super::spec_parse::on_a_parse_slot`].
fn validated_spec(
    spec: &str,
    base_url: Result<Url, String>,
) -> ValidateSpecResponse {
    let refused = |error: String| ValidateSpecResponse {
        valid: false,
        error: Some(error),
        tools_count: None,
    };
    let openapi_json = match super::spec_parse::parse_spec(spec) {
        Ok(json) => json,
        Err(error @ super::spec_parse::SpecParseError::PastTheBudget) => return refused(error.to_string()),
        Err(error) => return refused(format!("Invalid YAML: {}", error)),
    };
    let base_url = match base_url {
        Ok(base_url) => base_url,
        Err(error) => return refused(error),
    };
    let mut server = McpServer::builder()
        .openapi_spec(openapi_json)
        .base_url(base_url)
        .build();
    match server.load_openapi_spec() {
        Ok(_) => ValidateSpecResponse {
            valid: true,
            error: None,
            tools_count: Some(0), // rmcp-openapi doesn't expose tool count easily
        },
        Err(e) => refused(format!("Failed to load OpenAPI spec: {}", e)),
    }
}

/// Health check for MCP proxy routes (GET requests)
/// Returns route information without exposing sensitive details
/// NOTE: Superseded by `handle_mcp_get` which also handles SSE.
#[allow(dead_code)]
pub async fn handle_mcp_info<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Path(path): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    debug!("📋 MCP route info requested for path: {}", path);

    let normalized_path = if !path.starts_with('/') {
        format!("/{}", path)
    } else {
        path.clone()
    };

    // Try to find matching proxy (optional - just for route validation)
    let proxy_exists = match store.list_all().await {
        Ok(proxies) => proxies
            .iter()
            .any(|p| normalized_path.starts_with(&p.endpoint_path)),
        Err(_) => false,
    };

    Ok(Json(serde_json::json!({
        "status": "ok",
        "service": "MCP Proxy Gateway",
        "route": normalized_path,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "protocol": "MCP JSON-RPC 2.0",
        "methods": ["POST"],
        "configured": proxy_exists,
        "message": if proxy_exists {
            "This is an MCP endpoint. Send JSON-RPC requests via POST with Content-Type: application/json"
        } else {
            "No MCP proxy configured for this path"
        },
        "example": {
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": {"jsonrpc": "2.0", "method": "initialize", "id": 1, "params": {}}
        }
    })))
}

// ─── SSE transport handlers ─────────────────────────────────────────────────

/// Find the matching proxy for a path and return it along with the path suffix.
///
/// Returns `(proxy, suffix)` where suffix is the rest of the path after `endpoint_path`,
/// e.g. for path `/eternal/dilemma/sse` and endpoint_path `/eternal/dilemma`, suffix is `/sse`.
async fn find_proxy_for_path<S: McpProxyStore>(
    store: &S,
    path: &str,
) -> Result<(McpProxy, String), (StatusCode, String)> {
    let normalized_path = if !path.starts_with('/') {
        format!("/{}", path)
    } else {
        path.to_string()
    };

    let proxies = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let proxy = proxies
        .into_iter()
        .filter(|p| p.direct_access && endpoint_path_matches(&normalized_path, &p.endpoint_path))
        .max_by_key(|p| p.endpoint_path.len())
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("No MCP proxy configured for path: {}", path)))?;

    let suffix = normalized_path[proxy.endpoint_path.len()..].to_string();
    Ok((proxy, suffix))
}

/// Whether `path` addresses the proxy at `endpoint_path`, on a path-segment
/// boundary so `/foo` does not also answer `/foobar`.
fn endpoint_path_matches(
    path: &str,
    endpoint_path: &str,
) -> bool {
    match path.strip_prefix(endpoint_path) {
        Some(rest) => rest.is_empty() || rest.starts_with('/') || endpoint_path.ends_with('/'),
        None => false,
    }
}

/// Process a JSON-RPC request against a proxy and return the response as a JSON value.
///
/// This is a shared core used by both the sync handler and the SSE handlers.
async fn process_mcp_request_core(
    proxy: &McpProxy,
    manager: &McpServerManager,
    request: &serde_json::Value,
    inbound_headers: Option<&HeaderMap>,
) -> Result<serde_json::Value, (StatusCode, String)> {
    if proxy.status != super::types::McpProxyStatus::Active {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "MCP proxy is disabled".to_string()));
    }

    let server_arc = manager
        .get_server(&proxy.id)
        .await
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "MCP server not initialized".to_string()))?;

    let server = server_arc.read().await;

    let method = request
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown");
    let request_id = request.get("id").cloned();

    info!("🔧 Handling MCP method: {}", method);

    match method {
        "initialize" => Ok(serde_json::json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": proxy.name.clone(),
                    "version": "1.0.0"
                }
            }
        })),
        "notifications/initialized" => {
            // Notification — no response needed (JSON-RPC notifications have no id)
            Ok(serde_json::json!(null))
        }
        "tools/list" => {
            let tool_names = server.get_tool_names();
            let mut tools = Vec::new();
            for tool_name in tool_names {
                if let Some(metadata) = server.get_tool_metadata(&tool_name) {
                    let input_schema = if proxy.flatten_post_params {
                        flatten_input_schema(&metadata.parameters)
                    } else {
                        metadata.parameters.clone()
                    };
                    tools.push(serde_json::json!({
                        "name": metadata.name,
                        "description": metadata.description,
                        "inputSchema": input_schema,
                    }));
                }
            }
            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": { "tools": tools }
            }))
        }
        "tools/call" => {
            let params = request
                .get("params")
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "Missing 'params' in tools/call request".to_string()))?;
            let tool_name = params
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "Missing tool 'name' in params".to_string()))?;
            let raw_arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            let arguments = if proxy.flatten_post_params {
                wrap_request_body_if_needed(&server, tool_name, raw_arguments)
            } else {
                raw_arguments
            };

            // If inbound headers are present, build a temporary server with those
            // headers so the upstream REST calls carry them (e.g. X-API-Key).
            // Re-uses the already-parsed JSON from the cached server to avoid
            // re-parsing the YAML spec on every request.
            let temp_server;
            let effective_server: &McpServer = if let Some(hdrs) = inbound_headers {
                let forwarded = extract_forwardable_headers(hdrs);
                if !forwarded.is_empty() {
                    let base_url = Url::parse(&proxy.base_url)
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Invalid base URL: {}", e)))?;
                    let mut s = McpServer::builder()
                        .openapi_spec(server.openapi_spec.clone())
                        .base_url(base_url)
                        .default_headers(forwarded)
                        .build();
                    s.load_openapi_spec()
                        .map_err(|e| {
                            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to load OpenAPI spec: {}", e))
                        })?;
                    temp_server = s;
                    &temp_server
                } else {
                    &server
                }
            } else {
                &server
            };

            let tool = effective_server
                .get_tool(tool_name)
                .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Tool '{}' not found", tool_name)))?;

            use rmcp_openapi::Authorization;
            match tool
                .call(&arguments, Authorization::None, None)
                .await
            {
                Ok(result) => Ok(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": result.content,
                        "isError": result.is_error
                    }
                })),
                Err(e) => {
                    let failure = tool_call_failure(&e);
                    error!("❌ Tool '{}' execution failed: {}", tool_name, failure);
                    Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Tool execution failed: {}", failure)))
                }
            }
        }
        _ => Err((StatusCode::BAD_REQUEST, format!("Unknown MCP method: {}", method))),
    }
}

/// What went wrong in a REST tool call, without the request URL, argument values or
/// upstream response body that the error's own message carries.
fn tool_call_failure(error: &rmcp_openapi::ToolCallError) -> String {
    use rmcp_openapi::ToolCallError::{Execution, Validation};
    use rmcp_openapi::error::{ToolCallExecutionError, ToolCallValidationError};
    match error {
        Validation(ToolCallValidationError::ToolNotFound { .. }) => "tool not found".to_string(),
        Validation(ToolCallValidationError::InvalidParameters { violations }) => {
            format!("{} invalid parameter(s)", violations.len())
        }
        Validation(ToolCallValidationError::RequestConstructionError { .. }) => {
            "request construction failed".to_string()
        }
        Execution(ToolCallExecutionError::HttpError { status, .. }) => format!("REST backend answered HTTP {status}"),
        Execution(ToolCallExecutionError::NetworkError { category, .. }) => format!("network error ({category:?})"),
        Execution(ToolCallExecutionError::ResponseParsingError { .. }) => "response parsing failed".to_string(),
    }
}

/// The egress allow-list for an MCP Proxy's REST backend: the BDD allow-list in
/// production, and in unit tests the proxy's own fixture when its host is a
/// loopback IP literal, so a host name that resolves to loopback is still refused.
fn rest_egress_allowlist(proxy: &McpProxy) -> Option<String> {
    if cfg!(test) {
        return Url::parse(&proxy.base_url)
            .ok()
            .filter(|url| matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))))
            .map(|url| {
                url.origin()
                    .ascii_serialization()
            });
    }
    crate::egress::bdd_egress_allowlist()
}

#[cfg(test)]
async fn process_modern_mcp_request(
    proxy: &McpProxy,
    manager: &McpServerManager,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
) -> Result<serde_json::Value, Box<crate::mcp::request_validation::McpRequestValidationError>> {
    process_modern_mcp_request_with_headers(proxy, manager, request, versions, &HeaderMap::new(), None, None, None)
        .await
}

/// Serve a `2026-07-28` request of `proxy`. `progress`, when given, records a
/// tool call as sent once it passed every check and went out to the REST API.
async fn process_modern_mcp_request_with_headers(
    proxy: &McpProxy,
    manager: &McpServerManager,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
    request_headers: &HeaderMap,
    target_headers: Option<&HeaderMap>,
    sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    progress: Option<&TransitCallProgress>,
) -> Result<serde_json::Value, Box<crate::mcp::request_validation::McpRequestValidationError>> {
    use crate::mcp::error_codes;
    use crate::mcp::modern::{complete_response, owned_discovery_response, require_active_version};
    use crate::mcp::request_validation::{McpMessageKind, McpRequestValidationError};

    require_active_version(request, versions)?;
    let failure = |status, code, message: &str| {
        Box::new(McpRequestValidationError {
            status,
            id: request.id.clone(),
            code,
            message: message.to_string(),
            data: None,
        })
    };
    if request.kind != McpMessageKind::Request
        || !matches!(request.method.as_str(), "server/discover" | "tools/list" | "tools/call")
    {
        return Err(failure(
            StatusCode::NOT_FOUND,
            error_codes::METHOD_NOT_FOUND,
            "MCP method is not implemented by this proxy",
        ));
    }
    if proxy.status != super::types::McpProxyStatus::Active {
        return Err(failure(StatusCode::SERVICE_UNAVAILABLE, error_codes::INTERNAL_ERROR, "MCP proxy is unavailable"));
    }
    let catalogs = manager
        .get_catalogs(&proxy.id)
        .await
        .ok_or_else(|| {
            failure(StatusCode::SERVICE_UNAVAILABLE, error_codes::INTERNAL_ERROR, "MCP tool catalog is unavailable")
        })?;
    if request.method == "server/discover" {
        let mut response = owned_discovery_response(request, versions, &proxy.name, env!("CARGO_PKG_VERSION"))?;
        // The owned `initialize` always answers `2024-11-05`, so no other
        // session revision is offered, and none without a legacy catalog.
        if let Some(supported) = response["result"]["supportedVersions"].as_array_mut() {
            supported.retain(|version| {
                !version
                    .as_str()
                    .is_some_and(|version| {
                        crate::mcp::request_validation::is_session_version(version)
                            && (catalogs.legacy.is_none() || version != crate::mcp::MCP_LEGACY_VERSION)
                    })
            });
        }
        return Ok(response);
    }
    let server = catalogs.modern;
    if request.method == "tools/call" {
        let params = request
            .params
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "tools/call requires params")
            })?;
        let name = params
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "tools/call requires a tool name")
            })?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if !arguments.is_object() {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                error_codes::INVALID_PARAMS,
                "Tool arguments must be an object",
            ));
        }
        let (tool, file, arguments, content_type) = {
            let server = server.read().await;
            let mut tool = server
                .get_tool(name)
                .cloned()
                .ok_or_else(|| failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "Tool was not found"))?;
            let schema =
                modern_tool_input_schema(&server, &tool.metadata, proxy.flatten_post_params).map_err(|_| {
                    failure(
                        StatusCode::BAD_REQUEST,
                        error_codes::INVALID_PARAMS,
                        "Tool schema cannot be safely transformed",
                    )
                })?;
            let bindings = crate::mcp::tool_headers::ToolHeaderBindings::compile(&schema).map_err(|error| {
                warn!(proxy_id = %proxy.id, tool = %name, error = %error, "Invalid MCP tool header annotations");
                failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "Tool has invalid header annotations")
            })?;
            bindings.validate(&arguments, request_headers, request.id.clone())?;
            let validator = super::modern_rest::compile_schema(&schema).map_err(|_| {
                failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "Tool schema cannot be validated offline")
            })?;
            if !validator.is_valid(&arguments) {
                return Err(failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "Invalid tool arguments"));
            }
            if proxy.flatten_post_params
                && arguments
                    .get("request_body")
                    .is_some()
            {
                return Err(failure(
                    StatusCode::BAD_REQUEST,
                    error_codes::INVALID_PARAMS,
                    "Flattened tools require flat arguments",
                ));
            }
            let arguments = if proxy.flatten_post_params {
                wrap_request_body_if_needed(&server, name, arguments)
            } else {
                arguments
            };
            let content_type =
                super::modern_rest::request_content_type(&server.openapi_spec, &tool.metadata).map_err(|_| {
                    failure(
                        StatusCode::BAD_REQUEST,
                        error_codes::INVALID_PARAMS,
                        "Tool request body cannot be safely encoded",
                    )
                })?;
            let (output_schema, file) = super::modern_rest::answer_contract(&server.openapi_spec, &tool.metadata)
                .map_err(|_| {
                    failure(
                        StatusCode::BAD_REQUEST,
                        error_codes::INVALID_PARAMS,
                        "Tool output schema cannot be validated offline",
                    )
                })?;
            tool.metadata.output_schema = output_schema;
            (tool, file, arguments, content_type)
        };
        crate::url_validation::reject_cloud_metadata_url(&proxy.base_url).map_err(|_| {
            failure(StatusCode::BAD_GATEWAY, error_codes::INTERNAL_ERROR, "MCP proxy target is not permitted")
        })?;
        let config = proxy
            .mcp_http
            .clone()
            .unwrap_or_default();
        let target_headers = if let Some(headers) = target_headers {
            let mut forwarded = extract_forwardable_headers(headers);
            let names: Vec<_> = forwarded
                .keys()
                .filter(|name| {
                    name.as_str()
                        .starts_with("mcp-")
                        || name.as_str() == "last-event-id"
                })
                .cloned()
                .collect();
            for name in names {
                forwarded.remove(name);
            }
            forwarded
        } else {
            HeaderMap::new()
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(
                config
                    .stream_max_lifetime_secs
                    .get(),
            ),
            super::modern_rest::call(
                &proxy.base_url,
                &tool.metadata,
                file.as_ref(),
                &arguments,
                &target_headers,
                &config,
                &content_type,
                rest_egress_allowlist(proxy).as_deref(),
                sent_token,
                progress,
            ),
        )
        .await
        .map_err(|_| {
            failure(StatusCode::GATEWAY_TIMEOUT, error_codes::INTERNAL_ERROR, "MCP tool execution timed out")
        })?;
        let fields = match result {
            Ok(result) => serde_json::to_value(result).map_err(|_| {
                failure(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error_codes::INTERNAL_ERROR,
                    "Failed to serialize tool result",
                )
            })?,
            Err(super::modern_rest::RestError::Arguments) => {
                return Err(failure(StatusCode::BAD_REQUEST, error_codes::INVALID_PARAMS, "Invalid tool arguments"));
            }
            Err(super::modern_rest::RestError::Execution) => {
                warn!(proxy_id = %proxy.id, tool = %name, "Modern MCP tool execution failed");
                serde_json::json!({"isError": true, "content": [{"type": "text", "text": "Tool execution failed"}]})
            }
            Err(error) => {
                return Err(failure(StatusCode::BAD_GATEWAY, error_codes::INTERNAL_ERROR, &error.to_string()));
            }
        };
        let fields = fields
            .as_object()
            .cloned()
            .ok_or_else(|| {
                failure(StatusCode::INTERNAL_SERVER_ERROR, error_codes::INTERNAL_ERROR, "Invalid tool result")
            })?;
        let response = complete_response(request, fields).map_err(|_| {
            failure(StatusCode::INTERNAL_SERVER_ERROR, error_codes::INTERNAL_ERROR, "Failed to build tool result")
        })?;
        if serde_json::to_vec(&response).map_or(true, |bytes| {
            bytes.len()
                > config
                    .max_response_bytes
                    .get()
        }) {
            return Err(failure(
                StatusCode::BAD_GATEWAY,
                error_codes::INTERNAL_ERROR,
                "MCP tool result exceeds the configured limit",
            ));
        }
        return Ok(response);
    }
    if request
        .params
        .as_ref()
        .is_some_and(|params| params.get("cursor").is_some())
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            error_codes::INVALID_PARAMS,
            "This tool catalog does not use pagination cursors",
        ));
    }
    let server = server.read().await;
    let mut names = server.get_tool_names();
    names.sort();
    let mut tools = Vec::with_capacity(names.len());
    for name in names {
        let Some(metadata) = server.get_tool_metadata(&name) else { continue };
        let schema = match modern_tool_input_schema(&server, metadata, proxy.flatten_post_params) {
            Ok(schema) => schema,
            Err(error) => {
                warn!(proxy_id = %proxy.id, tool = %name, error = %error, "Exclude tool with invalid MCP schema transformation or header annotations");
                continue;
            }
        };
        let mut tool = serde_json::json!({
            "name": metadata.name,
            "inputSchema": schema,
        });
        if let Some(title) = &metadata.title {
            tool["title"] = serde_json::json!(title);
        }
        if let Some(description) = &metadata.description {
            tool["description"] = serde_json::json!(description);
        }
        match super::modern_rest::output_schema(&server.openapi_spec, metadata) {
            Ok(Some(schema)) => tool["outputSchema"] = schema,
            Ok(None) => {}
            Err(error) => {
                warn!(proxy_id = %proxy.id, tool = %name, error = %error, "Exclude tool with an invalid output schema");
                continue;
            }
        }
        if let Some(annotations) = metadata.generate_annotations() {
            tool["annotations"] = serde_json::json!(annotations);
        }
        tools.push(tool);
    }
    let mut fields = serde_json::Map::new();
    fields.insert("tools".to_string(), serde_json::Value::Array(tools));
    complete_response(request, fields).map_err(|_| {
        failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            error_codes::INTERNAL_ERROR,
            "Failed to build MCP tool catalog response",
        )
    })
}

pub(crate) async fn handle_modern_surface_http_request(
    proxy: &McpProxy,
    surface: &crate::config::agent_surface::AgentSurface,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    prepared: reqwest::Request,
    client: &reqwest::Client,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
    sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    progress: Option<&TransitCallProgress>,
) -> Result<axum::response::Response, Box<crate::mcp::request_validation::McpRequestValidationError>> {
    use axum::response::IntoResponse;
    if request.method == "subscriptions/listen" {
        let mut proxy = proxy.clone();
        proxy.mcp_http = surface.mcp_http.clone();
        return owned_modern_subscription(&proxy, request, versions);
    }
    let message =
        handle_modern_surface_request(proxy, surface, request, prepared, client, versions, sent_token, progress)
            .await?;
    let mut response = Json(message).into_response();
    response
        .headers_mut()
        .insert("cache-control", axum::http::HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Where a tool call of an MCP proxy would send its REST request, as far as a credential sent
/// with it is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolCallDestination {
    /// Under the proxy's base path, or no tool call the proxy sends: the request goes on.
    InsideBase,
    /// Outside the proxy's base path: refused with `400 target_path_refused`.
    OutsideBase,
    /// The proxy's catalog cannot be parsed, so the destination cannot be known: refused as
    /// the call itself would refuse it, before any credential is resolved.
    CatalogUnavailable,
}

/// The answer to a `2026-07-28` request to an MCP proxy whose catalog cannot be parsed.
pub(crate) fn catalog_unavailable(
    request: &crate::mcp::request_validation::ValidatedModernMessage
) -> crate::mcp::request_validation::McpRequestValidationError {
    crate::mcp::request_validation::McpRequestValidationError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        id: request.id.clone(),
        code: crate::mcp::error_codes::INTERNAL_ERROR,
        message: "MCP tool catalog is unavailable".to_string(),
        data: None,
    }
}

/// Where a `2026-07-28` `tools/call` of `proxy` would send its REST request: outside the base
/// when its path arguments take the URL out of the proxy's base path. Any other request, and a
/// call the REST client refuses for another reason, such as an unknown tool or arguments it
/// cannot read, is [`ToolCallDestination::InsideBase`].
pub(crate) async fn modern_tool_call_destination(
    proxy: &McpProxy,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
) -> ToolCallDestination {
    let Ok(catalogs) = parsed_catalogs(proxy).await else {
        return ToolCallDestination::CatalogUnavailable;
    };
    let Some(params) = request
        .params
        .as_ref()
        .filter(|_| request.method == "tools/call")
    else {
        return ToolCallDestination::InsideBase;
    };
    let (Some(name), Some(arguments)) = (
        params
            .get("name")
            .and_then(serde_json::Value::as_str),
        params
            .get("arguments")
            .filter(|arguments| arguments.is_object()),
    ) else {
        return ToolCallDestination::InsideBase;
    };
    let server = catalogs.modern.read().await;
    let Some(tool) = server.get_tool(name) else {
        return ToolCallDestination::InsideBase;
    };
    let arguments = if proxy.flatten_post_params {
        wrap_request_body_if_needed(&server, name, arguments.clone())
    } else {
        arguments.clone()
    };
    if super::modern_rest::path_arguments_leave_base(&proxy.base_url, &tool.metadata, &arguments) {
        ToolCallDestination::OutsideBase
    } else {
        ToolCallDestination::InsideBase
    }
}

/// Where a legacy request to `proxy` would send its REST request, by the same check
/// [`prepare_mcp_request`] makes of a call carrying a credential ([`tool_call_leaves_base`]):
/// outside the base for a `tools/call` whose path arguments resolve outside the proxy's base
/// directory. Any other request, and a call the proxy refuses for another reason, is
/// [`ToolCallDestination::InsideBase`].
pub(crate) async fn legacy_tool_call_destination(
    proxy: &McpProxy,
    request: &serde_json::Value,
) -> ToolCallDestination {
    let Ok((server, base_url)) = proxy_server(proxy).await else {
        return ToolCallDestination::CatalogUnavailable;
    };
    if request
        .get("method")
        .and_then(serde_json::Value::as_str)
        != Some("tools/call")
    {
        return ToolCallDestination::InsideBase;
    }
    let Ok((tool_name, arguments)) = legacy_tool_call(proxy, &server, request) else {
        return ToolCallDestination::InsideBase;
    };
    match server.get_tool(&tool_name) {
        Some(tool) if tool_call_leaves_base(&base_url, &tool.metadata, &arguments) => ToolCallDestination::OutsideBase,
        _ => ToolCallDestination::InsideBase,
    }
}

pub(crate) async fn handle_modern_surface_request(
    proxy: &McpProxy,
    surface: &crate::config::agent_surface::AgentSurface,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    prepared: reqwest::Request,
    _client: &reqwest::Client,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
    sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    progress: Option<&TransitCallProgress>,
) -> Result<serde_json::Value, Box<crate::mcp::request_validation::McpRequestValidationError>> {
    crate::mcp::modern::require_active_version(request, versions)?;
    let mut proxy = proxy.clone();
    proxy.mcp_http = surface.mcp_http.clone();
    let manager = McpServerManager::new();
    manager
        .create_server(&proxy)
        .await
        .map_err(|error| {
            warn!(proxy_id = %proxy.id, error = %error, "Failed to prepare modern surface tools");
            Box::new(catalog_unavailable(request))
        })?;
    process_modern_mcp_request_with_headers(
        &proxy,
        &manager,
        request,
        versions,
        prepared.headers(),
        Some(prepared.headers()),
        sent_token,
        progress,
    )
    .await
}

/// Extract headers from an inbound request that should be forwarded to the
/// upstream REST backend. Skips hop-by-hop, host, content-length, and
/// internal gateway headers, and any header of the caller key family
/// ([`crate::config::caller_key::is_caller_key_header`]), which only the gateway
/// sets. Converts from axum `HeaderMap` to reqwest `HeaderMap`.
fn extract_forwardable_headers(headers: &HeaderMap) -> ReqwestHeaderMap {
    let mut forwarded = ReqwestHeaderMap::new();
    for (key, value) in headers.iter() {
        let name = key.as_str().to_lowercase();
        // Skip hop-by-hop, content-length, host and accept headers, and the
        // caller's cookies, which belong to the host it called (the dashboard's).
        if matches!(
            name.as_str(),
            "cookie"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "content-type"
                | "host"
                | "accept"
        ) || crate::config::caller_key::is_caller_key_header(&name)
        {
            continue;
        }
        if let (Ok(header_name), Ok(header_value)) =
            (HeaderName::from_bytes(key.as_str().as_bytes()), HeaderValue::from_bytes(value.as_bytes()))
        {
            forwarded.insert(header_name, header_value);
        }
    }
    forwarded
}

/// The owner of a Legacy SSE session opened on `proxy` by `caller`.
fn legacy_sse_owner(
    proxy: &McpProxy,
    caller: Option<&crate::source_auth::AuthenticatedIdentity>,
) -> crate::mcp::sse_server::SessionOwner {
    crate::mcp::sse_server::SessionOwner::new(format!("mcp_proxy:{}", proxy.id), caller)
}

/// GET handler for MCP proxy routes — supports both info and Legacy SSE.
///
/// - `GET .../sse` → Legacy SSE: creates a session, returns SSE stream
/// - `GET ...` (anything else) → route info / health check
pub async fn handle_mcp_get<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(session_mgr): Extension<SseSessionManager>,
    Extension(network): Extension<Arc<crate::config::NetworkConfig>>,
    auth: Option<Extension<crate::mcp::resource_server::ResourceServerAuthContext>>,
    method: axum::http::Method,
    headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(path): Path<String>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    let normalized_path = if !path.starts_with('/') {
        format!("/{}", path)
    } else {
        path.clone()
    };

    let sse_base_path = normalized_path.strip_suffix("/sse");
    let found = find_proxy_for_path(store.as_ref(), sse_base_path.unwrap_or(&normalized_path)).await;
    let mut caller = None;
    if let Ok((proxy, _)) = &found {
        if let Some(authorization) = proxy
            .mcp_http
            .as_ref()
            .and_then(|http| http.authorization.as_ref())
        {
            let Some(Extension(auth)) = &auth else {
                return Ok(
                    authorization.challenge(crate::protocols::protected_resource::ResourceTokenError::Unavailable)
                );
            };
            match auth
                .authenticate_proxy(proxy, &network, &headers)
                .await
            {
                Ok(identity) => caller = identity,
                Err(error) => return Ok(authorization.challenge(error)),
            }
        }
        let policy = crate::mcp::modern_http::EndpointHttpPolicy::new(
            proxy.mcp_http.as_ref(),
            &network.get_inbound_external_urls(),
            crate::mcp::request_validation::McpPathKind::OwnedProxy,
        )
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
        if let Err(error) = policy.validate_headers(&headers) {
            return Ok(error.into_response(None));
        }
        if let Some(response) = policy.non_post_response(&method, &headers) {
            return Ok(response);
        }
    }
    if method == axum::http::Method::DELETE {
        let mut response = axum::response::Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response.headers_mut().insert(
            "allow",
            axum::http::HeaderValue::from_static(crate::mcp::modern_http::OWNED_PROXY_ALLOWED_METHODS),
        );
        return Ok(response);
    }

    // Check if this is an SSE connect request
    if let Some(base_path) = sse_base_path {
        let (proxy, _) = found?;

        info!("🔌 SSE connect for MCP proxy at {}", base_path);
        let Some((session_id, rx_stream)) = session_mgr
            .create_session(legacy_sse_owner(&proxy, caller.as_ref()))
            .await
        else {
            return Err((StatusCode::TOO_MANY_REQUESTS, "Too many active SSE sessions".to_string()));
        };
        let served_base = uri
            .path()
            .strip_suffix("/sse")
            .unwrap_or(base_path);
        let response = crate::mcp::sse_server::build_legacy_sse_response(session_id, rx_stream, served_base);
        return Ok(response);
    }

    // Fall through to info handler
    let proxy_exists = match store.list_all().await {
        Ok(proxies) => proxies
            .iter()
            .any(|p| p.direct_access && endpoint_path_matches(&normalized_path, &p.endpoint_path)),
        Err(_) => false,
    };

    let info_json = serde_json::json!({
        "status": "ok",
        "service": "MCP Proxy Gateway",
        "route": normalized_path,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "protocol": "MCP JSON-RPC 2.0",
        "transport": ["json-rpc", "sse", "streamable-http"],
        "methods": ["GET /sse", "POST"],
        "configured": proxy_exists,
        "message": if proxy_exists {
            "This is an MCP endpoint. Connect via GET /sse for SSE transport, or POST with JSON-RPC."
        } else {
            "No MCP proxy configured for this path"
        }
    });

    Ok(axum::response::IntoResponse::into_response(axum::Json(info_json)))
}

/// POST handler for MCP proxy routes — supports sync JSON, SSE session messages,
/// and Streamable HTTP.
///
/// - `POST .../mcp/messages/?session_id=X` → Legacy SSE session message
/// - `POST ...` with `Accept: text/event-stream` → Streamable HTTP SSE response
/// - `POST ...` → synchronous JSON response (existing behaviour)
pub async fn handle_mcp_post<S: McpProxyStore>(
    Extension(store): Extension<Arc<S>>,
    Extension(manager): Extension<Arc<McpServerManager>>,
    Extension(session_mgr): Extension<SseSessionManager>,
    Extension(network): Extension<Arc<crate::config::NetworkConfig>>,
    auth: Option<Extension<crate::mcp::resource_server::ResourceServerAuthContext>>,
    mut headers: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Path(path): Path<String>,
    request: axum::extract::Request,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use axum::extract::FromRequest;
    use axum::response::IntoResponse;

    let mut subscription_access =
        crate::mcp::subscriptions::SubscriptionLifetime::new(std::time::Duration::from_secs(86_400), None);
    let normalized_path = if !path.starts_with('/') {
        format!("/{}", path)
    } else {
        path.clone()
    };

    let base_path = normalized_path
        .find("/mcp/messages")
        .map_or(normalized_path.as_str(), |index| &normalized_path[..index]);
    let (proxy, _suffix) = find_proxy_for_path(store.as_ref(), base_path).await?;
    subscription_access.record_proxy_owner(&proxy);
    let mut caller = None;
    if let Some(authorization) = proxy
        .mcp_http
        .as_ref()
        .and_then(|http| http.authorization.as_ref())
    {
        let Some(Extension(auth)) = &auth else {
            return Ok(authorization.challenge(crate::protocols::protected_resource::ResourceTokenError::Unavailable));
        };
        match auth
            .authenticate_proxy(&proxy, &network, &headers)
            .await
        {
            Ok(identity) => {
                subscription_access.restrict_to_identity(identity.as_ref());
                caller = identity;
            }
            Err(error) => return Ok(authorization.challenge(error)),
        }
        headers.remove(axum::http::header::AUTHORIZATION);
    }
    let policy = crate::mcp::modern_http::EndpointHttpPolicy::new(
        proxy.mcp_http.as_ref(),
        &network.get_inbound_external_urls(),
        crate::mcp::request_validation::McpPathKind::OwnedProxy,
    )
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if let Err(error) = policy.validate_headers(&headers) {
        return Ok(error.into_response(None));
    }
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, policy.body_limit()).await {
        Ok(body) => body,
        Err(error) => return Ok((*policy.body_read_error(error)).into_response()),
    };
    let session = if headers.contains_key("mcp-session-id") || normalized_path.contains("/mcp/messages") {
        crate::mcp::request_validation::LegacySessionEvidence::Unknown
    } else {
        crate::mcp::request_validation::LegacySessionEvidence::Absent
    };
    let classification = match policy.admit_post(&headers, &body, session) {
        Ok(classification) => classification,
        Err(error) => return Ok((*error).into_response()),
    };
    // As on Access Points, Transit Points and Fabric receive: one JSON-RPC
    // object that reads the same to every parser, or nothing reaches the server.
    if let Some(refusal) = crate::mcp::tool_analyzer::single_object_refusal(&body) {
        warn!(proxy = %proxy.name, reason = refusal.reason(), "Rejecting MCP request body at admission");
        return Ok(refusal.into_response_for(&classification, &body));
    }
    let legacy_session_id = if normalized_path.contains("/mcp/messages") {
        let session_id = crate::mcp::sse_server::extract_session_id(uri.query())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "Missing session_id query parameter".to_string()))?;
        let standing = session_mgr
            .standing(&session_id, &legacy_sse_owner(&proxy, caller.as_ref()))
            .await;
        if standing != crate::mcp::sse_server::SessionStanding::Owned {
            if standing == crate::mcp::sse_server::SessionStanding::HeldByAnother {
                warn!(
                    proxy = %proxy.name,
                    session = %loggable::secret(&session_id),
                    "Legacy SSE session belongs to another caller or proxy; refusing"
                );
            }
            return Err((StatusCode::NOT_FOUND, format!("SSE session '{}' not found or expired", session_id)));
        }
        Some(session_id)
    } else {
        None
    };
    if let crate::mcp::request_validation::McpRequestClassification::Modern(request) = classification {
        let response = owned_modern_http_response(
            &proxy,
            &manager,
            &request,
            crate::mcp::request_validation::runtime_policy_for(crate::mcp::request_validation::McpPathKind::OwnedProxy),
            &headers,
        )
        .await;
        return Ok(if request.method == "subscriptions/listen" && response.status().is_success() {
            subscription_access.restrict_lifetime(std::time::Duration::from_secs(
                proxy
                    .mcp_http
                    .clone()
                    .unwrap_or_default()
                    .stream_max_lifetime_secs
                    .get(),
            ));
            subscription_access.wrap(response)
        } else {
            response
        });
    }
    let parsed = Json::<serde_json::Value>::from_request(
        axum::http::Request::from_parts(parts, axum::body::Body::from(body)),
        &(),
    )
    .await;
    let Json(request) = match parsed {
        Ok(request) => request,
        Err(error) => return Ok(error.into_response()),
    };

    if let Some(session_id) = legacy_session_id {
        info!("📨 SSE session message for proxy '{}' session={}", proxy.name, loggable::secret(&session_id));

        // Check if this is a notification (no id → no response expected)
        let is_notification = request.get("id").is_none();

        let response = process_mcp_request_core(&proxy, &manager, &request, Some(&headers)).await?;

        if !is_notification && !response.is_null() {
            let json_str = serde_json::to_string(&response).unwrap_or_default();
            if !session_mgr
                .send_response(&session_id, &json_str)
                .await
            {
                return Err((StatusCode::GONE, "SSE session disconnected".to_string()));
            }
        }

        // Legacy SSE: POST returns 202 Accepted (response goes via SSE stream)
        return Ok(axum::response::IntoResponse::into_response(StatusCode::ACCEPTED));
    }

    info!("📨 Received MCP request for proxy '{}': {}", proxy.name, normalized_path);

    let response = process_mcp_request_core(&proxy, &manager, &request, Some(&headers)).await?;

    // Notifications produce a null response — return 204 No Content
    if response.is_null() {
        return Ok(axum::response::IntoResponse::into_response(StatusCode::NO_CONTENT));
    }

    // ── Streamable HTTP ─────────────────────────────────────────────────────
    // If client sent Accept: text/event-stream, wrap response as SSE
    if crate::mcp::sse_server::client_wants_sse(&headers) {
        let json_str = serde_json::to_string(&response).unwrap_or_default();
        return Ok(crate::mcp::sse_server::build_streamable_http_response(&json_str));
    }

    // ── Synchronous JSON (default) ──────────────────────────────────────────
    Ok(axum::response::IntoResponse::into_response(axum::Json(response)))
}

async fn owned_modern_http_response(
    proxy: &McpProxy,
    manager: &McpServerManager,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
    request_headers: &HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    if request.method == "subscriptions/listen" {
        return match owned_modern_subscription(proxy, request, versions) {
            Ok(response) => response,
            Err(error) => (*error).into_response(),
        };
    }
    let mut response = match process_modern_mcp_request_with_headers(
        proxy,
        manager,
        request,
        versions,
        request_headers,
        None,
        None,
        None,
    )
    .await
    {
        Ok(message) => Json(message).into_response(),
        Err(error) => (*error).into_response(),
    };
    response
        .headers_mut()
        .insert("cache-control", axum::http::HeaderValue::from_static("no-store"));
    response
}

pub(crate) fn owned_modern_subscription(
    proxy: &McpProxy,
    request: &crate::mcp::request_validation::ValidatedModernMessage,
    versions: crate::mcp::request_validation::McpVersionPolicy<'_>,
) -> Result<axum::response::Response, Box<crate::mcp::request_validation::McpRequestValidationError>> {
    crate::mcp::modern::require_active_version(request, versions)?;
    let unavailable = || {
        Box::new(crate::mcp::request_validation::McpRequestValidationError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            id: request.id.clone(),
            code: crate::mcp::error_codes::INTERNAL_ERROR,
            message: "MCP catalog subscription is unavailable".to_string(),
            data: None,
        })
    };
    if proxy.status != super::types::McpProxyStatus::Active {
        return Err(unavailable());
    }
    crate::mcp::subscriptions::SubscriptionFilter::from_request(request)?;
    let subscription = crate::mcp::subscriptions::catalog_subscriptions()
        .subscribe(&proxy.id)
        .map_err(|_| unavailable())?;
    crate::mcp::subscriptions::owned_catalog_response(
        request.clone(),
        subscription,
        crate::mcp::modern_sse::SseLimits::from(
            &proxy
                .mcp_http
                .clone()
                .unwrap_or_default(),
        ),
    )
}

/// Why [`prepare_mcp_request`] refused a request or [`execute_mcp_request`] answered no MCP result.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum McpProxyCallError {
    /// A tool call that carries the Target credential would leave the MCP proxy's base path.
    #[error("the tool call leaves the MCP proxy base path")]
    OutsideTargetBase,
    /// Any other failure, as a message that names no URL or argument value.
    #[error("{0}")]
    Failed(String),
}

impl From<String> for McpProxyCallError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// The directory `rmcp_openapi` resolves a legacy MCP proxy's tool paths against: the
/// base URL with `/` appended to its path when missing (`/v1/x/` for both `/v1/x` and
/// `/v1/x/`), without its query or fragment.
fn legacy_base_directory(base_url: &Url) -> Result<Url, url::ParseError> {
    let mut base_url = base_url.clone();
    if !base_url.path().ends_with('/') {
        base_url.set_path(&format!("{}/", base_url.path()));
    }
    base_url.join(".")
}

/// Whether a tool call sent with these arguments would leave the proxy's base URL.
/// The URL is built the way `rmcp_openapi` builds it: path parameters substituted
/// unencoded, then resolved against the [`legacy_base_directory`]. Arguments it cannot use
/// fail the call in `rmcp_openapi` before any request is sent, so they do not
/// count as leaving. A path parameter value that names another path parameter's
/// placeholder counts as leaving, since `rmcp_openapi` substitutes in hash-map
/// order and may expand it.
fn tool_call_leaves_base(
    base_url: &Url,
    tool: &rmcp_openapi::ToolMetadata,
    arguments: &serde_json::Value,
) -> bool {
    let Ok(parameters) = rmcp_openapi::ToolGenerator::extract_parameters(tool, arguments) else {
        return false;
    };
    let mut path = tool.path.clone();
    for (name, value) in &parameters.path {
        let value = match value {
            serde_json::Value::String(value) => value.clone(),
            other => other.to_string(),
        };
        let names_another = parameters
            .path
            .keys()
            .any(|other| other != name && value.contains(&format!("{{{other}}}")));
        if names_another {
            return true;
        }
        path = path.replace(&format!("{{{name}}}"), &value);
    }
    let path = path
        .strip_prefix('/')
        .unwrap_or(&path);
    let Ok(directory) = legacy_base_directory(base_url) else {
        return false;
    };
    let Ok(url) = directory.join(path) else {
        return false;
    };
    !crate::proxy::paths::is_within_target_base(directory.as_str(), url.as_str())
}

/// What a credentialed legacy tool call sends through the gateway's REST client, worked out once
/// per call rather than per retry: the [`legacy_base_directory`] of the proxy's `base_url`, the tool with its
/// output schema, the file its answer carries, the request content type, and the egress allow-list its
/// backend is vetted with.
struct StoredToolCall {
    directory: Url,
    metadata: rmcp_openapi::ToolMetadata,
    file: Option<super::modern_rest::FileAnswers>,
    content_type: String,
    egress_allowlist: Option<String>,
}

impl StoredToolCall {
    fn prepare(
        proxy: &McpProxy,
        spec: &serde_json::Value,
        tool: &rmcp_openapi::Tool,
    ) -> Result<Self, String> {
        let directory = Url::parse(&proxy.base_url)
            .and_then(|base_url| legacy_base_directory(&base_url))
            .map_err(|_| super::modern_rest::RestError::Target.to_string())?;
        let mut metadata = tool.metadata.clone();
        let (output_schema, file) =
            super::modern_rest::answer_contract(spec, &metadata).map_err(|error| error.to_string())?;
        metadata.output_schema = output_schema;
        let content_type =
            super::modern_rest::request_content_type(spec, &metadata).map_err(|error| error.to_string())?;
        Ok(Self {
            directory,
            metadata,
            file,
            content_type,
            egress_allowlist: rest_egress_allowlist(proxy),
        })
    }
}

/// Run a legacy MCP proxy tool call. A call that carries the Target credential is
/// sent by the gateway's REST client, which never follows a redirect, since the
/// `rmcp_openapi` client follows redirects and would carry the credential to the
/// redirect target. That client resolves the tool against the [`legacy_base_directory`]
/// of the base URL, vets and pins each call as a 2026-07-28 tool call is, and builds the
/// same `CallToolResult`. It drops `sent_token`, the issued service token behind that
/// credential, when the backend refuses it as invalid. `progress`, when given, records the
/// call as sent once it passed every check and went out: `rmcp_openapi` refuses arguments
/// it cannot send as a validation error, before it sends anything, so a call is in flight
/// from when it is handed to `rmcp_openapi` until that refusal.
async fn call_legacy_tool(
    tool: &rmcp_openapi::Tool,
    arguments: &serde_json::Value,
    credentialed: Option<(&StoredToolCall, &ReqwestHeaderMap)>,
    limits: &crate::config::McpHttpConfig,
    sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    progress: Option<&TransitCallProgress>,
) -> Result<rmcp::model::CallToolResult, String> {
    if sets_a_caller_key_header(tool, arguments) {
        return Err(super::modern_rest::RestError::Arguments.to_string());
    }
    let Some((stored, credential_headers)) = credentialed else {
        if let Some(progress) = progress {
            progress.mark_in_flight(true);
        }
        let result = tool
            .call(arguments, rmcp_openapi::Authorization::None, None)
            .await;
        if let Some(progress) = progress {
            if matches!(result, Err(rmcp_openapi::ToolCallError::Validation(_))) {
                progress.mark_in_flight(false);
            } else {
                progress.mark_sent();
            }
        }
        return result.map_err(|error| tool_call_failure(&error));
    };
    super::modern_rest::call(
        stored.directory.as_str(),
        &stored.metadata,
        stored.file.as_ref(),
        arguments,
        credential_headers,
        limits,
        &stored.content_type,
        stored
            .egress_allowlist
            .as_deref(),
        sent_token,
        progress,
    )
    .await
    .map_err(|error| error.to_string())
}

/// Whether `arguments` set a header of the caller key family through one of `tool`'s header
/// parameters. No caller may supply one ([`crate::config::caller_key::is_caller_key_header`]),
/// so such a call is refused on both legacy branches, as a 2026-07-28 call is.
fn sets_a_caller_key_header(
    tool: &rmcp_openapi::Tool,
    arguments: &serde_json::Value,
) -> bool {
    tool.metadata
        .parameter_mappings
        .iter()
        .any(|(argument, mapping)| {
            mapping.location == "header"
                && crate::config::caller_key::is_caller_key_header(&mapping.original_name)
                && arguments
                    .get(argument)
                    .is_some_and(|value| !value.is_null())
        })
}

/// An MCP request a proxy can serve, checked and with its MCP server built:
/// everything that can be refused without calling the backend has been.
pub struct PreparedMcpRequest {
    server: McpServer,
    request: serde_json::Value,
    call: McpCall,
}

impl PreparedMcpRequest {
    /// Whether the request calls a tool, the only call that reaches the
    /// proxy's backend.
    pub fn calls_a_tool(&self) -> bool {
        matches!(self.call, McpCall::ToolsCall { .. })
    }

    /// Whether a tool of the proxy has a header, query parameter or declared
    /// body field that asks its backend to run another HTTP method than its
    /// operation's ([`sends_a_method_override`]).
    pub fn sends_a_method_override(&self) -> bool {
        sends_a_method_override(&self.server)
    }
}

/// The MCP server `proxy`'s OpenAPI spec defines, and the proxy's
/// `base_url`: what every request to the proxy is served with. It holds no
/// credential: a credentialed tool call is sent by the gateway's own REST
/// client with its headers.
async fn proxy_server(proxy: &McpProxy) -> Result<(McpServer, Url), McpProxyCallError> {
    let catalogs = parsed_catalogs(proxy).await?;
    let Some(legacy) = catalogs.legacy else {
        return Err(catalogs
            .legacy_error
            .unwrap_or_else(|| "Failed to load OpenAPI spec".to_string())
            .into());
    };
    // The parsed catalog is never written to, so it is always free to read.
    let server = legacy
        .try_read()
        .map_err(|_| "MCP tool catalog is unavailable".to_string())?
        .clone();
    let base_url = server.base_url.clone();
    Ok((server, base_url))
}

/// Headers that ask a REST API to run another HTTP method than the request's
/// own, which many honour (Google's APIs among them): a header parameter of
/// one of these names would let an agent turn an allowed `GET` tool into a
/// `DELETE` behind the same tool name. Compared without case.
pub const METHOD_OVERRIDE_HEADERS: [&str; 3] = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];

/// The parameter that asks a web framework (Rails, Laravel, Express's
/// method-override) to run another HTTP method, sent in the query or the
/// body. Compared without case.
const METHOD_OVERRIDE_PARAMETER: &str = "_method";

/// Whether `name`, a parameter outside the headers, asks for another method:
/// [`METHOD_OVERRIDE_PARAMETER`] or one of [`METHOD_OVERRIDE_HEADERS`].
pub(super) fn overrides_the_method(name: &str) -> bool {
    std::iter::once(METHOD_OVERRIDE_PARAMETER)
        .chain(METHOD_OVERRIDE_HEADERS)
        .any(|override_name| override_name.eq_ignore_ascii_case(name))
}

/// Whether a tool of `server` can send a method override: a header parameter
/// named one of [`METHOD_OVERRIDE_HEADERS`], or a query parameter or a field
/// of its request body named as [`overrides_the_method`] reads. The tools'
/// parameter mappings are what a call's arguments are sent by (unknown
/// arguments are refused), so they hold every header and query parameter a
/// tool call can send; the body's fields are those of its `request_body`
/// schema.
fn sends_a_method_override(server: &McpServer) -> bool {
    server
        .get_tool_names()
        .iter()
        .filter_map(|name| server.get_tool_metadata(name))
        .any(|metadata| {
            let in_parameters = metadata
                .parameter_mappings
                .values()
                .any(|mapping| match mapping.location.as_str() {
                    "header" => METHOD_OVERRIDE_HEADERS
                        .iter()
                        .any(|header| header.eq_ignore_ascii_case(&mapping.original_name)),
                    "query" => overrides_the_method(&mapping.original_name),
                    _ => false,
                });
            let in_body = metadata
                .parameters
                .pointer("/properties/request_body/properties")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|fields| {
                    fields
                        .keys()
                        .any(|field| overrides_the_method(field))
                });
            in_parameters || in_body
        })
}

/// Whether `proxy`'s spec, loaded as a request to the proxy loads it, has a
/// tool that can send a method override ([`sends_a_method_override`]). A
/// spec that does not load serves no tool, so it sends none.
pub async fn spec_sends_a_method_override(proxy: &McpProxy) -> bool {
    proxy_server(proxy)
        .await
        .is_ok_and(|(server, _)| sends_a_method_override(&server))
}

enum McpCall {
    Initialize,
    ToolsList,
    ToolsCall {
        tool_name: String,
        arguments: serde_json::Value,
        credentialed: Option<Box<(StoredToolCall, ReqwestHeaderMap)>>,
    },
}

/// Checks that `proxy` can serve `request` and builds its MCP server: an
/// active proxy, a readable OpenAPI spec and base URL, a known method and, for a
/// `tools/call`, a tool the spec defines that, when it carries the Target
/// credential, stays under the proxy's base path. Nothing is sent to the
/// backend, so a refusal here can be given before the request is charged.
pub async fn prepare_mcp_request(
    proxy: &super::types::McpProxy,
    request: serde_json::Value,
    target_auth_header: Option<(String, String)>,
    config_id: &str,
) -> Result<PreparedMcpRequest, McpProxyCallError> {
    // Check if proxy is active
    if proxy.status != super::types::McpProxyStatus::Active {
        // The name is the proxy editor's: logged escaped.
        channel_warn!(config_id, "❌ Proxy {} is disabled", loggable::untrusted(&proxy.name));
        return Err("MCP proxy is disabled"
            .to_string()
            .into());
    }

    // Create MCP server from proxy config
    channel_info!(
        config_id,
        "Creating MCP server for proxy {} at {}",
        loggable::untrusted(&proxy.name),
        loggable::url(&proxy.base_url)
    );

    // Build default headers from target auth if configured
    let default_headers = if let Some((header_name, header_value)) = &target_auth_header {
        let mut headers = reqwest::header::HeaderMap::new();
        let name = reqwest::header::HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|e| format!("Invalid target auth header name '{}': {}", header_name, e))?;
        let mut value = reqwest::header::HeaderValue::from_bytes(header_value.as_bytes())
            .map_err(|e| format!("Invalid target auth header value: {}", e))?;
        // A credential, whatever header it goes in: never indexed by HPACK.
        value.set_sensitive(true);
        headers.insert(name, value);
        channel_info!(config_id, "Injecting target auth header '{}' into MCP proxy requests", header_name);
        Some(headers)
    } else {
        None
    };

    let (server, base_url) = proxy_server(proxy).await?;

    let method = request
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown");

    // The method is the caller's: logged escaped and cut short, so it can
    // neither forge a log line nor flood the log.
    channel_info!(config_id, "🔧 Handling MCP method: {}", loggable::untrusted(method));

    let call = match method {
        "initialize" => McpCall::Initialize,
        "tools/list" => McpCall::ToolsList,
        "tools/call" => {
            let (tool_name, arguments) = legacy_tool_call(proxy, &server, &request)?;

            let tool = server
                .get_tool(&tool_name)
                .ok_or_else(|| format!("Tool '{}' not found", tool_name))?;
            if default_headers.is_some() && tool_call_leaves_base(&base_url, &tool.metadata, &arguments) {
                channel_warn!(
                    config_id,
                    "Refusing a tool call outside the MCP proxy base path: it would carry the Target credential"
                );
                return Err(McpProxyCallError::OutsideTargetBase);
            }
            // A call sent by `rmcp_openapi`, without the Target credential,
            // prepares no answer contract, so the file declarations of a tool
            // the catalog leaves out are read here instead: such a tool is
            // refused whichever client the call would go out through.
            if default_headers.is_none() {
                super::modern_rest::file_answers(&server.openapi_spec, &tool.metadata)
                    .map_err(|error| format!("Tool execution failed: {error}"))?;
            }
            let stored_call = default_headers
                .as_ref()
                .map(|_| StoredToolCall::prepare(proxy, &server.openapi_spec, tool))
                .transpose()
                .map_err(|error| format!("Tool execution failed: {error}"))?;
            McpCall::ToolsCall {
                tool_name,
                arguments,
                credentialed: stored_call
                    .zip(default_headers)
                    .map(Box::new),
            }
        }
        _ => {
            warn!(method = %loggable::untrusted(method), "❌ Unknown MCP method");
            return Err(format!("Unknown MCP method: {}", method).into());
        }
    };
    Ok(PreparedMcpRequest { server, request, call })
}

/// The tool a legacy `tools/call` `request` names and its arguments, wrapped into
/// `request_body` as `proxy` sends them when it flattens POST parameters.
fn legacy_tool_call(
    proxy: &McpProxy,
    server: &McpServer,
    request: &serde_json::Value,
) -> Result<(String, serde_json::Value), String> {
    let params = request
        .get("params")
        .ok_or_else(|| "Missing 'params' in tools/call request".to_string())?;
    let tool_name = params
        .get("name")
        .and_then(|n| n.as_str())
        .ok_or_else(|| "Missing tool 'name' in params".to_string())?
        .to_string();
    let raw_arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or(serde_json::json!({}));
    let arguments = if proxy.flatten_post_params {
        wrap_request_body_if_needed(server, &tool_name, raw_arguments)
    } else {
        raw_arguments
    };
    Ok((tool_name, arguments))
}

const CIRCUIT_OPEN_ERROR: &str = "Circuit breaker open";

/// Whether `error`, from [`execute_mcp_request`], says the circuit breaker
/// refused the call, so the request never reached the proxy's backend.
pub fn is_circuit_open_error(error: &McpProxyCallError) -> bool {
    matches!(error, McpProxyCallError::Failed(message) if message.starts_with(CIRCUIT_OPEN_ERROR))
}

/// The circuit breaker of `surface`, when it has one configured.
pub async fn surface_circuit_breaker(
    surface: &crate::config::agent_surface::AgentSurface,
    policy_manager: Option<&std::sync::Arc<crate::policies::SurfacePolicyManager>>,
) -> Option<std::sync::Arc<crate::policies::CircuitBreaker>> {
    surface.circuit_breaker()?;
    policy_manager?
        .get_circuit_breaker(surface.config_id()?)
        .await
}

/// Handle a prepared MCP request with full surface policy support (timeout,
/// retry, circuit breaker, mirroring). This applies all network policies for
/// feature parity with A2A channels. A tool call that carries the Target
/// credential drops `sent_token`, the issued service token behind it, when the
/// backend refuses it as invalid. `progress`, when given, records a tool call as
/// sent once an attempt passed every check and went out to the REST API. Only a
/// request whose presentations were admitted is executed.
pub async fn execute_mcp_request(
    proxy: &super::types::McpProxy,
    prepared: PreparedMcpRequest,
    surface: &crate::config::agent_surface::AgentSurface,
    policy_manager: Option<&std::sync::Arc<crate::policies::SurfacePolicyManager>>,
    channel_name: &str,
    sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    sender_meta_fields: &crate::proxy::credential_delegation::SenderDelegatedMeta,
    progress: Option<&TransitCallProgress>,
    _admitted: &crate::identity::ssi::vp_replay::Admitted,
) -> Result<serde_json::Value, McpProxyCallError> {
    let PreparedMcpRequest { server, request, call } = prepared;
    let request_id = request.get("id").cloned();
    let config_id = surface
        .config_id()
        .unwrap_or("unknown");

    // Get circuit breaker if configured
    let circuit_breaker = surface_circuit_breaker(surface, policy_manager).await;

    match call {
        McpCall::Initialize => {
            channel_info!(config_id, "✓ Returning initialize response for '{}'", proxy.name);

            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": initialize_result(proxy)
            }))
        }
        McpCall::ToolsList => Ok(serde_json::json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": tools_list_result(proxy, &server)
        })),
        McpCall::ToolsCall {
            tool_name,
            arguments,
            credentialed,
        } => {
            let tool_name = tool_name.as_str();
            let tool = server
                .get_tool(tool_name)
                .ok_or_else(|| format!("Tool '{}' not found", tool_name))?;
            // A spec operationId, the proxy editor's: logged escaped.
            channel_info!(config_id, "🔨 Calling tool: {}", loggable::untrusted(tool_name));

            let default_limits;
            let limits = match surface.mcp_http.as_ref() {
                Some(limits) => limits,
                None => {
                    default_limits = crate::config::McpHttpConfig::default();
                    &default_limits
                }
            };
            let credentialed = credentialed
                .as_deref()
                .map(|(stored, headers)| (stored, headers));
            let call_tool = || call_legacy_tool(tool, &arguments, credentialed, limits, sent_token, progress);
            // Apply timeout if configured
            let timeout_duration = surface
                .timeout()
                .map(|timeout_config| std::time::Duration::from_secs(timeout_config.request_secs));

            // Define the tool call operation with retry logic
            let tool_call_with_retry = || async {
                if let Some(retry_config) = surface.retry() {
                    let mut attempt = 0;

                    loop {
                        attempt += 1;
                        debug!("Tool call attempt {} of {}", attempt, retry_config.max_attempts + 1);

                        match call_tool().await {
                            Ok(result) => {
                                info!("✓ Tool '{}' executed successfully on attempt {}", tool_name, attempt);
                                return Ok(result);
                            }
                            Err(e) => {
                                if attempt <= retry_config.max_attempts {
                                    warn!("Tool '{}' failed on attempt {}: {}", tool_name, attempt, e);

                                    // Calculate backoff delay
                                    let backoff_ms = std::cmp::min(
                                        (retry_config.initial_backoff_ms as f64
                                            * retry_config
                                                .backoff_multiplier
                                                .powi((attempt - 1) as i32))
                                            as u64,
                                        retry_config.max_backoff_ms,
                                    );

                                    info!("Retrying after {} ms", backoff_ms);
                                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                                    continue;
                                } else {
                                    error!(
                                        "❌ Tool '{}' execution failed after {} attempts: {}",
                                        tool_name, attempt, e
                                    );
                                    return Err(format!("Tool execution failed: {}", e));
                                }
                            }
                        }
                    }
                } else {
                    // No retry configured, call once
                    call_tool()
                        .await
                        .map_err(|e| format!("Tool execution failed: {}", e))
                }
            };

            // Apply timeout wrapper if configured
            let tool_call_with_timeout = async {
                if let Some(timeout) = timeout_duration {
                    match tokio::time::timeout(timeout, tool_call_with_retry()).await {
                        Ok(result) => result,
                        Err(_) => {
                            if let Some(progress) = progress {
                                progress.mark_cut_off();
                            }
                            error!("❌ Tool '{}' execution timed out after {:?}", tool_name, timeout);
                            Err(format!("Tool execution timed out after {:?}", timeout))
                        }
                    }
                } else {
                    tool_call_with_retry().await
                }
            };

            // Apply circuit breaker wrapper if configured
            let result = if let Some(cb) = circuit_breaker {
                match cb
                    .call(tool_call_with_timeout)
                    .await
                {
                    Ok(r) => r,
                    Err(crate::policies::CircuitBreakerError::Open { retry_after }) => {
                        error!("Circuit breaker is open for channel '{}', retry after {:?}", channel_name, retry_after);
                        return Err(format!("{CIRCUIT_OPEN_ERROR}, retry after {:?}", retry_after).into());
                    }
                    Err(crate::policies::CircuitBreakerError::Inner(e)) => {
                        return Err(e.into());
                    }
                }
            } else {
                tool_call_with_timeout.await?
            };

            // Traffic mirroring for MCP tool calls (if configured)
            if let Some(mirror_config) = surface.mirror()
                && mirror::selected(mirror_config.percentage)
            {
                match serde_json::to_vec(&request) {
                    Ok(payload) => {
                        let payload =
                            crate::proxy::handler::traffic_mirror_body(surface, &payload.into(), sender_meta_fields);
                        let mirror_request = mirror::MirrorRequest::new(mirror_config, reqwest::Method::POST, payload)
                            .header("Content-Type", "application/json")
                            .mirrored(None);
                        let mirror_endpoint = loggable::url(&mirror_config.endpoint);
                        let channel_name_clone = channel_name.to_string();

                        let mirror_task = async move {
                            match mirror::send(mirror_request).await {
                                Ok(status) => {
                                    info!(
                                        channel = channel_name_clone,
                                        mirror_endpoint = %mirror_endpoint,
                                        status = status.as_u16(),
                                        "MCP mirror request completed"
                                    );
                                }
                                Err(e) => {
                                    warn!(
                                        channel = channel_name_clone,
                                        mirror_endpoint = %mirror_endpoint,
                                        error = %e,
                                        "MCP mirror request failed"
                                    );
                                }
                            }
                        };

                        if mirror_config.wait_for_response {
                            mirror_task.await;
                        } else {
                            tokio::spawn(mirror_task);
                        }
                    }
                    Err(e) => {
                        warn!(channel = channel_name, error = %e, "MCP mirror request could not be serialized");
                    }
                }
            }

            Ok(serde_json::json!({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": tool_call_result(result)
            }))
        }
    }
}

/// The `initialize` result a legacy MCP Proxy answers with.
fn initialize_result(proxy: &McpProxy) -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": "2024-11-05",
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": proxy.name.clone(),
            "version": "1.0.0"
        }
    })
}

/// The `tools/list` result of a legacy MCP Proxy: every tool `server` loaded
/// from its spec, apart from one whose answer declares a file the gateway
/// cannot read, which a call to it is refused for.
fn tools_list_result(
    proxy: &McpProxy,
    server: &McpServer,
) -> serde_json::Value {
    let tool_names = server.get_tool_names();
    info!("✓ Found {} tools for proxy {}", tool_names.len(), loggable::untrusted(&proxy.name));
    let tools: Vec<serde_json::Value> = tool_names
        .iter()
        .filter_map(|tool_name| server.get_tool_metadata(tool_name))
        .filter(|metadata| {
            match super::modern_rest::file_answers(&server.openapi_spec, metadata) {
                Ok(_) => true,
                Err(error) => {
                    warn!(proxy_id = %proxy.id, tool = %metadata.name, error = %error, "Exclude tool with an unusable file answer");
                    false
                }
            }
        })
        .map(|metadata| {
            let input_schema = if proxy.flatten_post_params {
                flatten_input_schema(&metadata.parameters)
            } else {
                metadata.parameters.clone()
            };
            serde_json::json!({
                "name": metadata.name,
                "description": metadata.description,
                "inputSchema": input_schema,
            })
        })
        .collect();
    serde_json::json!({ "tools": tools })
}

/// The `tools/call` result of a legacy MCP Proxy.
fn tool_call_result(result: rmcp::model::CallToolResult) -> serde_json::Value {
    serde_json::json!({
        "content": result.content,
        "isError": result.is_error
    })
}

/// The grant by binding a Transit Point sends its MCP Proxy's backend: the
/// header it goes in, and `destination`, the origin of its provider's
/// `resource`, the only origin a call carrying it is sent to.
pub struct ProxyGrant {
    pub header: (String, String),
    pub destination: url::Origin,
}

/// How far a tool call through a Transit Point's MCP Proxy, or an Access
/// Point's MCP proxy Target, got: whether it went out to the backend, and the
/// status the backend answered with, kept even when the gateway then refuses
/// the answer (a redirect, an answer over the limits, a body that cannot be
/// read, or the call's timeout).
#[derive(Debug, Default)]
pub struct TransitCallProgress {
    sent: std::sync::atomic::AtomicBool,
    in_flight: std::sync::atomic::AtomicBool,
    answered: std::sync::atomic::AtomicU16,
}

impl TransitCallProgress {
    pub(super) fn mark_sent(&self) {
        self.sent
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Records whether an attempt handed to a client that checks and sends in
    /// one step may be on its way to the backend.
    fn mark_in_flight(
        &self,
        in_flight: bool,
    ) {
        self.in_flight
            .store(in_flight, std::sync::atomic::Ordering::Release);
    }

    /// Records a call its deadline cut off as sent when an attempt may have
    /// been on its way to the backend.
    fn mark_cut_off(&self) {
        if self
            .in_flight
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.mark_sent();
        }
    }

    pub(super) fn mark_answered(
        &self,
        status: reqwest::StatusCode,
    ) {
        self.answered
            .store(status.as_u16(), std::sync::atomic::Ordering::Release);
    }

    /// Whether the call passed every check and went out to the backend.
    pub fn sent(&self) -> bool {
        self.sent
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The status the backend answered with, if it answered.
    pub fn answered(&self) -> Option<reqwest::StatusCode> {
        reqwest::StatusCode::from_u16(
            self.answered
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .ok()
    }
}

/// What an MCP Proxy behind a Transit Point answered.
#[derive(Debug)]
pub enum TransitProxyAnswer {
    /// The JSON-RPC response.
    Response(serde_json::Value),
    /// A tool call that carries a grant would send a body whose top-level key
    /// asks the backend to run another HTTP method; it was not sent.
    OverridesTheMethod,
    /// The backend refused the grant a tool call carried, as
    /// [`crate::delegation_vault::release::vendor_answer`] reads its answer:
    /// its status and `WWW-Authenticate` challenges, never its body, so the
    /// Transit Point refreshes the grant or refuses the call as it does for an
    /// `https` target.
    GrantRefused { status: u16, challenges: Vec<axum::http::HeaderValue> },
}

/// Serve a legacy MCP request for a Transit Point whose target is
/// `proxy://<id>`, prepared by [`prepare_mcp_request`] with the grant's
/// header: `initialize` and `tools/list` from the proxy's spec, and a
/// `tools/call` through its REST backend, never outside the proxy's base
/// path. Every tool call goes through Strict, `https`-only egress pinned to the
/// vetted addresses, with redirects refused, as a Transit Point sends a grant
/// (`exact_allowlist`, the BDD allow-list, alone admits a fixture), never
/// through the OpenAPI library's client, which follows redirects and vets no
/// address. With `grant`, a tool call carries the grant's header and goes
/// only to its `destination`; a backend answer that refuses the grant is
/// [`TransitProxyAnswer::GrantRefused`], and a body that asks for another
/// HTTP method is [`TransitProxyAnswer::OverridesTheMethod`], never sent.
/// Without one, the call carries no credential. `progress` records the call
/// as sent once it has passed every check, its URL and its egress among them,
/// so the caller records the grant's use only for a call that reached the
/// backend, and then the status the backend answered. The surface's own
/// timeout, retry, circuit breaker and mirroring are its Target's and do not
/// apply.
pub async fn serve_through_transit_point(
    proxy: &McpProxy,
    prepared: PreparedMcpRequest,
    grant: Option<ProxyGrant>,
    limits: &crate::config::McpHttpConfig,
    exact_allowlist: Option<&str>,
    config_id: &str,
    progress: &TransitCallProgress,
) -> Result<TransitProxyAnswer, McpProxyCallError> {
    let PreparedMcpRequest { server, request, call } = prepared;
    let result = match call {
        McpCall::Initialize => initialize_result(proxy),
        McpCall::ToolsList => tools_list_result(proxy, &server),
        McpCall::ToolsCall {
            tool_name,
            arguments,
            credentialed,
        } => {
            let tool = server
                .get_tool(&tool_name)
                .ok_or_else(|| format!("Tool '{}' not found", tool_name))?;
            // A spec operationId, the proxy editor's: logged escaped.
            channel_info!(config_id, "🔨 Calling tool: {}", loggable::untrusted(&tool_name));
            let (stored, headers) = match (credentialed, grant.as_ref()) {
                (Some(credentialed), Some(_)) => *credentialed,
                (None, None) => (
                    StoredToolCall::prepare(proxy, &server.openapi_spec, tool)
                        .map_err(|error| format!("Tool execution failed: {error}"))?,
                    ReqwestHeaderMap::new(),
                ),
                _ => {
                    return Err("Tool execution failed: the grant could not be prepared"
                        .to_string()
                        .into());
                }
            };
            match super::modern_rest::call_through_transit_point(
                stored.directory.as_str(),
                &stored.metadata,
                stored.file.as_ref(),
                &arguments,
                &headers,
                limits,
                &stored.content_type,
                grant
                    .as_ref()
                    .map(|grant| &grant.destination),
                exact_allowlist,
                progress,
            )
            .await
            {
                Ok(result) => tool_call_result(result),
                Err(super::modern_rest::RestError::GrantRefused { status, challenges }) => {
                    return Ok(TransitProxyAnswer::GrantRefused { status, challenges });
                }
                Err(super::modern_rest::RestError::MethodOverride) => {
                    return Ok(TransitProxyAnswer::OverridesTheMethod);
                }
                Err(error) => return Err(format!("Tool execution failed: {error}").into()),
            }
        }
    };
    Ok(TransitProxyAnswer::Response(serde_json::json!({
        "jsonrpc": "2.0",
        "id": request.get("id").cloned(),
        "result": result
    })))
}

#[cfg(test)]
mod tests {
    use super::{
        DiscoverMcpTool, DiscoverMcpToolsRequest, discovery_secret_allowed, ensure_jsonrpc_success, mcp_proxy_allowed,
        pin_discovery_client, resolve_proxy_id, tool_call_failure, tools_from_list_response,
    };
    use crate::mcp_proxies::McpProxyStore;
    use axum::http::StatusCode;
    use axum::{Extension, Json, extract::Path};
    use regex::Regex;
    use std::sync::Arc;

    use crate::auth_manager::pat::PatResourceScope;
    use crate::mcp_proxies::types::McpProxy;
    use crate::tenancy::PatTenantContext;

    /// Many requests that find a proxy's catalogs not yet parsed at once parse its unchanged
    /// spec once between them; a changed spec is parsed again, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_of_first_lookups_parses_an_unchanged_spec_once() {
        let paths: serde_json::Map<String, serde_json::Value> = (0..200)
            .map(|index| {
                (
                    format!("/items{index}/{{id}}"),
                    serde_json::json!({"get": {"operationId": format!("getItem{index}"),
                        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "OK"}}}}),
                )
            })
            .collect();
        let spec =
            serde_json::json!({"openapi": "3.0.0", "info": {"title": "Items", "version": "1.0"}, "paths": paths});
        let mut proxy = McpProxy::new(
            "Burst".into(),
            String::new(),
            "http://127.0.0.1:9".into(),
            spec.to_string(),
            "/mcp".into(),
            format!("/burst-{}", uuid::Uuid::new_v4()),
        );
        let parses = |proxy: &McpProxy| {
            super::CATALOG_PARSES
                .lock()
                .unwrap()
                .get(&proxy.id)
                .copied()
                .unwrap_or_default()
        };
        async fn burst(proxy: &McpProxy) {
            let start = Arc::new(tokio::sync::Barrier::new(8));
            let lookups: Vec<_> = (0..8)
                .map(|_| {
                    let start = start.clone();
                    let proxy = proxy.clone();
                    tokio::spawn(async move {
                        start.wait().await;
                        super::parsed_catalogs(&proxy)
                            .await
                            .expect("the spec parses");
                    })
                })
                .collect();
            for lookup in lookups {
                lookup
                    .await
                    .expect("the lookup finished");
            }
        }

        burst(&proxy).await;
        assert_eq!(parses(&proxy), 1, "the unchanged spec was parsed more than once");
        burst(&proxy).await;
        assert_eq!(parses(&proxy), 1, "a cached spec was parsed again");

        proxy.base_url = "http://127.0.0.1:10".into();
        burst(&proxy).await;
        assert_eq!(parses(&proxy), 2, "a changed proxy is parsed again, once");
    }

    /// A spec that cannot be parsed is parsed once: later lookups of the same proxy get the same
    /// refusal, and a changed spec is parsed again.
    #[tokio::test]
    async fn a_refused_spec_is_parsed_once_until_it_changes() {
        let mut proxy = McpProxy::new(
            "Broken".into(),
            String::new(),
            "http://127.0.0.1:9".into(),
            "openapi: [not, a, spec".into(),
            "/mcp".into(),
            format!("/broken-{}", uuid::Uuid::new_v4()),
        );
        let id = proxy.id.clone();
        let parses = || {
            super::CATALOG_PARSES
                .lock()
                .unwrap()
                .get(&id)
                .copied()
                .unwrap_or_default()
        };
        let mut refusals = Vec::new();
        for _ in 0..3 {
            refusals.push(
                super::parsed_catalogs(&proxy)
                    .await
                    .map(|_| ())
                    .expect_err("the spec is refused"),
            );
        }
        assert_eq!(parses(), 1, "a refused spec was parsed again");
        assert!(
            refusals
                .iter()
                .all(|refusal| *refusal == refusals[0]),
            "{refusals:?}"
        );

        proxy.openapi_spec = SPEC.to_string();
        super::parsed_catalogs(&proxy)
            .await
            .expect("the corrected spec parses");
        assert_eq!(parses(), 2, "a changed spec is parsed again, once");
    }

    fn holds_catalog_slot(proxy_id: &str) -> bool {
        super::PARSED_CATALOGS
            .lock()
            .unwrap()
            .contains_key(proxy_id)
    }

    /// Only a refusal is dropped for a create or update that was not stored: catalogs that were
    /// parsed stay.
    #[tokio::test]
    async fn forgetting_a_refusal_keeps_parsed_catalogs() {
        let mut proxy = McpProxy::new(
            "Broken".into(),
            String::new(),
            "http://127.0.0.1:9".into(),
            "openapi: [not, a, spec".into(),
            "/mcp".into(),
            format!("/forgotten-{}", uuid::Uuid::new_v4()),
        );
        assert!(
            super::parsed_catalogs(&proxy)
                .await
                .is_err()
        );
        assert!(holds_catalog_slot(&proxy.id), "the refusal was not kept");
        super::forget_refusal(&proxy);
        assert!(!holds_catalog_slot(&proxy.id), "the refusal was not dropped");

        proxy.openapi_spec = SPEC.to_string();
        super::parsed_catalogs(&proxy)
            .await
            .expect("the corrected spec parses");
        super::forget_refusal(&proxy);
        assert!(holds_catalog_slot(&proxy.id), "parsed catalogs were dropped");
    }

    /// A failed lookup removes only the slot it parsed into: a newer slot written meanwhile
    /// for the same proxy id stays.
    #[tokio::test]
    async fn a_failed_lookup_never_evicts_a_newer_slot() {
        let mut proxy = McpProxy::new(
            "Items".into(),
            String::new(),
            "http://127.0.0.1:9".into(),
            "openapi: [not, a, spec".into(),
            "/mcp".into(),
            format!("/newer-slot-{}", uuid::Uuid::new_v4()),
        );
        let failed = super::catalog_slot(&proxy);
        proxy.openapi_spec = SPEC.to_string();
        super::parsed_catalogs(&proxy)
            .await
            .expect("the newer spec parses");
        let newer = super::catalog_slot(&proxy);
        assert!(!Arc::ptr_eq(&failed, &newer));
        super::evict_if_current(&proxy.id, &failed);
        let current = super::PARSED_CATALOGS
            .lock()
            .unwrap()
            .get(&proxy.id)
            .cloned()
            .expect("the newer slot stays");
        assert!(Arc::ptr_eq(&current, &newer), "the failed lookup evicted a newer slot");
    }

    /// A create the gateway refuses, for a spec that cannot be parsed or because the proxy
    /// cannot be stored, leaves no catalog slot for the proxy id it was given.
    #[tokio::test]
    async fn a_refused_mcp_proxy_create_leaves_no_catalog_slot() {
        let invalid_id = format!("invalid-{}", uuid::Uuid::new_v4());
        let mut body = create_body(Some(&invalid_id));
        body["openapi_spec"] = serde_json::json!("openapi: [not, a, spec");
        let refused = create(&store_with(Vec::new()), body, None, None)
            .await
            .expect_err("an invalid spec is refused");
        assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{refused:?}");
        assert!(!holds_catalog_slot(&invalid_id), "a refused create left its slot");

        let unstored_id = format!("unstored-{}", uuid::Uuid::new_v4());
        let refused = super::create_mcp_proxy(
            Extension(Arc::new(RefusingStore)),
            Extension(Arc::new(super::McpServerManager::new())),
            Extension(None),
            Extension(no_resource_owners()),
            None,
            None,
            None,
            Json(serde_json::from_value(create_body(Some(&unstored_id))).unwrap()),
        )
        .await
        .map(|_| ())
        .expect_err("a proxy that cannot be stored is refused");
        assert_eq!(refused.0, StatusCode::INTERNAL_SERVER_ERROR, "{refused:?}");
        assert!(!holds_catalog_slot(&unstored_id), "a create that could not be stored left its slot");
    }

    /// A store that holds nothing and refuses every create.
    struct RefusingStore;

    #[async_trait::async_trait]
    impl crate::mcp_proxies::McpProxyStore for RefusingStore {
        async fn create(
            &self,
            _proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("the store refuses writes"))
        }
        async fn get(
            &self,
            _id: &str,
        ) -> anyhow::Result<Option<McpProxy>> {
            Ok(None)
        }
        async fn list_all(&self) -> anyhow::Result<Vec<McpProxy>> {
            Ok(Vec::new())
        }
        async fn delete(
            &self,
            _id: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn update(
            &self,
            _proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    /// `request` prepared and, when it can be served, executed, as a surface's
    /// MCP proxy Target runs it.
    async fn handle_mcp_request_with_policies(
        proxy: &super::super::types::McpProxy,
        request: serde_json::Value,
        surface: &crate::config::agent_surface::AgentSurface,
        policy_manager: Option<&std::sync::Arc<crate::policies::SurfacePolicyManager>>,
        channel_name: &str,
        target_auth_header: Option<(String, String)>,
        sent_token: Option<&crate::proxy::handler::SentServiceToken<'_>>,
    ) -> Result<serde_json::Value, super::McpProxyCallError> {
        let prepared = super::prepare_mcp_request(proxy, request, target_auth_header, channel_name).await?;
        let admitted = crate::identity::ssi::vp_replay::admit(
            crate::identity::ssi::vp_replay::FLOW_ACCESS_POINT,
            &Default::default(),
            &crate::identity::ssi::vp_replay::ClaimBucket::Unauthenticated,
        )
        .await
        .expect("a request with no presentation is admitted");
        super::execute_mcp_request(
            proxy,
            prepared,
            surface,
            policy_manager,
            channel_name,
            sent_token,
            &crate::proxy::credential_delegation::SenderDelegatedMeta::NONE,
            None,
            &admitted,
        )
        .await
    }

    #[test]
    fn tool_call_failure_names_the_kind_without_url_arguments_or_body() {
        use rmcp_openapi::ToolCallError;
        use rmcp_openapi::error::{NetworkErrorCategory, ToolCallExecutionError};

        let http_error = ToolCallError::Execution(ToolCallExecutionError::HttpError {
            status: 404,
            message: "no record for customer-marker-42".to_string(),
            details: None,
        });
        let network_error = ToolCallError::Execution(ToolCallExecutionError::NetworkError {
            message: "error sending request for url (https://api.example.com/v1/customers/customer-marker-42?key=sk-1)"
                .to_string(),
            category: NetworkErrorCategory::Connect,
        });

        assert_eq!(tool_call_failure(&http_error), "REST backend answered HTTP 404");
        assert_eq!(tool_call_failure(&network_error), "network error (Connect)");
        assert!(
            http_error
                .to_string()
                .contains("customer-marker-42")
        );
    }

    #[test]
    fn tool_call_failure_covers_validation_and_parsing_failures() {
        use rmcp_openapi::ToolCallError;
        use rmcp_openapi::error::{ToolCallExecutionError, ToolCallValidationError};

        let cases = [
            (
                ToolCallError::Validation(ToolCallValidationError::ToolNotFound {
                    tool_name: "lookup-customer-marker-42".to_string(),
                    suggestions: vec![],
                }),
                "tool not found",
            ),
            (
                ToolCallError::Validation(ToolCallValidationError::InvalidParameters { violations: vec![] }),
                "0 invalid parameter(s)",
            ),
            (
                ToolCallError::Validation(ToolCallValidationError::RequestConstructionError {
                    reason: "body holds customer-marker-42".to_string(),
                }),
                "request construction failed",
            ),
            (
                ToolCallError::Execution(ToolCallExecutionError::ResponseParsingError {
                    reason: "unexpected customer-marker-42".to_string(),
                    raw_response: Some("customer-marker-42".to_string()),
                }),
                "response parsing failed",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(tool_call_failure(&error), expected);
        }
    }

    /// The error a failed tool call returns is logged, shown on the dashboard and sent to
    /// the MCP client, so on every policy path it names the failure kind without the
    /// request URL or the argument values it carried.
    #[tokio::test]
    async fn policy_tool_call_errors_name_the_kind_without_url_or_arguments() {
        use serde_json::json;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let proxy = McpProxy::new(
            "Closed backend".into(),
            String::new(),
            base_url,
            json!({
                "openapi": "3.0.0", "info": {"title": "Closed", "version": "1.0"},
                "paths": {"/items": {"get": {
                    "operationId": "listItems",
                    "parameters": [{"name": "key", "in": "query", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}}
                }}}
            })
            .to_string(),
            "/mcp".into(),
            "/items".into(),
        );
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "listItems", "arguments": {"key": "argument-marker-42"}}
        });
        let policy_manager = Arc::new(crate::policies::SurfacePolicyManager::new());

        for (path, networking) in [
            ("no retry", json!(null)),
            ("retry", json!({"retry": {"max_attempts": 1, "initial_backoff_ms": 1, "max_backoff_ms": 1}})),
            ("circuit breaker", json!({"circuit_breaker": {"failure_threshold": 5}})),
        ] {
            let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
                "surface_id": format!("tool-errors-{}", path.replace(' ', "-")), "name": "Tool errors",
                "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
                "target": {"endpoint": "http://127.0.0.1:9", "networking": networking}
            }))
            .unwrap();
            policy_manager
                .update_channel_policy(&surface)
                .await
                .unwrap();
            assert_eq!(
                policy_manager
                    .get_circuit_breaker(&surface.surface_id)
                    .await
                    .is_some(),
                path == "circuit breaker",
                "{path}"
            );

            let error = handle_mcp_request_with_policies(
                &proxy,
                request.clone(),
                &surface,
                Some(&policy_manager),
                "tool-errors",
                None,
                None,
            )
            .await
            .expect_err("a closed backend fails the tool call");

            assert_eq!(
                error,
                super::McpProxyCallError::Failed("Tool execution failed: network error (Connect)".to_string()),
                "{path}"
            );
        }
    }

    type ReceivedRequests = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

    /// An MCP proxy with one `getItem` tool at `/items/{id}`, whose backend records the path and
    /// `x-api-key` header of every request it receives.
    async fn recording_items_proxy(base_path: &str) -> (McpProxy, ReceivedRequests) {
        use serde_json::json;

        let received = ReceivedRequests::default();
        let log = received.clone();
        let backend = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let log = log.clone();
            async move {
                let key = request
                    .headers()
                    .get("x-api-key")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                log.lock().unwrap().push((
                    request
                        .uri()
                        .path()
                        .to_string(),
                    key,
                ));
                axum::Json(json!({"ok": true}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base_url = format!("http://{}{base_path}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, backend).await });
        let proxy = McpProxy::new(
            "Base path".into(),
            String::new(),
            base_url,
            json!({
                "openapi": "3.0.0", "info": {"title": "Items", "version": "1.0"},
                "paths": {"/items/{id}": {"get": {
                    "operationId": "getItem",
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "OK"}}
                }}}
            })
            .to_string(),
            "/mcp".into(),
            "/items".into(),
        );
        (proxy, received)
    }

    async fn call_get_item(
        proxy: &McpProxy,
        id: &str,
        credential: bool,
    ) -> Result<serde_json::Value, super::McpProxyCallError> {
        use serde_json::json;

        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "base-path", "name": "Base path",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "proxy://base-path"}
        }))
        .unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "getItem", "arguments": {"id": id}}
        });
        let credential = credential.then(|| ("X-Api-Key".to_string(), "gateway-value".to_string()));
        handle_mcp_request_with_policies(proxy, request, &surface, None, "base-path", credential, None).await
    }

    /// The mirrored copy of a tool call carries none of the `_meta` fields delegated
    /// credentials go into, even when the caller set them; other `_meta` stays.
    #[tokio::test]
    async fn a_mirrored_tool_call_carries_no_delegated_credential_meta_field() {
        use serde_json::json;

        let (proxy, _) = recording_items_proxy("/base").await;
        let mirrored = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let log = mirrored.clone();
        let mirror = axum::Router::new().fallback(move |body: axum::body::Bytes| {
            let log = log.clone();
            async move {
                log.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&body).unwrap());
                StatusCode::OK
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let mirror_url = format!("http://{}/mirror", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, mirror).await });
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "mirrored", "name": "Mirrored",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "proxy://mirrored", "networking": {"mirror": {
                "endpoint": mirror_url, "percentage": 100, "wait_for_response": true}}},
            "outbound_credentials": [{"credential_provider_id": "calendar",
                "inject_as": {"type": "meta", "field": "calendar"}}]
        }))
        .unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "getItem", "arguments": {"id": "1"},
                "_meta": {"calendar": "caller-set-token", "trace": "kept"}}
        });
        handle_mcp_request_with_policies(&proxy, request, &surface, None, "mirrored", None, None)
            .await
            .unwrap();
        let mirrored = mirrored
            .lock()
            .unwrap()
            .clone();
        assert_eq!(mirrored.len(), 1);
        assert_eq!(mirrored[0]["params"]["_meta"], json!({"trace": "kept"}), "{}", mirrored[0]);
        assert_eq!(mirrored[0]["params"]["arguments"], json!({"id": "1"}));
    }

    /// A proxy's spec is parsed once and the parsed catalog served to every manager while the
    /// proxy's id, base URL and spec stay the same; a change to any of them parses it again.
    #[tokio::test]
    async fn a_proxy_catalog_is_parsed_once_until_its_inputs_change() {
        use serde_json::json;
        let spec = json!({"openapi": "3.0.0", "info": {"title": "Cached", "version": "1.0"}, "paths": {
            "/items/{id}": {"get": {"operationId": "getItem",
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "OK"}}}}
        }});
        let proxy = McpProxy::new(
            "Cached".into(),
            String::new(),
            "https://cached.example/base".into(),
            spec.to_string(),
            "/mcp".into(),
            "/cached".into(),
        );
        let catalog = |proxy: McpProxy| async move {
            let manager = super::McpServerManager::new();
            manager
                .create_server(&proxy)
                .await
                .unwrap();
            manager
                .get_catalogs(&proxy.id)
                .await
                .unwrap()
                .modern
        };
        let first = catalog(proxy.clone()).await;
        assert!(Arc::ptr_eq(&first, &catalog(proxy.clone()).await), "parsed again for the same proxy");

        let mut moved = proxy.clone();
        moved.base_url = "https://cached.example/other".into();
        let moved_catalog = catalog(moved).await;
        assert!(!Arc::ptr_eq(&first, &moved_catalog), "a new base URL is parsed again");
        assert_eq!(
            moved_catalog
                .read()
                .await
                .base_url
                .as_str(),
            "https://cached.example/other"
        );

        let mut edited = proxy.clone();
        let mut edited_spec = spec.clone();
        edited_spec["info"]["title"] = json!("Edited");
        edited.openapi_spec = edited_spec.to_string();
        assert!(!Arc::ptr_eq(&first, &catalog(edited).await), "a new spec is parsed again");
    }

    #[test]
    fn the_legacy_base_directory_ends_the_base_path_with_a_slash_as_rmcp_openapi_does() {
        let directory = |base: &str| {
            super::legacy_base_directory(&url::Url::parse(base).unwrap())
                .unwrap()
                .to_string()
        };
        assert_eq!(directory("https://h/api/v4"), "https://h/api/v4/");
        assert_eq!(directory("https://h/api/v4/"), "https://h/api/v4/");
        assert_eq!(directory("https://h/api/v4?key=1#top"), "https://h/api/v4/");
        assert_eq!(directory("https://h"), "https://h/");
    }

    /// A tool call that carries the Target credential reaches only paths under the MCP
    /// proxy's base URL; a path parameter that climbs out is refused before any request.
    #[tokio::test]
    async fn a_credentialed_tool_call_stays_under_the_proxy_base_path() {
        let (proxy, received) = recording_items_proxy("/base/").await;

        for escaping in ["../../admin", "%2e%2e/%2E%2E/admin", "x/../../../admin"] {
            assert_eq!(
                call_get_item(&proxy, escaping, true)
                    .await
                    .expect_err("an escaping path is refused"),
                super::McpProxyCallError::OutsideTargetBase,
                "{escaping}"
            );
        }
        for braced in ["{id}", "{abc}", "a{b"] {
            assert!(
                matches!(call_get_item(&proxy, braced, true).await, Err(super::McpProxyCallError::Failed(_))),
                "a braced value under the base fails as invalid arguments: {braced}"
            );
        }
        assert!(
            received
                .lock()
                .unwrap()
                .is_empty()
        );

        call_get_item(&proxy, "1", true)
            .await
            .expect("a path under the base is forwarded");
        call_get_item(&proxy, "../../open", false)
            .await
            .expect("without a credential the call is not checked");
        assert_eq!(
            *received.lock().unwrap(),
            vec![("/base/items/1".to_string(), Some("gateway-value".to_string())), ("/open".to_string(), None)]
        );
    }

    /// A tool call that carries the Target credential is vetted and pinned at call time: a
    /// backend host that resolves to a refused address, as a rebinding host would, gets no
    /// request and no credential. Without the credential the call still reaches it.
    #[tokio::test]
    async fn a_credentialed_tool_call_is_refused_when_its_backend_resolves_to_a_refused_address() {
        let (mut proxy, received) = recording_items_proxy("/base/").await;
        proxy.base_url = proxy
            .base_url
            .replacen("127.0.0.1", "localhost", 1);

        assert_eq!(
            call_get_item(&proxy, "1", true)
                .await
                .expect_err("a backend resolving to loopback is refused"),
            super::McpProxyCallError::Failed("Tool execution failed: REST tool target is not permitted".to_string())
        );
        assert!(
            received
                .lock()
                .unwrap()
                .is_empty()
        );

        call_get_item(&proxy, "1", false)
            .await
            .expect("an uncredentialed call is forwarded");
        assert_eq!(*received.lock().unwrap(), vec![("/base/items/1".to_string(), None)]);
    }

    /// A path parameter value counts as leaving the base when it names another path parameter's
    /// placeholder, which the substitution could expand, or when the substituted path climbs out.
    #[test]
    fn a_path_value_naming_another_path_parameter_counts_as_leaving_the_base() {
        use serde_json::json;

        let path_parameter = |name: &str| {
            (
                name.to_string(),
                rmcp_openapi::tool::ParameterMapping {
                    sanitized_name: name.to_string(),
                    original_name: name.to_string(),
                    location: "path".to_string(),
                    explode: false,
                },
            )
        };
        let tool = rmcp_openapi::ToolMetadata {
            name: "getPair".to_string(),
            title: None,
            description: None,
            parameters: json!({
                "type": "object",
                "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
                "required": ["a", "b"]
            }),
            output_schema: None,
            method: "get".to_string(),
            path: "/pairs/{a}/{b}".to_string(),
            security: None,
            parameter_mappings: [path_parameter("a"), path_parameter("b")]
                .into_iter()
                .collect(),
        };
        let base = url::Url::parse("https://backend.example/base/").unwrap();
        let leaves = |a: &str, b: &str| super::tool_call_leaves_base(&base, &tool, &json!({"a": a, "b": b}));

        assert!(leaves("{b}", "x"));
        assert!(leaves("../..", "x"));
        assert!(!leaves("{a}", "x"));
        assert!(!leaves("{c}", "x"));
        assert!(!leaves("1", "2"));
    }

    /// A base URL whose path has no trailing slash keeps its last segment, with or without the
    /// Target credential, and the base path the credential is held to includes that segment.
    #[tokio::test]
    async fn a_credentialed_tool_call_keeps_the_last_segment_of_a_base_url_without_a_trailing_slash() {
        let (proxy, received) = recording_items_proxy("/api/v4").await;

        for escaping in ["../../pets/1", "../../../api/pets/1"] {
            assert_eq!(
                call_get_item(&proxy, escaping, true)
                    .await
                    .expect_err("a path that leaves /api/v4/ is refused"),
                super::McpProxyCallError::OutsideTargetBase,
                "{escaping}"
            );
        }
        assert!(
            received
                .lock()
                .unwrap()
                .is_empty()
        );

        call_get_item(&proxy, "1", true)
            .await
            .expect("a credentialed call is forwarded");
        call_get_item(&proxy, "1", false)
            .await
            .expect("an uncredentialed call is forwarded");
        assert_eq!(
            *received.lock().unwrap(),
            vec![
                ("/api/v4/items/1".to_string(), Some("gateway-value".to_string())),
                ("/api/v4/items/1".to_string(), None)
            ]
        );
    }

    /// A tool call that carries the Target credential never follows a redirect, so the
    /// credential cannot reach the redirect target; one without a credential still
    /// follows it through the OpenAPI client.
    #[tokio::test]
    async fn a_credentialed_tool_call_never_follows_a_redirect() {
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let followed = Arc::new(AtomicUsize::new(0));
        let counter = followed.clone();
        let elsewhere = axum::Router::new().fallback(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { axum::Json(json!({"followed": true})) }
        });
        let elsewhere_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let location = format!(
            "http://localhost:{}/stolen",
            elsewhere_listener
                .local_addr()
                .unwrap()
                .port()
        );
        tokio::spawn(async move { axum::serve(elsewhere_listener, elsewhere).await });
        let redirecting = axum::Router::new().fallback(move || {
            let location = location.clone();
            async move { (StatusCode::FOUND, [(axum::http::header::LOCATION, location)]) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base_url = format!("http://{}/base/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, redirecting).await });
        let proxy = McpProxy::new(
            "Redirect".into(),
            String::new(),
            base_url,
            json!({
                "openapi": "3.0.0", "info": {"title": "Items", "version": "1.0"},
                "paths": {"/items": {"get": {
                    "operationId": "listItems",
                    "responses": {"200": {"description": "OK"}}
                }}}
            })
            .to_string(),
            "/mcp".into(),
            "/items".into(),
        );
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "redirect", "name": "Redirect",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": "mcp"},
            "target": {"endpoint": "proxy://redirect"}
        }))
        .unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "listItems", "arguments": {}}
        });

        let refused = handle_mcp_request_with_policies(
            &proxy,
            request.clone(),
            &surface,
            None,
            "redirect",
            Some(("X-Api-Key".to_string(), "gateway-value".to_string())),
            None,
        )
        .await
        .expect_err("a credentialed redirect is not followed");
        assert_eq!(
            refused,
            super::McpProxyCallError::Failed(
                "Tool execution failed: REST tool redirects are not permitted".to_string()
            )
        );
        assert_eq!(followed.load(Ordering::SeqCst), 0);

        handle_mcp_request_with_policies(&proxy, request, &surface, None, "redirect", None, None)
            .await
            .expect("without a credential the redirect is followed");
        assert_eq!(followed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owned_modern_flattening_preserves_mirrors_and_rejects_ambiguous_schemas() {
        use serde_json::json;

        let schema = json!({"type": "object", "properties": {
            "query": {"type": "string"},
            "request_body": {"type": "object", "properties": {
                "region": {"type": "string", "x-mcp-header": "Region"},
                "payload": {"anyOf": [{"type": "string"}, {"type": "integer"}], "com.example/annotation": [true, null]}
            }, "required": ["region"]}
        }, "required": ["request_body"]});
        assert_eq!(super::modern_input_schema(&schema, false).unwrap(), schema);
        let flattened = super::modern_input_schema(&schema, true).unwrap();
        assert_eq!(flattened["properties"]["region"], schema["properties"]["request_body"]["properties"]["region"]);
        assert_eq!(flattened["properties"]["payload"], schema["properties"]["request_body"]["properties"]["payload"]);
        assert_eq!(flattened["required"], json!(["region"]));
        let bindings = crate::mcp::tool_headers::ToolHeaderBindings::compile(&flattened).unwrap();
        let arguments = json!({"query": "search", "region": "east"});
        assert!(
            bindings
                .validate(
                    &arguments,
                    &bindings
                        .encode(&arguments)
                        .unwrap(),
                    None
                )
                .is_ok()
        );
        for field in ["query", "timeout_seconds", "request_body"] {
            let mut collision = schema.clone();
            collision["properties"]["request_body"]["properties"][field] = json!({"type": "string"});
            assert!(super::modern_input_schema(&collision, true).is_err(), "{field}");
        }
        for extra_properties in [true, false] {
            let mut configured = schema.clone();
            configured["properties"]["request_body"]["additionalProperties"] = json!(extra_properties);
            assert_eq!(
                super::modern_input_schema(&configured, true).unwrap()["additionalProperties"],
                json!(extra_properties)
            );
        }
        for (field, value) in [
            ("minProperties", json!(1)),
            ("$defs", json!({"local": {"type": "string"}})),
            ("allOf", json!([{"required": ["region"]}])),
        ] {
            let mut constrained = schema.clone();
            constrained["properties"]["request_body"][field] = value;
            assert!(super::modern_input_schema(&constrained, true).is_err(), "{field}");
            assert_eq!(super::modern_input_schema(&constrained, false).unwrap(), constrained);
        }
        let mut optional = schema;
        optional
            .as_object_mut()
            .unwrap()
            .remove("required");
        assert!(super::modern_input_schema(&optional, true).is_err());
    }

    fn owned_modern_request(method: &str) -> crate::mcp::request_validation::ValidatedModernMessage {
        let body = serde_json::json!({"jsonrpc": "2.0", "id": "owned", "method": method, "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}});
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "mcp-protocol-version",
            crate::mcp::MCP_MODERN_VERSION
                .parse()
                .unwrap(),
        );
        headers.insert("mcp-method", method.parse().unwrap());
        let classification = crate::mcp::request_validation::validate_mcp_post(
            &headers,
            &serde_json::to_vec(&body).unwrap(),
            crate::mcp::request_validation::LegacySessionEvidence::Absent,
            crate::mcp::request_validation::MODERN_ONLY_POLICY,
        )
        .unwrap();
        let crate::mcp::request_validation::McpRequestClassification::Modern(request) = classification else {
            panic!("modern fixture expected")
        };
        *request
    }

    #[tokio::test]
    async fn owned_modern_rest_calls_never_follow_redirects() {
        use serde_json::json;

        let destination = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let destination_url = destination.url();
        let redirect = axum::Router::new().fallback(axum::routing::get(move || {
            let location = destination_url.clone();
            async move { (StatusCode::FOUND, [("location", location)]) }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            axum::serve(listener, redirect)
                .await
                .unwrap();
        });
        let proxy = McpProxy::new("Redirecting tool".into(), String::new(), base_url, json!({
            "openapi": "3.0.0", "info": {"title": "Redirect", "version": "1.0"},
            "paths": {"/redirect": {"get": {"operationId": "redirect", "responses": {"200": {"description": "OK"}}}}}
        }).to_string(), "/mcp".into(), "/redirect".into());
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let name = manager
            .get_server(&proxy.id)
            .await
            .unwrap()
            .read()
            .await
            .get_tool_names()
            .pop()
            .unwrap();
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".into();
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(name);
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({});
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let result = super::process_modern_mcp_request(&proxy, &manager, &request, versions).await;
        assert_eq!(
            destination
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        let error = result.expect_err("modern REST redirects must fail before a second request");
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        assert_eq!(error.code, crate::mcp::error_codes::INTERNAL_ERROR);
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn owned_modern_multipart_catalog_and_execution_use_the_same_media_type() {
        use serde_json::json;
        use std::collections::HashMap;

        let (observed, mut received) = tokio::sync::mpsc::channel(1);
        let target =
            axum::Router::new().fallback(axum::routing::post(move |mut multipart: axum::extract::Multipart| {
                let observed = observed.clone();
                async move {
                    let mut fields = HashMap::new();
                    while let Some(field) = multipart
                        .next_field()
                        .await
                        .unwrap()
                    {
                        let name = field
                            .name()
                            .unwrap()
                            .to_string();
                        if name == "document" {
                            assert_eq!(field.file_name(), Some("document.txt"));
                            assert_eq!(field.content_type(), Some("text/plain"));
                        }
                        fields.insert(name, field.text().await.unwrap());
                    }
                    observed
                        .send(fields)
                        .await
                        .unwrap();
                    axum::Json(json!({"uploaded": true}))
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            axum::serve(listener, target)
                .await
                .unwrap();
        });
        let proxy = McpProxy::new(
            "Upload".into(),
            String::new(),
            base_url,
            json!({
                "openapi": "3.0.0", "info": {"title": "Upload", "version": "1.0"},
                "paths": {"/upload": {"post": {"operationId": "upload", "requestBody": {"required": true, "content": {
                    "multipart/form-data": {"schema": {"type": "object", "properties": {
                        "document": {"type": "string", "format": "binary"}, "message": {"type": "string"}
                    }, "required": ["document", "message"]}}
                }}, "responses": {"200": {"description": "OK"}}}}}
            })
            .to_string(),
            "/mcp".into(),
            "/upload".into(),
        );
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        let tool = &catalog["result"]["tools"][0];
        assert_eq!(tool["inputSchema"]["properties"]["request_body"]["properties"]["document"]["type"], "object");
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".into();
        request
            .params
            .as_mut()
            .unwrap()["name"] = tool["name"].clone();
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"request_body": {
            "message": "hello", "document": {"filename": "document.txt", "content": "data:text/plain;base64,ZmlsZSBjb250ZW50cw=="}
        }});
        let response = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(response["result"]["isError"], false);
        let fields = tokio::time::timeout(std::time::Duration::from_secs(2), received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fields
                .get("document")
                .map(String::as_str),
            Some("file contents")
        );
        assert_eq!(
            fields
                .get("message")
                .map(String::as_str),
            Some("hello")
        );
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn owned_modern_calls_enforce_advertised_conditional_schema_constraints() {
        use serde_json::json;

        let target = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let input_schema = json!({
            "type": "object", "properties": {"mode": {"type": "string"}, "proof": {"type": "string"}},
            "required": ["mode"], "additionalProperties": false,
            "if": {"properties": {"mode": {"const": "strict"}}},
            "then": {"required": ["proof"]}
        });
        let proxy = McpProxy::new(
            "Conditional tool".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.1.0", "info": {"title": "Conditions", "version": "1.0"}, "paths": {
                    "/check": {"post": {"operationId": "check", "requestBody": {"required": true,
                        "content": {"application/json": {"schema": input_schema}}
                    }, "responses": {"200": {"description": "OK"}}}}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/conditional".into(),
        );
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        let tool = &catalog["result"]["tools"][0];
        assert_eq!(tool["inputSchema"]["properties"]["request_body"], input_schema);
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".into();
        request
            .params
            .as_mut()
            .unwrap()["name"] = tool["name"].clone();
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"request_body": {"mode": "strict"}});
        let error = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .expect_err("advertised conditional constraints must apply before dispatch");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.code, crate::mcp::error_codes::INVALID_PARAMS);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        request
            .params
            .as_mut()
            .unwrap()["arguments"]["request_body"]["proof"] = json!("provided");
        let response = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn owned_modern_component_schema_references_remain_enforceable() {
        use serde_json::json;

        let target = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let filter_schema = json!({
            "type": "object", "properties": {"pair": {"$ref": "#/components/schemas/Pair"}},
            "required": ["pair"], "additionalProperties": false
        });
        let pair_schema =
            json!({"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}], "items": false});
        let proxy = McpProxy::new(
            "Referenced tool".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.1.0", "info": {"title": "References", "version": "1.0"},
                "components": {"schemas": {"Filter": filter_schema, "Pair": pair_schema}},
                "paths": {"/filter": {"post": {"operationId": "filter", "requestBody": {"required": true,
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Filter"}}}
                }, "responses": {"200": {"description": "OK"}}}}}
            })
            .to_string(),
            "/mcp".into(),
            "/referenced".into(),
        );
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        let tools = catalog["result"]["tools"]
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 1, "locally referenced schemas must not disappear from the catalog");
        let schema = &tools[0]["inputSchema"];
        assert_eq!(schema["properties"]["request_body"]["$ref"], "#/components/schemas/Filter");
        assert_eq!(schema["components"]["schemas"]["Filter"], filter_schema);
        assert_eq!(schema["components"]["schemas"]["Pair"], pair_schema);
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".into();
        request
            .params
            .as_mut()
            .unwrap()["name"] = tools[0]["name"].clone();
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"request_body": {"pair": ["value", "wrong"]}});
        let error = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::INVALID_PARAMS);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        request
            .params
            .as_mut()
            .unwrap()["arguments"]["request_body"]["pair"] = json!(["value", 2]);
        let response = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap();
        assert_eq!(response["result"]["isError"], false);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn owned_modern_schema_resources_keep_local_defs_and_reference_scope() {
        use serde_json::json;

        let target = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let input_schema = json!({
            "$id": "https://schemas.example/filter", "type": "object",
            "$defs": {"Proof": {"type": "string", "minLength": 5}},
            "properties": {"proof": {"$ref": "#/$defs/Proof"}}, "required": ["proof"]
        });
        let proxy = McpProxy::new(
            "Schema resource".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.1.0", "info": {"title": "Resources", "version": "1.0"},
                "paths": {"/filter": {"post": {"operationId": "filter", "requestBody": {"required": true,
                    "content": {"application/json": {"schema": input_schema}}
                }, "responses": {"200": {"description": "OK"}}}}}
            })
            .to_string(),
            "/mcp".into(),
            "/resource".into(),
        );
        let manager = super::McpServerManager::new();
        let warning = manager
            .create_server(&proxy)
            .await
            .unwrap()
            .expect("legacy catalog warning");
        assert!(warning.contains(crate::mcp::MCP_LEGACY_VERSION), "{warning}");
        assert!(
            manager
                .get_server(&proxy.id)
                .await
                .is_none()
        );
        let versions = crate::mcp::request_validation::MODERN_CAPABLE_POLICY;
        let discovery =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("server/discover"), versions)
                .await
                .unwrap();
        assert_eq!(discovery["result"]["supportedVersions"], json!([crate::mcp::MCP_MODERN_VERSION]));
        let before = manager
            .get_catalogs(&proxy.id)
            .await
            .unwrap();
        let mut invalid = proxy.clone();
        invalid.openapi_spec = "not an OpenAPI document".into();
        assert!(
            manager
                .reload_server(&invalid)
                .await
                .is_err()
        );
        let retained = manager
            .get_catalogs(&proxy.id)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&before.modern, &retained.modern));
        assert!(retained.legacy.is_none());
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        let tools = catalog["result"]["tools"]
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["inputSchema"]["properties"]["request_body"], input_schema);
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".into();
        request
            .params
            .as_mut()
            .unwrap()["name"] = tools[0]["name"].clone();
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"request_body": {"proof": "bad"}});
        let error = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::INVALID_PARAMS);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        request
            .params
            .as_mut()
            .unwrap()["arguments"]["request_body"]["proof"] = json!("valid-proof");
        let response = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
            .await
            .unwrap();
        assert_eq!(response["result"]["isError"], false);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        manager
            .remove_server(&proxy.id)
            .await;
        assert!(
            manager
                .get_catalogs(&proxy.id)
                .await
                .is_none()
        );
        assert!(
            manager
                .get_server(&proxy.id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn owned_modern_output_schema_preserves_constraints_and_rejects_invalid_results() {
        use serde_json::json;

        let output_schema = json!({"type": "object", "properties": {
            "pair": {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}], "items": false}
        }, "required": ["pair"], "additionalProperties": false, "x-example-display": {"compact": true}});
        for valid in [true, false] {
            let body = if valid {
                json!({"pair": ["value", 2]})
            } else {
                json!({"pair": ["value", "wrong"]})
            };
            let target = crate::component_tests::helpers::MockServer::start_with_response(body.to_string()).await;
            let proxy = McpProxy::new(
                "Output constraints".into(),
                String::new(),
                target.url(),
                json!({
                    "openapi": "3.1.0", "info": {"title": "Output", "version": "1.0"}, "paths": {
                        "/result": {"get": {"operationId": "result", "responses": {"200": {
                            "description": "OK", "content": {"application/json": {"schema": output_schema}}
                        }}}}
                    }
                })
                .to_string(),
                "/mcp".into(),
                "/output".into(),
            );
            let manager = super::McpServerManager::new();
            manager
                .create_server(&proxy)
                .await
                .unwrap();
            let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
            let catalog =
                super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                    .await
                    .unwrap();
            let tool = &catalog["result"]["tools"][0];
            assert_eq!(tool["outputSchema"]["properties"]["body"]["oneOf"][0], output_schema);
            let mut request = owned_modern_request("tools/list");
            request.method = "tools/call".into();
            request
                .params
                .as_mut()
                .unwrap()["name"] = tool["name"].clone();
            request
                .params
                .as_mut()
                .unwrap()["arguments"] = json!({});
            let result = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
                .await
                .unwrap();
            assert_eq!(result["result"]["resultType"], "complete");
            assert_eq!(result["result"]["isError"], !valid);
            if valid {
                assert_eq!(result["result"]["structuredContent"]["body"], body);
            } else {
                assert!(
                    result["result"]
                        .get("structuredContent")
                        .is_none()
                );
            }
            assert_eq!(
                target
                    .request_count
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
        }
    }

    #[tokio::test]
    async fn owned_modern_dispatch_validates_recognized_mirrors_before_calling_the_target() {
        use serde_json::json;

        let target = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let proxy = McpProxy::new("Mirrored tools".into(), String::new(), target.url(), json!({
            "openapi": "3.0.0", "info": {"title": "Mirrors", "version": "1.0"}, "paths": {
                "/echo": {"get": {"operationId": "echo", "parameters": [{"name": "query", "in": "query", "schema": {"type": "string", "x-mcp-header": "Query"}}], "responses": {"200": {"description": "OK"}}}},
                "/broken": {"get": {"operationId": "broken", "parameters": [{"name": "bad", "in": "header", "schema": {"type": "number", "x-mcp-header": "Invalid"}}], "responses": {"200": {"description": "OK"}}}}
            }
        }).to_string(), "/mcp".into(), "/owned".into());
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let cached = manager
            .get_server(&proxy.id)
            .await
            .unwrap();
        let server = cached.read().await;
        let mut valid_name = String::new();
        let mut invalid_name = String::new();
        for name in server.get_tool_names() {
            let tool = server
                .get_tool(&name)
                .unwrap();
            if tool.metadata.path == "/echo" {
                valid_name = name;
            } else {
                invalid_name = name;
            }
        }
        drop(server);
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        assert_eq!(
            catalog["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(catalog["result"]["tools"][0]["name"], valid_name);
        assert_eq!(catalog["result"]["tools"][0]["inputSchema"]["properties"]["query"]["x-mcp-header"], "Query");
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".to_string();
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(valid_name);
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"query": " padded "});
        for value in [None, Some("wrong"), Some("=?base64?=")] {
            let mut headers = axum::http::HeaderMap::new();
            if let Some(value) = value {
                headers.insert("mcp-param-query", value.parse().unwrap());
            }
            let error = super::process_modern_mcp_request_with_headers(
                &proxy, &manager, &request, versions, &headers, None, None, None,
            )
            .await
            .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.code, crate::mcp::error_codes::HEADER_MISMATCH);
            assert_eq!(error.id, Some(json!("owned")));
        }
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(invalid_name);
        let error = super::process_modern_mcp_request_with_headers(
            &proxy,
            &manager,
            &request,
            versions,
            &axum::http::HeaderMap::new(),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::INVALID_PARAMS);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(valid_name);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "mcp-param-query",
            crate::mcp::request_validation::encode_mirrored_value(" padded ")
                .parse()
                .unwrap(),
        );
        headers.insert("mcp-param-unknown", "=?base64?=".parse().unwrap());
        headers.insert(
            "authorization",
            "Bearer caller-only"
                .parse()
                .unwrap(),
        );
        let response = super::owned_modern_http_response(&proxy, &manager, &request, versions, &headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(
            !target
                .last_request_rx
                .borrow()
                .as_ref()
                .unwrap()
                .headers
                .contains_key("authorization")
        );
    }

    #[tokio::test]
    async fn owned_modern_flattened_post_validates_public_mirrors_and_preserves_rest_body() {
        use serde_json::json;

        let target = crate::component_tests::helpers::MockServer::start_with_response("{}").await;
        let mut proxy = McpProxy::new(
            "Flattened calls".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.0.0", "info": {"title": "Flattened calls", "version": "1.0"}, "paths": {
                    "/echo": {"post": {"operationId": "echo", "requestBody": {"required": true, "content": {
                        "application/json": {"schema": {"type": "object", "properties": {
                            "message": {"type": "string", "x-mcp-header": "Message"}
                        }, "required": ["message"]}}
                    }}, "responses": {"200": {"description": "OK"}}}}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/flattened".into(),
        );
        proxy.flatten_post_params = true;
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let catalog =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
                .await
                .unwrap();
        let tools = catalog["result"]["tools"]
            .as_array()
            .unwrap();
        let cached = manager
            .get_server(&proxy.id)
            .await
            .unwrap();
        let generated = {
            let cached = cached.read().await;
            let name = cached
                .get_tool_names()
                .pop()
                .unwrap();
            cached
                .get_tool_metadata(&name)
                .unwrap()
                .parameters
                .clone()
        };
        assert_eq!(
            tools.len(),
            1,
            "generated schema: {generated}; transformation: {:?}",
            super::modern_input_schema(&generated, true)
        );
        let schema = &tools[0]["inputSchema"];
        assert_eq!(schema["properties"]["message"]["x-mcp-header"], "Message");
        assert!(
            schema["properties"]
                .get("request_body")
                .is_none()
        );
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".to_string();
        request
            .params
            .as_mut()
            .unwrap()["name"] = tools[0]["name"].clone();
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"message": " padded "});
        let mut headers = axum::http::HeaderMap::new();
        let error = super::process_modern_mcp_request_with_headers(
            &proxy, &manager, &request, versions, &headers, None, None, None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::HEADER_MISMATCH);
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        headers.insert(
            "mcp-param-message",
            crate::mcp::request_validation::encode_mirrored_value(" padded ")
                .parse()
                .unwrap(),
        );
        let response = super::process_modern_mcp_request_with_headers(
            &proxy, &manager, &request, versions, &headers, None, None, None,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        let received = target
            .last_request_rx
            .borrow()
            .clone()
            .unwrap();
        assert_eq!(received.method, "POST");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&received.body).unwrap(), json!({"message": " padded "}));
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn the_rest_backend_never_receives_the_callers_cookies() {
        let mut caller = axum::http::HeaderMap::new();
        caller.insert("cookie", axum::http::HeaderValue::from_static("__Host-session_token=dashboard; lb=sticky"));
        caller.insert("x-api-key", axum::http::HeaderValue::from_static("backend-key"));
        caller.insert("authorization", axum::http::HeaderValue::from_static("Bearer backend-token"));

        let forwarded = super::extract_forwardable_headers(&caller);

        assert!(!forwarded.contains_key("cookie"));
        assert_eq!(forwarded["x-api-key"], "backend-key");
        assert_eq!(forwarded["authorization"], "Bearer backend-token");
    }

    #[test]
    fn the_rest_backend_never_receives_a_caller_key_the_caller_sent() {
        let mut caller = axum::http::HeaderMap::new();
        caller.insert("x-caller-key", axum::http::HeaderValue::from_static("forged"));
        caller.insert("x_caller_key", axum::http::HeaderValue::from_static("forged"));
        caller.insert("x-caller-key-memory", axum::http::HeaderValue::from_static("forged"));
        caller.insert("x-api-key", axum::http::HeaderValue::from_static("backend-key"));

        let forwarded = super::extract_forwardable_headers(&caller);

        assert!(!forwarded.contains_key("x-caller-key"));
        assert!(!forwarded.contains_key("x_caller_key"));
        assert!(!forwarded.contains_key("x-caller-key-memory"));
        assert_eq!(forwarded["x-api-key"], "backend-key");
    }

    /// A legacy tool call without a Target credential is sent by `rmcp_openapi`, which sets
    /// each header parameter from the arguments as given; a caller key header argument is
    /// refused before anything is sent, as on the credentialed branch.
    #[tokio::test]
    async fn a_legacy_tool_call_never_sends_a_caller_key_header_argument() {
        let mut proxy = owned("vault", None);
        proxy.base_url = "http://127.0.0.1:9/".to_string();
        proxy.openapi_spec = serde_json::json!({
            "openapi": "3.0.0", "info": {"title": "Vault", "version": "1"},
            "paths": {"/items": {"get": {"operationId": "list_items",
                "parameters": [
                    {"name": "X-Caller-Key", "in": "header", "schema": {"type": "string"}},
                    {"name": "x-trace", "in": "header", "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "Items"}}}}}
        })
        .to_string();
        let (server, _) = super::proxy_server(&proxy)
            .await
            .expect("the spec loads");
        let tool = server
            .get_tool("list_items")
            .expect("the tool exists");
        let argument_of = |header: &str| {
            tool.metadata
                .parameter_mappings
                .iter()
                .find(|(_, mapping)| mapping.original_name == header)
                .map(|(argument, _)| argument.clone())
                .expect("the header is a parameter")
        };
        let forged = serde_json::json!({ argument_of("X-Caller-Key"): "forged" });
        let traced = serde_json::json!({ argument_of("x-trace"): "kept" });

        assert!(super::sets_a_caller_key_header(tool, &forged));
        assert!(!super::sets_a_caller_key_header(tool, &traced));
        assert!(!super::sets_a_caller_key_header(tool, &serde_json::json!({})));
        let progress = super::TransitCallProgress::default();
        let refused = super::call_legacy_tool(
            tool,
            &forged,
            None,
            &crate::config::McpHttpConfig::default(),
            None,
            Some(&progress),
        )
        .await;
        let expected = super::super::modern_rest::RestError::Arguments.to_string();
        assert!(matches!(&refused, Err(error) if *error == expected), "{refused:?}");
        assert!(!progress.sent(), "a refused call is never taken as sent");
    }

    /// A legacy tool call without a Target credential is sent by
    /// `rmcp_openapi`, which prepares no answer contract, so the file
    /// declarations are read while the call is prepared: a tool the catalog
    /// leaves out is refused on that path too, before its backend is called.
    #[tokio::test]
    async fn a_legacy_tool_call_without_a_target_credential_is_refused_a_file_it_cannot_read() {
        use serde_json::json;

        let target =
            crate::component_tests::helpers::MockServer::start_with_response(json!({"data": "AAECAw"}).to_string())
                .await;
        let mut proxy = owned("attachments", None);
        proxy.base_url = target.url();
        proxy.openapi_spec = json!({
            "openapi": "3.0.0", "info": {"title": "Attachments", "version": "1"}, "paths": {
                "/broken": {"get": {"operationId": "broken_attachment", "responses": {"200": {
                    "description": "OK", "content": {
                        "application/json": {"schema": {"type": "object"}},
                        "application/vnd.example+json": {"x-gateway-file": {"pointer": "/data", "encoding": "hex"}}
                    }
                }}}},
                "/items": {"get": {"operationId": "list_items", "responses": {"200": {
                    "description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}
                }}}}
            }
        })
        .to_string();
        let call = |tool: &str| json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}});

        let Err(refused) = super::prepare_mcp_request(&proxy, call("broken_attachment"), None, "legacy-files").await
        else {
            panic!("a malformed file declaration refuses an uncredentialed legacy call");
        };

        assert!(
            matches!(&refused, super::McpProxyCallError::Failed(message) if message.contains("Tool execution failed")),
            "{refused:?}"
        );
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the backend is never called for a tool whose declared file the gateway cannot read"
        );
        assert!(
            super::prepare_mcp_request(&proxy, call("list_items"), None, "legacy-files")
                .await
                .is_ok(),
            "a tool whose answers declare no file still prepares without a Target credential"
        );
    }

    #[tokio::test]
    async fn a_non_ascii_target_credential_still_prepares_the_call() {
        use serde_json::json;

        let mut proxy = owned("credentialed", None);
        proxy.base_url = "https://backend.example".into();
        proxy.openapi_spec = json!({
            "openapi": "3.0.0", "info": {"title": "Items", "version": "1"}, "paths": {
                "/items": {"get": {"operationId": "list_items", "responses": {"200": {
                    "description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}
                }}}}
            }
        })
        .to_string();
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

        let prepared = super::prepare_mcp_request(
            &proxy,
            list.clone(),
            Some(("x-api-key".into(), "clé-secrète".into())),
            "credentialed",
        )
        .await;
        let refused =
            super::prepare_mcp_request(&proxy, list, Some(("x-api-key".into(), "line\nbreak".into())), "credentialed")
                .await;

        assert!(prepared.is_ok(), "a credential with non-ASCII characters is sent as its bytes");
        assert!(refused.is_err(), "a credential with a control character is still refused");
    }

    #[tokio::test]
    async fn owned_modern_dispatch_surface_uses_target_headers_and_surface_limits() {
        use serde_json::json;

        let target =
            crate::component_tests::helpers::MockServer::start_with_response(json!({"value": "kept"}).to_string())
                .await;
        let proxy = McpProxy::new(
            "Surface tool".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
                    "/echo": {"get": {"operationId": "echo", "responses": {"200": {"description": "OK"}}}}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/owned".into(),
        );
        let mut surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "surface-tools", "name": "Surface tools",
            "access_point": {"listen_address": "https://gateway.example", "route": "/tools", "protocol": "mcp"},
            "target": {"endpoint": format!("proxy://{}", proxy.id)}
        }))
        .unwrap();
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let name = manager
            .get_server(&proxy.id)
            .await
            .unwrap()
            .read()
            .await
            .get_tool_names()
            .pop()
            .unwrap();
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".to_string();
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(name);
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({});
        let client = reqwest::Client::new();
        let prepared = || {
            client
                .post(format!("proxy://{}", proxy.id))
                .header("authorization", "Bearer target-test-credential")
                .header("cookie", "__Host-session_token=dashboard-session")
                .header("mcp-session-id", "never-forward")
                .header("last-event-id", "never-forward")
                .header("mcp-param-unknown", "never-send-to-rest")
                .body("{}")
                .build()
                .unwrap()
        };
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let response =
            super::handle_modern_surface_request(&proxy, &surface, &request, prepared(), &client, versions, None, None)
                .await
                .unwrap();
        assert_eq!(response["id"], "owned");
        assert_eq!(response["result"]["resultType"], "complete");
        let received = target
            .last_request_rx
            .borrow()
            .clone()
            .unwrap();
        assert_eq!(
            received
                .headers
                .get("authorization")
                .map(String::as_str),
            Some("Bearer target-test-credential")
        );
        for name in ["cookie", "mcp-session-id", "last-event-id", "mcp-param-unknown"] {
            assert!(
                !received
                    .headers
                    .contains_key(name),
                "{name} does not reach the REST backend"
            );
        }
        surface.mcp_http = Some(serde_json::from_value(json!({"max_response_bytes": 1})).unwrap());
        let error =
            super::handle_modern_surface_request(&proxy, &surface, &request, prepared(), &client, versions, None, None)
                .await
                .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        assert_eq!(error.id, Some(json!("owned")));
    }

    #[tokio::test]
    async fn owned_modern_file_results_count_against_the_limit_once_encoded() {
        use axum::response::IntoResponse;
        use serde_json::json;

        let app = axum::Router::new().route(
            "/file/{size}",
            axum::routing::get(|axum::extract::Path(size): axum::extract::Path<usize>| async move {
                ([("content-type", "application/octet-stream")], vec![0xffu8; size]).into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        let proxy = McpProxy::new(
            "File tool".into(),
            String::new(),
            base,
            json!({
                "openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
                    "/file/{size}": {"get": {
                        "operationId": "file",
                        "parameters": [{"name": "size", "in": "path", "required": true, "schema": {"type": "integer"}}],
                        "responses": {"200": {"description": "OK"}}
                    }}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/file-tool".into(),
        );
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "surface-files", "name": "Surface files",
            "access_point": {"listen_address": "https://gateway.example", "route": "/files", "protocol": "mcp"},
            "target": {"endpoint": format!("proxy://{}", proxy.id)},
            "mcp_http": {"max_response_bytes": 4096}
        }))
        .unwrap();
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let call = |size: usize| {
            let mut request = owned_modern_request("tools/list");
            request.method = "tools/call".to_string();
            request.params = Some(json!({"name": "file", "arguments": {"size": size}}));
            let prepared = client
                .post(format!("proxy://{}", proxy.id))
                .body("{}")
                .build()
                .unwrap();
            let (proxy, surface, client) = (&proxy, &surface, &client);
            async move {
                super::handle_modern_surface_request(proxy, surface, &request, prepared, client, versions, None, None)
                    .await
            }
        };
        let fits = call(1500).await.unwrap();
        assert_eq!(fits["result"]["content"][0]["type"], "resource");
        let error = call(3073).await.unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        assert_eq!(error.message, "MCP tool result exceeds the configured limit");
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn owned_modern_file_answers_arrive_decoded_and_advertise_no_output_schema() {
        use axum::response::IntoResponse;
        use serde_json::json;

        let app = axum::Router::new()
            .route(
                "/attachments/{id}",
                axum::routing::get(|| async { axum::Json(json!({"size": 4, "data": "AAECAw"})) }),
            )
            .route(
                "/vendor/{id}",
                axum::routing::get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                    let content_type = if id == "json" {
                        "application/json"
                    } else {
                        "application/vnd.example+json"
                    };
                    ([("content-type", content_type)], json!({"size": 4, "data": "AAECAw"}).to_string()).into_response()
                }),
            )
            .route("/items", axum::routing::get(|| async { axum::Json(json!({"items": []})) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap();
        });
        let answer = |declared: serde_json::Value| {
            json!({"200": {"description": "OK", "content": {"application/json": {
                "schema": {"type": "object"}, "x-gateway-file": declared
            }}}})
        };
        let vendor_answer = |declared: serde_json::Value| {
            json!({"200": {"description": "OK", "content": {
                "application/json": {"schema": {"type": "object"}},
                "application/vnd.example+json": {"x-gateway-file": declared}
            }}})
        };
        let by_id = json!([{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]);
        let proxy = McpProxy::new(
            "File tools".into(),
            String::new(),
            base,
            json!({
                "openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
                    "/attachments/{id}": {"get": {
                        "operationId": "read_attachment",
                        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                        "responses": answer(json!({"pointer": "/data", "encoding": "base64url"}))
                    }},
                    "/broken/{id}": {"get": {
                        "operationId": "broken_attachment",
                        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                        "responses": answer(json!({"pointer": "/data", "encoding": "hex"}))
                    }},
                    "/vendor/{id}": {"get": {
                        "operationId": "read_vendor_attachment",
                        "parameters": by_id.clone(),
                        "responses": vendor_answer(json!({"pointer": "/data", "encoding": "base64url"}))
                    }},
                    "/broken-vendor/{id}": {"get": {
                        "operationId": "broken_vendor_attachment",
                        "parameters": by_id,
                        "responses": vendor_answer(json!({"pointer": "/data", "encoding": "hex"}))
                    }},
                    "/items": {"get": {
                        "operationId": "list_items",
                        "responses": {"200": {"description": "OK", "content": {"application/json": {
                            "schema": {"type": "object"}
                        }}}}
                    }}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/file-tools".into(),
        );
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "surface-file-tools", "name": "Surface file tools",
            "access_point": {"listen_address": "https://gateway.example", "route": "/file-tools", "protocol": "mcp"},
            "target": {"endpoint": format!("proxy://{}", proxy.id)}
        }))
        .unwrap();
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let send = |method: &str, params: Option<serde_json::Value>| {
            let mut request = owned_modern_request("tools/list");
            request.method = method.to_string();
            if params.is_some() {
                request.params = params;
            }
            let prepared = client
                .post(format!("proxy://{}", proxy.id))
                .body("{}")
                .build()
                .unwrap();
            let (proxy, surface, client) = (&proxy, &surface, &client);
            async move {
                super::handle_modern_surface_request(proxy, surface, &request, prepared, client, versions, None, None)
                    .await
            }
        };
        let listed = send("tools/list", None)
            .await
            .unwrap();
        let tools = listed["result"]["tools"]
            .as_array()
            .unwrap();
        let tool = |name: &str| {
            tools
                .iter()
                .find(|tool| tool["name"] == name)
        };
        assert!(tool("list_items").unwrap()["outputSchema"].is_object());
        assert!(
            tool("read_attachment")
                .unwrap()
                .get("outputSchema")
                .is_none(),
            "a tool answering a file advertises no output schema"
        );
        assert!(tool("broken_attachment").is_none(), "a malformed file declaration drops the tool: {tools:?}");
        assert!(
            tool("read_vendor_attachment")
                .unwrap()
                .get("outputSchema")
                .is_none(),
            "a tool whose second media type declares a file advertises no output schema"
        );
        assert!(
            tool("broken_vendor_attachment").is_none(),
            "a malformed declaration on a second media type drops the tool: {tools:?}"
        );
        let read = send("tools/call", Some(json!({"name": "read_attachment", "arguments": {"id": "a1"}})))
            .await
            .unwrap();
        assert_eq!(read["result"]["isError"], false, "{read}");
        assert!(
            read["result"]
                .get("structuredContent")
                .is_none(),
            "{read}"
        );
        assert_eq!(read["result"]["content"][0]["type"], "resource", "{read}");
        assert_eq!(read["result"]["content"][0]["resource"]["blob"], "AAECAw==", "{read}");
        assert_eq!(read["result"]["content"][0]["resource"]["mimeType"], "application/octet-stream", "{read}");
        let refused = send("tools/call", Some(json!({"name": "broken_attachment", "arguments": {"id": "a1"}})))
            .await
            .unwrap_err();
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        let vendor = send("tools/call", Some(json!({"name": "read_vendor_attachment", "arguments": {"id": "v1"}})))
            .await
            .unwrap();
        assert_eq!(vendor["result"]["isError"], false, "{vendor}");
        assert_eq!(vendor["result"]["content"][0]["type"], "resource", "{vendor}");
        assert_eq!(vendor["result"]["content"][0]["resource"]["blob"], "AAECAw==", "{vendor}");
        let as_json = send("tools/call", Some(json!({"name": "read_vendor_attachment", "arguments": {"id": "json"}})))
            .await
            .unwrap();
        assert_eq!(as_json["result"]["isError"], false, "{as_json}");
        assert_eq!(
            as_json["result"]["content"][0]["type"], "text",
            "the media type the answer declares without a file is answered as its JSON: {as_json}"
        );
        let refused_vendor =
            send("tools/call", Some(json!({"name": "broken_vendor_attachment", "arguments": {"id": "v1"}})))
                .await
                .unwrap_err();
        assert_eq!(refused_vendor.status, StatusCode::BAD_REQUEST);
        tasks.shutdown().await;
    }

    /// A tool whose operation takes a cookie sends the REST API that cookie
    /// alone, even when the caller sent its own `Cookie`.
    #[tokio::test]
    async fn a_cookie_argument_reaches_the_rest_backend_beside_a_caller_cookie() {
        use serde_json::json;

        let target =
            crate::component_tests::helpers::MockServer::start_with_response(json!({"value": "kept"}).to_string())
                .await;
        let proxy = McpProxy::new(
            "Cookie tool".into(),
            String::new(),
            target.url(),
            json!({
                "openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
                    "/echo": {"get": {
                        "operationId": "echo",
                        "parameters": [{"name": "sid", "in": "cookie", "required": true, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "OK"}}
                    }}
                }
            })
            .to_string(),
            "/mcp".into(),
            "/cookie-tool".into(),
        );
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "cookie-tools", "name": "Cookie tools",
            "access_point": {"listen_address": "https://gateway.example", "route": "/tools", "protocol": "mcp"},
            "target": {"endpoint": format!("proxy://{}", proxy.id)}
        }))
        .unwrap();
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let name = manager
            .get_server(&proxy.id)
            .await
            .unwrap()
            .read()
            .await
            .get_tool_names()
            .pop()
            .unwrap();
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".to_string();
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(name);
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"cookie_sid": "from-argument"});
        let client = reqwest::Client::new();
        let caller = client
            .post(format!("proxy://{}", proxy.id))
            .header("cookie", "__Host-session_token=dashboard-session")
            .body("{}")
            .build()
            .unwrap();

        let response = super::handle_modern_surface_request(
            &proxy,
            &surface,
            &request,
            caller,
            &client,
            crate::mcp::request_validation::MODERN_ONLY_POLICY,
            None,
            None,
        )
        .await
        .unwrap();

        assert_eq!(response["result"]["resultType"], "complete", "{response}");
        let received = target
            .last_request_rx
            .borrow()
            .clone()
            .unwrap();
        assert_eq!(
            received
                .headers
                .get("cookie")
                .map(String::as_str),
            Some("sid=from-argument")
        );
    }

    #[tokio::test]
    async fn owned_modern_surface_subscription_uses_surface_limits_without_target_execution() {
        use serde_json::json;
        let proxy = McpProxy::new(
            "Surface subscriptions".into(),
            String::new(),
            "https://example.org".into(),
            String::new(),
            "/mcp".into(),
            "/owned".into(),
        );
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "surface_id": "surface-subscriptions", "name": "Surface subscriptions",
            "mcp_http": {"max_response_bytes": 1},
            "access_point": {"listen_address": "https://gateway.example", "route": "/tools", "protocol": "mcp"},
            "target": {"endpoint": format!("proxy://{}", proxy.id)}
        }))
        .unwrap();
        let mut request = owned_modern_request("subscriptions/listen");
        request
            .params
            .as_mut()
            .unwrap()["notifications"] = json!({});
        let client = reqwest::Client::new();
        let response = super::handle_modern_surface_http_request(
            &proxy,
            &surface,
            &request,
            client
                .post(format!("proxy://{}", proxy.id))
                .build()
                .unwrap(),
            &client,
            crate::mcp::request_validation::MODERN_ONLY_POLICY,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert!(
            axum::body::to_bytes(response.into_body(), 8192)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn owned_modern_subscription_tracks_persisted_catalog_changes_and_removal() {
        use crate::mcp_proxies::McpProxyStore;
        use eventsource_stream::Eventsource;
        use futures::StreamExt;
        use http_body_util::BodyExt;
        use serde_json::json;

        async fn next_message(body: &mut axum::body::Body) -> serde_json::Value {
            let bytes = tokio::time::timeout(std::time::Duration::from_secs(1), body.frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            let events = futures::stream::iter([Ok::<_, std::io::Error>(bytes)]).eventsource();
            futures::pin_mut!(events);
            serde_json::from_str(
                &events
                    .next()
                    .await
                    .unwrap()
                    .unwrap()
                    .data,
            )
            .unwrap()
        }

        let directory = tempfile::tempdir().unwrap();
        let store = crate::mcp_proxies::FileSystemMcpProxyStore::new(directory.path().to_path_buf())
            .await
            .unwrap();
        let mut proxy = McpProxy::new(
            "Subscriptions".into(),
            String::new(),
            "https://example.org".into(),
            json!({"openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {}}).to_string(),
            "/mcp".into(),
            "/owned".into(),
        );
        store
            .create(&proxy)
            .await
            .unwrap();
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let mut request = owned_modern_request("subscriptions/listen");
        request
            .params
            .as_mut()
            .unwrap()["notifications"] = json!({"toolsListChanged": true, "resourcesListChanged": true});
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        let mut body =
            super::owned_modern_http_response(&proxy, &manager, &request, versions, &axum::http::HeaderMap::new())
                .await
                .into_body();
        let ack = next_message(&mut body).await;
        assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
        assert_eq!(ack["params"]["notifications"], json!({"toolsListChanged": true}));
        proxy.openapi_spec =
            json!({"openapi": "3.0.0", "info": {"title": "Changed", "version": "2.0"}, "paths": {}}).to_string();
        store
            .update(&proxy)
            .await
            .unwrap();
        assert_eq!(next_message(&mut body).await["method"], "notifications/tools/list_changed");
        store
            .delete(&proxy.id)
            .await
            .unwrap();
        let done = next_message(&mut body).await;
        assert_eq!(done["result"]["resultType"], "complete");
        assert_eq!(done["result"]["_meta"]["io.modelcontextprotocol/subscriptionId"], "owned");
        assert!(body.frame().await.is_none());
        proxy.status = crate::mcp_proxies::types::McpProxyStatus::Disabled;
        let error = super::owned_modern_subscription(&proxy, &request, versions).unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        let error =
            super::owned_modern_subscription(&proxy, &request, crate::mcp::request_validation::LEGACY_ONLY_POLICY)
                .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::UNSUPPORTED_PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn owned_modern_dispatch_http_preserves_error_ids_and_never_creates_sessions() {
        use serde_json::json;

        let proxy = McpProxy::new(
            "Owned HTTP".into(),
            String::new(),
            "https://example.com".into(),
            json!({"openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {}}).to_string(),
            "/mcp".into(),
            "/owned".into(),
        );
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        for (method, expected_status, expected_code) in [
            ("server/discover", StatusCode::OK, None),
            ("tools/list", StatusCode::OK, None),
            ("unknown/method", StatusCode::NOT_FOUND, Some(-32601)),
        ] {
            let response = super::owned_modern_http_response(
                &proxy,
                &manager,
                &owned_modern_request(method),
                versions,
                &axum::http::HeaderMap::new(),
            )
            .await;
            assert_eq!(response.status(), expected_status);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert!(
                !response
                    .headers()
                    .contains_key("mcp-session-id")
            );
            let message: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 8192)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(message["id"], "owned");
            if let Some(code) = expected_code {
                assert_eq!(message["error"]["code"], code);
                assert!(
                    message
                        .get("result")
                        .is_none()
                );
            } else {
                assert_eq!(message["result"]["resultType"], "complete");
            }
        }
        let mut notification = owned_modern_request("notifications/initialized");
        notification.id = None;
        notification.kind = crate::mcp::request_validation::McpMessageKind::Notification;
        let response =
            super::owned_modern_http_response(&proxy, &manager, &notification, versions, &axum::http::HeaderMap::new())
                .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let message: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(message.get("id").is_none());
        assert_eq!(message["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn owned_modern_dispatch_validates_calls_and_releases_the_catalog_lock() {
        use serde_json::json;

        let (target, release) =
            crate::component_tests::helpers::MockServer::start_paused(json!({"value": [true, null]}).to_string()).await;
        let spec = json!({"openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
            "/echo": {"get": {"operationId": "echo", "parameters": [{"name": "query", "in": "query", "required": true, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}}
        }});
        let proxy = McpProxy::new(
            "Owned calls".into(),
            String::new(),
            target.url(),
            spec.to_string(),
            "/mcp".into(),
            "/owned".into(),
        );
        let manager = Arc::new(super::McpServerManager::new());
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let cached = manager
            .get_server(&proxy.id)
            .await
            .unwrap();
        let name = cached
            .read()
            .await
            .get_tool_names()
            .pop()
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_ONLY_POLICY;
        for (tool, arguments) in
            [(&name, json!([])), (&name, json!({})), (&"missing".to_string(), json!({"query": "valid"}))]
        {
            let mut request = owned_modern_request("tools/list");
            request.method = "tools/call".to_string();
            request
                .params
                .as_mut()
                .unwrap()["name"] = json!(tool);
            request
                .params
                .as_mut()
                .unwrap()["arguments"] = arguments;
            let error = super::process_modern_mcp_request(&proxy, &manager, &request, versions)
                .await
                .unwrap_err();
            assert_eq!(error.code, crate::mcp::error_codes::INVALID_PARAMS);
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
        }
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        let mut request = owned_modern_request("tools/list");
        request.method = "tools/call".to_string();
        request
            .params
            .as_mut()
            .unwrap()["name"] = json!(name);
        request
            .params
            .as_mut()
            .unwrap()["arguments"] = json!({"query": "valid"});
        let mut received = target.last_request_rx.clone();
        received.borrow_and_update();
        let pending = tokio::spawn({
            let manager = manager.clone();
            async move {
                super::process_modern_mcp_request(
                    &proxy,
                    &manager,
                    &request,
                    crate::mcp::request_validation::MODERN_ONLY_POLICY,
                )
                .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), received.changed())
            .await
            .unwrap()
            .unwrap();
        let write = tokio::time::timeout(std::time::Duration::from_secs(1), cached.write())
            .await
            .unwrap();
        drop(write);
        assert!(!pending.is_finished());
        release.notify_one();
        let response = pending
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response["id"], "owned");
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(response["result"]["isError"], false);
        assert_eq!(response["result"]["structuredContent"]["body"], json!({"value": [true, null]}));
        assert!(
            !response["result"]["content"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn owned_modern_dispatch_has_truthful_discovery_and_preserves_tool_metadata() {
        let spec = serde_json::json!({"openapi": "3.0.0", "info": {"title": "Tools", "version": "1.0"}, "paths": {
            "/zulu": {"get": {"operationId": "zulu", "summary": "Zulu tool", "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object", "properties": {"value": {"type": "string"}}}}}}}}},
            "/alpha": {"get": {"operationId": "alpha", "summary": "Alpha tool", "responses": {"200": {"description": "OK"}}}}
        }});
        let proxy = McpProxy::new(
            "Owned tools".into(),
            String::new(),
            "https://example.com".into(),
            spec.to_string(),
            "/mcp".into(),
            "/owned".into(),
        );
        let manager = super::McpServerManager::new();
        manager
            .create_server(&proxy)
            .await
            .unwrap();
        let versions = crate::mcp::request_validation::MODERN_CAPABLE_POLICY;
        let discovery =
            super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("server/discover"), versions)
                .await
                .unwrap();
        assert_eq!(discovery["result"]["capabilities"], serde_json::json!({"tools": {"listChanged": true}}));
        assert_eq!(
            discovery["result"]["supportedVersions"],
            serde_json::json!([crate::mcp::MCP_LEGACY_VERSION, crate::mcp::MCP_MODERN_VERSION])
        );
        let list = super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request("tools/list"), versions)
            .await
            .unwrap();
        assert_eq!(list["id"], "owned");
        assert_eq!(list["result"]["resultType"], "complete");
        assert_eq!(list["result"]["cacheScope"], "private");
        assert_eq!(list["result"]["ttlMs"], 0);
        let tools = list["result"]["tools"]
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 2);
        assert!(
            tools[0]["name"]
                .as_str()
                .unwrap()
                < tools[1]["name"]
                    .as_str()
                    .unwrap()
        );
        let cached = manager
            .get_server(&proxy.id)
            .await
            .unwrap();
        let cached = cached.read().await;
        for tool in tools {
            let metadata = cached
                .get_tool_metadata(tool["name"].as_str().unwrap())
                .unwrap();
            assert_eq!(tool["inputSchema"], metadata.parameters);
            let mut expected_output = metadata.output_schema.clone();
            if let Some(output) = expected_output.as_mut() {
                output["properties"]["body"]["oneOf"][0] = spec["paths"][&metadata.path][metadata
                    .method
                    .to_ascii_lowercase()]["responses"]["200"]["content"]["application/json"]["schema"]
                    .clone();
                assert_eq!(
                    metadata
                        .output_schema
                        .as_ref()
                        .unwrap()["properties"]["body"]["oneOf"][0]["additionalProperties"],
                    true
                );
            }
            assert_eq!(tool.get("outputSchema"), expected_output.as_ref());
            assert_eq!(
                tool.get("title")
                    .and_then(serde_json::Value::as_str),
                metadata.title.as_deref()
            );
            assert_eq!(
                tool["annotations"],
                serde_json::json!(
                    metadata
                        .generate_annotations()
                        .unwrap()
                )
            );
            assert!(tool.get("method").is_none());
            assert!(tool.get("security").is_none());
        }
        for method in ["initialize", "tasks/get", "notifications/initialized"] {
            let error = super::process_modern_mcp_request(&proxy, &manager, &owned_modern_request(method), versions)
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::NOT_FOUND);
            assert_eq!(error.code, crate::mcp::error_codes::METHOD_NOT_FOUND);
            assert_eq!(error.id, Some(serde_json::json!("owned")));
        }
        let error = super::process_modern_mcp_request(
            &proxy,
            &manager,
            &owned_modern_request("tools/list"),
            crate::mcp::request_validation::LEGACY_ONLY_POLICY,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, crate::mcp::error_codes::UNSUPPORTED_PROTOCOL_VERSION);
    }

    async fn standalone_mcp_router() -> (axum::Router, tempfile::TempDir) {
        let mut proxy = test_proxy("Owned MCP", "/owned");
        proxy.mcp_http = Some(
            serde_json::from_value(
                serde_json::json!({"allowed_origins": ["https://console.example"], "max_request_bytes": 1024}),
            )
            .unwrap(),
        );
        proxy_router(vec![proxy], None).await
    }

    /// An MCP proxy named `name`, served at `/mcp{endpoint_path}`, over an
    /// OpenAPI document with no operations.
    fn test_proxy(
        name: &str,
        endpoint_path: &str,
    ) -> McpProxy {
        McpProxy::new(
            name.into(),
            String::new(),
            "https://example.com".into(),
            "openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0.0\npaths: {}\n".into(),
            "/mcp".into(),
            endpoint_path.into(),
        )
    }

    /// A router serving `proxies` under `/mcp` through the standalone MCP
    /// proxy handlers, checking the gateway's resource tokens with `auth` when
    /// given.
    async fn proxy_router(
        proxies: Vec<McpProxy>,
        auth: Option<crate::mcp::resource_server::ResourceServerAuthContext>,
    ) -> (axum::Router, tempfile::TempDir) {
        use crate::mcp_proxies::McpProxyStore;

        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(
            crate::mcp_proxies::FileSystemMcpProxyStore::new(directory.path().to_path_buf())
                .await
                .unwrap(),
        );
        let manager = Arc::new(super::McpServerManager::new());
        for proxy in &proxies {
            manager
                .create_server(proxy)
                .await
                .unwrap();
            store
                .create(proxy)
                .await
                .unwrap();
        }
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": {"domain": "gateway.example"},
            "webauthn": {"rp_id": "gateway.example", "external_origin": "https://gateway.example"},
            "integration": {"types": [], "categories": []},
            "listeners": [{"id": "in", "name": "in", "bind_address": "127.0.0.1", "port": 8080,
                "protocol": "http", "external_urls": ["https://gateway.example"]}],
            "routes": {"identity": {"type": "identity_api", "prefix": "/api"}},
            "sts": {"mcp_issuer": {"issuer": "https://gateway.example/api/oauth2/mcp"}}
        }))
        .unwrap();
        let mut router = axum::Router::new()
            .route(
                "/mcp/{*path}",
                axum::routing::post(super::handle_mcp_post::<crate::mcp_proxies::FileSystemMcpProxyStore>)
                    .get(super::handle_mcp_get::<crate::mcp_proxies::FileSystemMcpProxyStore>)
                    .delete(super::handle_mcp_get::<crate::mcp_proxies::FileSystemMcpProxyStore>),
            )
            .layer(axum::Extension(store))
            .layer(axum::Extension(manager))
            .layer(axum::Extension(super::SseSessionManager::new(None)));
        if let Some(auth) = auth {
            router = router.layer(axum::Extension(auth));
        }
        (router.layer(axum::Extension(Arc::new(network))), directory)
    }

    #[tokio::test]
    async fn standalone_mcp_http_non_post_ownership_preserves_legacy_sse() {
        use tower::ServiceExt;

        let (router, _directory) = standalone_mcp_router().await;
        for method in [axum::http::Method::GET, axum::http::Method::DELETE] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method.clone())
                        .uri("/mcp/owned")
                        .header("mcp-protocol-version", crate::mcp::MCP_MODERN_VERSION)
                        .header("mcp-session-id", "legacy-session")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()["allow"], "POST");
        }
        let sse = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/mcp/owned/sse")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse.status(), StatusCode::OK);
        assert_eq!(sse.headers()["content-type"], "text/event-stream");
        drop(sse);
        let invalid_origin = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/mcp/owned/sse")
                    .header("origin", "https://untrusted.example")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_origin.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn standalone_mcp_http_validates_raw_posts_before_legacy_sessions() {
        use tower::ServiceExt;

        let (router, _directory) = standalone_mcp_router().await;
        let OpenedSession {
            session_id, events: _stream, ..
        } = open_legacy_sse_session(&router, "/owned", None).await;
        let body = serde_json::json!({"jsonrpc": "2.0", "id": "standalone", "method": "server/discover", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2099-01-01", "io.modelcontextprotocol/clientCapabilities": {}
        }}}).to_string();
        for (path, body, expected_code) in [
            ("/mcp/owned".to_string(), body.clone(), -32022),
            (format!("/mcp/owned/mcp/messages?session_id={session_id}"), body.clone(), -32022),
            ("/mcp/owned/mcp/messages?session_id=missing".to_string(), body, -32022),
            ("/mcp/owned".to_string(), "{".to_string(), -32700),
            ("/mcp/owned".to_string(), String::new(), -32700),
        ] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .header("mcp-protocol-version", "2099-01-01")
                        .header("mcp-method", "server/discover")
                        .header("mcp-session-id", &session_id)
                        .body(axum::body::Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 8192)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["error"]["code"], expected_code);
            if expected_code == -32022 {
                assert_eq!(body["id"], "standalone");
                assert_eq!(
                    body["error"]["data"]["supported"],
                    serde_json::json!(
                        crate::mcp::request_validation::runtime_policy_for(
                            crate::mcp::request_validation::McpPathKind::OwnedProxy
                        )
                        .supported_versions()
                    )
                );
            } else {
                assert!(body.get("id").is_none());
            }
        }
    }

    #[tokio::test]
    async fn standalone_mcp_http_rejects_every_admission_negative_case() {
        use crate::mcp::admission_cases::{admission_cases, assert_rejected, body_refusal_cases};
        use tower::ServiceExt;

        let (router, _directory) = standalone_mcp_router().await;
        for case in admission_cases()
            .into_iter()
            .chain(body_refusal_cases())
        {
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri("/mcp/owned");
            for (name, value) in &case.headers {
                request = request.header(*name, value.clone());
            }
            let response = router
                .clone()
                .oneshot(
                    request
                        .body(axum::body::Body::from(case.body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 8192)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_rejected(&case, status, &body, "standalone MCP Proxy");
        }

        // Legacy bodies that are not one unambiguous JSON-RPC object. Each would
        // otherwise run `initialize`: a batch, a duplicate `method` (serde keeps
        // the last) and a case-variant `Method` a case-folding parser reads.
        for (body, status, code) in [
            (r#"[{"jsonrpc":"2.0","id":1,"method":"initialize"}]"#, StatusCode::UNPROCESSABLE_ENTITY, None),
            (r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"initialize"}"#, StatusCode::OK, Some(-32600)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"initialize","Method":"tools/list"}"#, StatusCode::OK, Some(-32600)),
            (r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_Meta":{}}}"#, StatusCode::OK, Some(-32600)),
        ] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/mcp/owned")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{body}");
            let response: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 8192)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(
                response
                    .get("result")
                    .is_none(),
                "{body}: {response}"
            );
            if let Some(code) = code {
                assert_eq!(response["error"]["code"], code, "{body}: {response}");
                assert_eq!(response["id"], serde_json::Value::Null, "{body}: {response}");
            }
        }
    }

    #[tokio::test]
    async fn standalone_mcp_http_keeps_legacy_initialization_notifications_and_sse() {
        use tower::ServiceExt;

        let (router, _directory) = standalone_mcp_router().await;
        let OpenedSession {
            session_id, events: _stream, ..
        } = open_legacy_sse_session(&router, "/owned", None).await;
        for (path, method, expected_status) in [
            ("/mcp/owned".to_string(), "initialize", StatusCode::OK),
            ("/mcp/owned".to_string(), "notifications/initialized", StatusCode::NO_CONTENT),
            (format!("/mcp/owned/mcp/messages?session_id={session_id}"), "initialize", StatusCode::ACCEPTED),
        ] {
            let mut body = serde_json::json!({"jsonrpc": "2.0", "method": method});
            if method == "initialize" {
                body["id"] = serde_json::json!(1);
            }
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status);
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            if expected_status == StatusCode::OK {
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["result"]["protocolVersion"], crate::mcp::MCP_LEGACY_VERSION);
                assert!(
                    body["result"]
                        .get("resultType")
                        .is_none()
                );
            } else {
                assert!(body.is_empty());
            }
        }
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/mcp/owned")
                    .header("content-type", "application/json")
                    .header("origin", "https://untrusted.example")
                    .body(axum::body::Body::from(
                        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let oversized = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/mcp/owned")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(" ".repeat(1025)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn standalone_mcp_http_discovery_offers_only_the_revisions_initialize_negotiates() {
        use tower::ServiceExt;

        let (router, _directory) = standalone_mcp_router().await;
        let post = |headers: &[(&str, &str)], body: serde_json::Value| {
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri("/mcp/owned")
                .header("content-type", "application/json");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let router = router.clone();
            async move {
                let response = router
                    .oneshot(
                        request
                            .body(axum::body::Body::from(body.to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                serde_json::from_slice::<serde_json::Value>(
                    &axum::body::to_bytes(response.into_body(), 8192)
                        .await
                        .unwrap(),
                )
                .unwrap()
            }
        };
        let mut negotiated = Vec::new();
        for requested in crate::mcp::request_validation::SESSION_VERSIONS {
            let initialized = post(
                &[("mcp-protocol-version", requested)],
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": requested, "capabilities": {},
                    "clientInfo": {"name": "client", "version": "1.0"}
                }}),
            )
            .await;
            negotiated.push(initialized["result"]["protocolVersion"].clone());
        }
        negotiated.dedup();
        negotiated.push(serde_json::json!(crate::mcp::MCP_MODERN_VERSION));
        let discovery = post(
            &[
                ("accept", "application/json, text/event-stream"),
                ("mcp-protocol-version", crate::mcp::MCP_MODERN_VERSION),
                ("mcp-method", "server/discover"),
            ],
            serde_json::json!({"jsonrpc": "2.0", "id": "discover", "method": "server/discover", "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }}}),
        )
        .await;
        assert_eq!(negotiated, [crate::mcp::MCP_LEGACY_VERSION, crate::mcp::MCP_MODERN_VERSION]);
        assert_eq!(discovery["result"]["supportedVersions"], serde_json::json!(negotiated));
    }

    #[test]
    fn resolve_proxy_id_prefers_explicit_proxy_id() {
        let request = DiscoverMcpToolsRequest {
            target_endpoint: Some("proxy://from-target".to_string()),
            mcp_proxy_id: Some("from-field".to_string()),
            target_auth: None,
            surface_id: None,
        };

        assert_eq!(resolve_proxy_id(&request), Some("from-field".to_string()));
    }

    #[test]
    fn resolve_proxy_id_extracts_proxy_scheme_target() {
        let request = DiscoverMcpToolsRequest {
            target_endpoint: Some("proxy://weather-tools".to_string()),
            mcp_proxy_id: None,
            target_auth: None,
            surface_id: None,
        };

        assert_eq!(resolve_proxy_id(&request), Some("weather-tools".to_string()));
    }

    #[test]
    fn ensure_jsonrpc_success_accepts_result_payload() {
        let response = r#"{"jsonrpc":"2.0","id":"tools-list","result":{"tools":[{"name":"search"}]}}"#;

        let parsed = ensure_jsonrpc_success(response).expect("result payload should parse");
        assert_eq!(parsed["result"]["tools"][0]["name"], "search");
    }

    #[test]
    fn ensure_jsonrpc_success_rejects_error_payload() {
        let response = r#"{"jsonrpc":"2.0","id":"tools-list","error":{"code":-32000,"message":"upstream failed"}}"#;

        let error = ensure_jsonrpc_success(response).expect_err("error payload should fail");
        assert_eq!(error.0, StatusCode::BAD_GATEWAY);
        assert!(
            error
                .1
                .contains("upstream failed")
        );
    }

    #[test]
    fn discovery_target_validation_rejects_cloud_metadata_and_loopback() {
        assert!(crate::url_validation::validate_resolved_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(crate::url_validation::validate_resolved_url("http://127.0.0.1:8080/mcp").is_err());
    }

    #[tokio::test]
    async fn pin_discovery_client_rejects_metadata_and_loopback_without_leaking_ip() {
        for raw in ["http://169.254.169.254/latest/meta-data", "http://127.0.0.1:8080/mcp"] {
            let err = pin_discovery_client(raw, crate::egress::pinned_strict_client)
                .await
                .expect_err("strict pin must reject internal/metadata target");
            assert_eq!(err.0, StatusCode::BAD_REQUEST);
            assert_eq!(err.1, "Invalid MCP target endpoint");
            // The resolved IP must stay log-only, never surfaced to the caller.
            assert!(
                !err.1
                    .contains("169.254.169.254")
            );
            assert!(!err.1.contains("127.0.0.1"));
        }
    }

    #[test]
    fn discovery_requires_proxy_and_secret_tenant_scope_access() {
        let context = PatTenantContext {
            token_id: "token-a".to_string(),
            tenant_id: "tenant-a".to_string(),
        };
        let scope = PatResourceScope(Arc::new(
            Regex::new(r"\ATENANT:tenant-a:(?:mcp-proxies:proxy-a|secrets:secret-a)\z").unwrap(),
        ));
        let mut proxy = McpProxy::new(
            "Proxy".to_string(),
            String::new(),
            "https://example.com".to_string(),
            "openapi: 3.0.0".to_string(),
            "/mcp".to_string(),
            "/proxy".to_string(),
        );
        proxy.id = "proxy-a".to_string();
        proxy.tenant_id = Some("tenant-a".to_string());

        assert!(mcp_proxy_allowed(&proxy, Some(&context), Some(&scope)));
        assert!(discovery_secret_allowed(Some("tenant-a"), "secret-a", Some(&context), Some(&scope)));
        assert!(!discovery_secret_allowed(Some("tenant-b"), "secret-a", Some(&context), Some(&scope)));
        assert!(!discovery_secret_allowed(Some("tenant-a"), "secret-b", Some(&context), Some(&scope)));

        proxy.tenant_id = Some("tenant-b".to_string());
        assert!(!mcp_proxy_allowed(&proxy, Some(&context), Some(&scope)));
    }

    fn tenant_a() -> PatTenantContext {
        PatTenantContext {
            token_id: "token-a".to_string(),
            tenant_id: "tenant-a".to_string(),
        }
    }

    #[test]
    fn a_tenant_discovers_only_with_its_own_tenants_secret() {
        let context = tenant_a();
        assert!(discovery_secret_allowed(Some("tenant-a"), "secret-a", Some(&context), None));
        assert!(!discovery_secret_allowed(None, "appliance-secret", Some(&context), None));
        assert!(!discovery_secret_allowed(Some("tenant-b"), "secret-b", Some(&context), None));

        assert!(discovery_secret_allowed(None, "appliance-secret", None, None));
        assert!(discovery_secret_allowed(Some("tenant-a"), "secret-a", None, None));
    }

    #[tokio::test]
    async fn discovery_headers_never_carry_an_appliance_wide_secret_for_a_tenant() {
        let secrets: Option<Arc<dyn crate::secrets::SecretsStore>> =
            Some(Arc::new(crate::integrations::definitions::test_secrets::Secrets(vec![
                ("appliance-secret", None, "appliance-value"),
                ("secret-a", Some("tenant-a"), "tenant-value"),
            ])));
        let auth = |secret_id: &str| {
            super::to_backend_target_auth_config(&super::DiscoverTargetAuthConfig {
                enabled: true,
                method: Some("static_secret".to_string()),
                secret_id: Some(secret_id.to_string()),
                header_name: Some("Authorization".to_string()),
                header_format: Some("Bearer {value}".to_string()),
                fallback: None,
            })
            .expect("target auth")
        };
        let context = tenant_a();
        let headers = |result: Result<Option<super::ReqwestHeaderMap>, (StatusCode, String)>| {
            result
                .expect("headers")
                .expect("auth header")
                .get("authorization")
                .expect("authorization")
                .to_str()
                .unwrap()
                .to_string()
        };

        let refused =
            super::build_discovery_headers(Some(&auth("appliance-secret")), &secrets, Some(&context), None, "c")
                .await
                .expect_err("an appliance-wide secret is refused to a tenant");
        assert_eq!(refused, (StatusCode::BAD_REQUEST, "Target auth secret is not accessible".to_string()));
        assert_eq!(
            headers(super::build_discovery_headers(Some(&auth("secret-a")), &secrets, Some(&context), None, "c").await),
            "Bearer tenant-value"
        );
        assert_eq!(
            headers(super::build_discovery_headers(Some(&auth("appliance-secret")), &secrets, None, None, "c").await),
            "Bearer appliance-value"
        );
    }

    /// A router serving two MCP proxies, at `/owned` and `/other`, on one
    /// shared Legacy SSE session manager, as the gateway serves its MCP proxies.
    async fn two_proxy_router() -> (axum::Router, tempfile::TempDir) {
        proxy_router(vec![test_proxy("Owned MCP", "/owned"), test_proxy("Other MCP", "/other")], None).await
    }

    /// The next event on a Legacy SSE stream, or `None` when none arrives
    /// within half a second. A stream that ends or fails fails the test.
    async fn next_sse_event(events: &mut axum::body::BodyDataStream) -> Option<String> {
        use futures::StreamExt;

        match tokio::time::timeout(std::time::Duration::from_millis(500), events.next()).await {
            Err(_) => None,
            Ok(None) => panic!("the Legacy SSE stream ended"),
            Ok(Some(Err(error))) => panic!("the Legacy SSE stream failed: {error}"),
            Ok(Some(Ok(chunk))) => Some(String::from_utf8_lossy(&chunk).into_owned()),
        }
    }

    /// A Legacy SSE session a test opened: the message URL its `endpoint`
    /// event names, as a client would post to it, the session id in it, and
    /// the stream, which keeps the session open while held.
    struct OpenedSession {
        messages: String,
        session_id: String,
        events: axum::body::BodyDataStream,
    }

    /// Opens a Legacy SSE session on the proxy at `proxy_path`, with `bearer`
    /// when given.
    async fn open_legacy_sse_session(
        router: &axum::Router,
        proxy_path: &str,
        bearer: Option<&str>,
    ) -> OpenedSession {
        use tower::ServiceExt;

        let mut request = axum::http::Request::builder().uri(format!("/mcp{proxy_path}/sse"));
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let response = router
            .clone()
            .oneshot(
                request
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut events = response
            .into_body()
            .into_data_stream();
        let endpoint = next_sse_event(&mut events)
            .await
            .expect("the stream opens with its endpoint event");
        let messages = endpoint
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .expect("the endpoint event names the session message URL");
        assert!(
            messages.starts_with(&format!("/mcp{proxy_path}/mcp/messages/?session_id=")),
            "the endpoint event names the URL the proxy is served at: {messages}"
        );
        let session_id = messages
            .rsplit("session_id=")
            .next()
            .unwrap()
            .to_string();
        OpenedSession {
            messages: messages.to_string(),
            session_id,
            events,
        }
    }

    #[tokio::test]
    async fn a_legacy_sse_session_takes_messages_only_through_the_proxy_that_opened_it() {
        use tower::ServiceExt;

        let (router, _directory) = two_proxy_router().await;
        let OpenedSession { messages, mut events, .. } = open_legacy_sse_session(&router, "/owned", None).await;
        let post = |uri: String| {
            router.clone().oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#))
                    .unwrap(),
            )
        };

        let through_other = post(messages.replacen("/mcp/owned/", "/mcp/other/", 1))
            .await
            .unwrap();
        assert_eq!(through_other.status(), StatusCode::NOT_FOUND);
        assert_eq!(next_sse_event(&mut events).await, None, "the session's stream receives nothing");

        let through_owner = post(messages).await.unwrap();
        assert_eq!(through_owner.status(), StatusCode::ACCEPTED);
        let answer = next_sse_event(&mut events)
            .await
            .expect("the answer reaches the session's stream");
        assert!(answer.starts_with("event: message"), "{answer}");
    }

    #[tokio::test]
    async fn a_post_to_another_proxys_legacy_sse_session_is_logged_while_an_unknown_one_is_not() {
        use tower::ServiceExt;

        let (router, _directory) = two_proxy_router().await;
        let OpenedSession {
            messages,
            session_id,
            events: _events,
        } = open_legacy_sse_session(&router, "/owned", None).await;
        let post = |uri: String| {
            router.clone().oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#))
                    .unwrap(),
            )
        };
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let held = post(messages.replacen("/mcp/owned/", "/mcp/other/", 1))
            .await
            .unwrap();
        let missing = post(format!("/mcp/other/mcp/messages/?session_id={}", "0".repeat(32)))
            .await
            .unwrap();

        assert_eq!(held.status(), StatusCode::NOT_FOUND);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let text = logs.text();
        let warnings: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("Legacy SSE session belongs to another"))
            .collect();
        assert_eq!(warnings.len(), 1, "only the other owner's session is logged: {text}");
        assert!(warnings[0].contains("WARN"), "{}", warnings[0]);
        assert!(warnings[0].contains("proxy=Other MCP"), "{}", warnings[0]);
        assert!(warnings[0].contains(&crate::observability::loggable::secret(&session_id)), "{}", warnings[0]);
        assert!(!warnings[0].contains(&session_id), "the full session id is logged: {}", warnings[0]);
    }

    #[tokio::test]
    async fn a_post_to_another_proxys_ended_legacy_sse_session_is_refused_but_not_logged() {
        use tower::ServiceExt;

        let (router, _directory) = two_proxy_router().await;
        let OpenedSession { messages, events, .. } = open_legacy_sse_session(&router, "/owned", None).await;
        drop(events);
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let refused = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(messages.replacen("/mcp/owned/", "/mcp/other/", 1))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        let text = logs.text();
        assert!(!text.contains("Legacy SSE session belongs to another"), "an ended session is logged: {text}");
    }

    /// A router serving one MCP proxy at `/owned` that takes only the
    /// gateway's own resource tokens, and one open MCP proxy at each of
    /// `open_paths`, with the issuer that signs such tokens.
    async fn authorized_proxy_router(
        open_paths: &[&str]
    ) -> (axum::Router, Arc<crate::identity::VCIssuer>, Vec<tempfile::TempDir>) {
        let mut owned = test_proxy("Owned MCP", "/owned");
        owned.mcp_http = Some(
            serde_json::from_value(
                serde_json::json!({"authorization": {"resource": "https://gateway.example/mcp/owned", "scopes": []}}),
            )
            .unwrap(),
        );
        let proxies = std::iter::once(owned)
            .chain(
                open_paths
                    .iter()
                    .map(|open_path| test_proxy(&format!("Open MCP {open_path}"), open_path)),
            )
            .collect();
        let (issuer, issuer_directory) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer);
        let auth = crate::mcp::resource_server::ResourceServerAuthContext {
            issuer: issuer.clone(),
            keys: Arc::new(crate::jwt_bearer::JwksClient::new()),
            sts_token_origins: None,
        };
        let (router, directory) = proxy_router(proxies, Some(auth)).await;
        (router, issuer, vec![directory, issuer_directory])
    }

    async fn resource_token_for(
        issuer: &crate::identity::VCIssuer,
        subject: &str,
    ) -> String {
        issuer
            .sign_jwt_with_gateway_key_typ(
                &serde_json::json!({
                    "iss": "https://gateway.example/api/oauth2/mcp", "sub": subject,
                    "aud": "https://gateway.example/mcp/owned", "exp": chrono::Utc::now().timestamp() + 300
                }),
                "at+jwt",
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_legacy_sse_session_takes_messages_only_from_the_caller_that_opened_it() {
        use tower::ServiceExt;

        let (router, issuer, _directories) = authorized_proxy_router(&[]).await;
        let alice = resource_token_for(&issuer, "alice").await;
        let mallory = resource_token_for(&issuer, "mallory").await;
        let OpenedSession { messages, mut events, .. } = open_legacy_sse_session(&router, "/owned", Some(&alice)).await;
        let post = |bearer: &str| {
            router.clone().oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(&messages)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {bearer}"))
                    .body(axum::body::Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#))
                    .unwrap(),
            )
        };

        let from_mallory = post(&mallory).await.unwrap();
        assert_eq!(from_mallory.status(), StatusCode::NOT_FOUND);
        assert_eq!(next_sse_event(&mut events).await, None, "the session's stream receives nothing");

        let from_alice = post(&alice).await.unwrap();
        assert_eq!(from_alice.status(), StatusCode::ACCEPTED);
        let answer = next_sse_event(&mut events)
            .await
            .expect("the answer reaches the session's stream");
        assert!(answer.starts_with("event: message"), "{answer}");
    }

    #[tokio::test]
    async fn a_modern_request_on_a_legacy_sse_message_url_it_does_not_own_is_refused_as_unknown() {
        use tower::ServiceExt;

        let (router, issuer, _directories) = authorized_proxy_router(&[]).await;
        let alice = resource_token_for(&issuer, "alice").await;
        let mallory = resource_token_for(&issuer, "mallory").await;
        let OpenedSession { messages, mut events, .. } = open_legacy_sse_session(&router, "/owned", Some(&alice)).await;
        let body = serde_json::json!({"jsonrpc": "2.0", "id": "modern", "method": "tools/list", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": crate::mcp::MCP_MODERN_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}})
        .to_string();

        for uri in [messages.clone(), "/mcp/owned/mcp/messages/?session_id=unknown".to_string()] {
            let response = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(&uri)
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .header("authorization", format!("Bearer {mallory}"))
                        .header("mcp-protocol-version", crate::mcp::MCP_MODERN_VERSION)
                        .header("mcp-method", "tools/list")
                        .body(axum::body::Body::from(body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        assert_eq!(next_sse_event(&mut events).await, None, "the session's stream receives nothing");
    }

    #[tokio::test]
    async fn opening_a_legacy_sse_session_authenticates_the_proxy_the_session_belongs_to() {
        use tower::ServiceExt;

        let (router, issuer, _directories) = authorized_proxy_router(&["/owned/sse"]).await;
        let open = |bearer: Option<String>| {
            let mut request = axum::http::Request::builder().uri("/mcp/owned/sse");
            if let Some(bearer) = bearer {
                request = request.header("authorization", format!("Bearer {bearer}"));
            }
            router.clone().oneshot(
                request
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
        };

        let anonymous = open(None).await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let alice = open(Some(resource_token_for(&issuer, "alice").await))
            .await
            .unwrap();
        assert_eq!(alice.status(), StatusCode::OK);
    }

    struct ListStore(Vec<McpProxy>);

    #[async_trait::async_trait]
    impl crate::mcp_proxies::McpProxyStore for ListStore {
        async fn create(
            &self,
            _proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<McpProxy>> {
            Ok(self
                .0
                .iter()
                .find(|p| p.id == id)
                .cloned())
        }
        async fn list_all(&self) -> anyhow::Result<Vec<McpProxy>> {
            Ok(self.0.clone())
        }
        async fn delete(
            &self,
            _id: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn update(
            &self,
            _proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn proxy_at(
        endpoint_path: &str,
        direct_access: bool,
    ) -> McpProxy {
        let mut proxy = McpProxy::new(
            endpoint_path.to_string(),
            String::new(),
            "https://api.example.com".to_string(),
            "openapi: 3.0.0".to_string(),
            "/mcp".to_string(),
            endpoint_path.to_string(),
        );
        proxy.direct_access = direct_access;
        proxy
    }

    #[test]
    fn endpoint_path_matches_only_on_a_segment_boundary() {
        assert!(super::endpoint_path_matches("/foo", "/foo"));
        assert!(super::endpoint_path_matches("/foo/sse", "/foo"));
        assert!(super::endpoint_path_matches("/foo/mcp/messages", "/foo"));
        assert!(super::endpoint_path_matches("/foo/bar", "/foo/"));
        assert!(!super::endpoint_path_matches("/foobar", "/foo"));
        assert!(!super::endpoint_path_matches("/foobar/sse", "/foo"));
        assert!(!super::endpoint_path_matches("/fo", "/foo"));
    }

    #[tokio::test]
    async fn direct_route_serves_a_proxy_with_direct_access() {
        let store = ListStore(vec![proxy_at("/weather", true)]);
        let (proxy, suffix) = super::find_proxy_for_path(&store, "/weather/sse")
            .await
            .expect("served");
        assert_eq!(proxy.endpoint_path, "/weather");
        assert_eq!(suffix, "/sse");
    }

    #[tokio::test]
    async fn direct_route_hides_a_surface_only_proxy_as_not_found() {
        let store = ListStore(vec![proxy_at("/weather", false)]);
        let err = super::find_proxy_for_path(&store, "/weather")
            .await
            .expect_err("a surface-only proxy is not served directly");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert!(!err.1.contains("direct"), "the refusal must not reveal the proxy exists: {}", err.1);
    }

    #[tokio::test]
    async fn direct_route_does_not_let_one_proxy_capture_a_longer_path() {
        let store = ListStore(vec![proxy_at("/foo", true), proxy_at("/foobar", true)]);
        let (proxy, _) = super::find_proxy_for_path(&store, "/foobar/sse")
            .await
            .expect("served");
        assert_eq!(proxy.endpoint_path, "/foobar");
        let store = ListStore(vec![proxy_at("/foo", true)]);
        assert!(
            super::find_proxy_for_path(&store, "/foobar")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn direct_route_prefers_the_longest_matching_endpoint() {
        let store = ListStore(vec![proxy_at("/api", true), proxy_at("/api/weather", true)]);
        let (proxy, suffix) = super::find_proxy_for_path(&store, "/api/weather/sse")
            .await
            .expect("served");
        assert_eq!(proxy.endpoint_path, "/api/weather");
        assert_eq!(suffix, "/sse");
    }

    async fn direct_get(
        proxies: Vec<McpProxy>,
        path: &str,
    ) -> Result<axum::response::Response, (StatusCode, String)> {
        let network: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": {"domain": "gateway.example"}, "webauthn": {"rp_id": "test", "external_origin": "https://gateway.example"},
            "integration": {"types": [], "categories": []}, "listeners": [], "routes": {}
        }))
        .unwrap();
        super::handle_mcp_get(
            Extension(Arc::new(ListStore(proxies))),
            Extension(crate::mcp::sse_server::SseSessionManager::new(None)),
            Extension(Arc::new(network)),
            None,
            axum::http::Method::GET,
            axum::http::HeaderMap::new(),
            axum::extract::OriginalUri(
                format!("/mcp{path}")
                    .parse()
                    .unwrap(),
            ),
            Path(path.to_string()),
        )
        .await
    }

    async fn configured(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("json")["configured"].clone()
    }

    #[tokio::test]
    async fn direct_get_opens_sse_and_reports_a_proxy_with_direct_access() {
        let sse = direct_get(vec![proxy_at("/weather", true)], "/weather/sse")
            .await
            .expect("an SSE session opens");
        assert_eq!(sse.status(), StatusCode::OK);
        let info = direct_get(vec![proxy_at("/weather", true)], "/weather")
            .await
            .expect("info");
        assert_eq!(configured(info).await, serde_json::json!(true));
    }

    #[tokio::test]
    async fn direct_get_neither_opens_sse_nor_reveals_a_surface_only_proxy() {
        let err = direct_get(vec![proxy_at("/weather", false)], "/weather/sse")
            .await
            .expect_err("no SSE session for a surface-only proxy");
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let info = direct_get(vec![proxy_at("/weather", false)], "/weather")
            .await
            .expect("info");
        assert_eq!(configured(info).await, serde_json::json!(false));
    }

    #[derive(Default)]
    struct MemStore(std::sync::Mutex<Vec<McpProxy>>);

    #[async_trait::async_trait]
    impl crate::mcp_proxies::McpProxyStore for MemStore {
        async fn create(
            &self,
            proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            let mut all = self.0.lock().unwrap();
            all.retain(|p| p.id != proxy.id);
            all.push(proxy.clone());
            Ok(())
        }
        async fn get(
            &self,
            id: &str,
        ) -> anyhow::Result<Option<McpProxy>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.id == id)
                .cloned())
        }
        async fn list_all(&self) -> anyhow::Result<Vec<McpProxy>> {
            Ok(self.0.lock().unwrap().clone())
        }
        async fn delete(
            &self,
            id: &str,
        ) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .retain(|p| p.id != id);
            Ok(())
        }
        async fn update(
            &self,
            proxy: &McpProxy,
        ) -> anyhow::Result<()> {
            self.create(proxy).await
        }
    }

    const SPEC: &str = "openapi: 3.0.0\ninfo:\n  title: t\n  version: '1'\npaths:\n  /pets:\n    get:\n      operationId: listPets\n      responses:\n        '200':\n          description: ok\n";

    fn owned(
        id: &str,
        tenant: Option<&str>,
    ) -> McpProxy {
        let mut proxy = proxy_at(&format!("/{id}"), false);
        proxy.id = id.to_string();
        proxy.tenant_id = tenant.map(str::to_string);
        proxy
    }

    fn no_resource_owners() -> Arc<crate::sts::resource_owners::ApplianceResourceOwners> {
        Arc::new(crate::sts::resource_owners::ApplianceResourceOwners::new(
            None,
            None,
            crate::sts::resource_owners::tests::network(),
        ))
    }

    fn store_with(proxies: Vec<McpProxy>) -> Arc<MemStore> {
        Arc::new(MemStore(std::sync::Mutex::new(proxies)))
    }

    fn tenant(id: &str) -> Option<Extension<PatTenantContext>> {
        Some(Extension(PatTenantContext {
            token_id: "agat_test".into(),
            tenant_id: id.into(),
        }))
    }

    fn scope(pattern: &str) -> Option<Extension<PatResourceScope>> {
        Some(Extension(PatResourceScope(Arc::new(Regex::new(pattern).unwrap()))))
    }

    fn open_scope() -> Option<Extension<PatResourceScope>> {
        scope(r"\ATENANT:tenant-a:mcp-proxies:.*\z")
    }

    fn rename(name: &str) -> crate::mcp_proxies::types::UpdateMcpProxyRequest {
        serde_json::from_value(serde_json::json!({ "name": name })).unwrap()
    }

    async fn create(
        store: &Arc<MemStore>,
        body: serde_json::Value,
        context: Option<Extension<PatTenantContext>>,
        scope: Option<Extension<PatResourceScope>>,
    ) -> Result<McpProxy, (StatusCode, String)> {
        super::create_mcp_proxy(
            Extension(store.clone()),
            Extension(Arc::new(super::McpServerManager::new())),
            Extension(None),
            Extension(no_resource_owners()),
            None,
            context,
            scope,
            Json(serde_json::from_value(body).unwrap()),
        )
        .await
        .map(|Json(response)| response.proxy)
    }

    fn create_body(id: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({
            "name": "api", "description": "", "base_url": "https://8.8.8.8/v1",
            "openapi_spec": SPEC, "channel_prefix": "/mcp", "endpoint_path": "/api",
            "direct_access": false,
        });
        if let Some(id) = id {
            body["id"] = serde_json::json!(id);
        }
        body
    }

    #[tokio::test]
    async fn a_tenant_cannot_update_or_delete_an_operators_proxy_it_can_read() {
        let store = store_with(vec![owned("op-1", None)]);
        let manager = Arc::new(super::McpServerManager::new());

        let read =
            super::get_mcp_proxy(Extension(store.clone()), Path("op-1".to_string()), tenant("tenant-a"), open_scope())
                .await;
        assert!(read.is_ok(), "reading an operator's proxy stays allowed so a surface can front it");

        let err = super::update_mcp_proxy(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(no_resource_owners()),
            Path("op-1".to_string()),
            tenant("tenant-a"),
            open_scope(),
            Json(rename("hijacked")),
        )
        .await
        .expect_err("update refused");
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        let err = super::delete_mcp_proxy(
            Extension(store.clone()),
            Extension(manager),
            Extension(None),
            Path("op-1".to_string()),
            tenant("tenant-a"),
            open_scope(),
        )
        .await
        .expect_err("delete refused");
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        let kept = store
            .get("op-1")
            .await
            .unwrap()
            .expect("still there");
        assert_eq!(kept.name, "/op-1", "unchanged");
    }

    #[tokio::test]
    async fn a_tenant_still_manages_its_own_proxy_and_an_operator_still_manages_all() {
        let store =
            store_with(vec![owned("mine", Some("tenant-a")), owned("op-1", None), owned("theirs", Some("tenant-b"))]);
        let manager = Arc::new(super::McpServerManager::new());
        let update = |id: &str, context: Option<Extension<PatTenantContext>>| {
            super::update_mcp_proxy(
                Extension(store.clone()),
                Extension(manager.clone()),
                Extension(None),
                Extension(no_resource_owners()),
                Path(id.to_string()),
                context,
                open_scope(),
                Json(rename("renamed")),
            )
        };

        assert!(
            update("mine", tenant("tenant-a"))
                .await
                .is_ok()
        );
        assert_eq!(
            update("theirs", tenant("tenant-a"))
                .await
                .expect_err("other tenant")
                .0,
            StatusCode::NOT_FOUND
        );
        assert!(
            super::update_mcp_proxy(
                Extension(store.clone()),
                Extension(manager.clone()),
                Extension(None),
                Extension(no_resource_owners()),
                Path("op-1".to_string()),
                None,
                None,
                Json(rename("renamed")),
            )
            .await
            .is_ok(),
            "an appliance-wide caller is unaffected"
        );
        assert!(
            super::delete_mcp_proxy(
                Extension(store.clone()),
                Extension(manager),
                Extension(None),
                Path("mine".to_string()),
                tenant("tenant-a"),
                open_scope(),
            )
            .await
            .is_ok()
        );
        assert!(
            store
                .get("mine")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_caller_chosen_id_is_used_and_confined_by_the_scope() {
        let store = store_with(vec![]);
        let prefixed = scope(r"\ATENANT:tenant-a:mcp-proxies:boris-.*\z");

        let proxy = create(&store, create_body(Some("boris-acct-proj-api")), tenant("tenant-a"), prefixed.clone())
            .await
            .expect("created");
        assert_eq!(proxy.id, "boris-acct-proj-api");
        assert_eq!(proxy.tenant_id.as_deref(), Some("tenant-a"));
        assert!(!proxy.direct_access);

        let err = create(&store, create_body(None), tenant("tenant-a"), prefixed.clone())
            .await
            .expect_err("a minted UUID is outside a prefixed scope");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let err = create(&store, create_body(Some("other-api")), tenant("tenant-a"), prefixed)
            .await
            .expect_err("an id outside the prefix");
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        let minted = create(&store, create_body(None), None, None)
            .await
            .expect("no id still mints one");
        assert!(uuid::Uuid::parse_str(&minted.id).is_ok());
    }

    #[tokio::test]
    async fn a_caller_chosen_id_cannot_replace_an_existing_proxy() {
        let store = store_with(vec![owned("op-1", None)]);
        let err = create(&store, create_body(Some("op-1")), tenant("tenant-a"), open_scope())
            .await
            .expect_err("taken");
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(
            err.1
                .contains("already exists"),
            "{}",
            err.1
        );
        let kept = store
            .get("op-1")
            .await
            .unwrap()
            .expect("kept");
        assert_eq!(kept.tenant_id, None, "the operator's record is untouched");
    }

    #[tokio::test]
    async fn a_caller_chosen_id_that_is_not_a_plain_name_is_refused() {
        let store = store_with(vec![]);
        for bad in ["", "../escape", "a/b", "a.b", "TENANT:x", "-lead", &"x".repeat(129)] {
            let err = create(&store, create_body(Some(bad)), None, None)
                .await
                .expect_err(bad);
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        assert!(
            store
                .list_all()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(super::is_valid_mcp_proxy_id("0f8fad5b-d9cb-469f-a165-70867728950e"), "a UUID is valid");
        assert!(super::is_valid_mcp_proxy_id(&"x".repeat(128)));
    }

    #[tokio::test]
    async fn a_proxy_may_declare_only_its_own_resource() {
        let store = store_with(vec![]);
        let mut body = create_body(Some("foreign"));
        body["mcp_http"] = serde_json::json!({"authorization": {"resource": "https://gw.example/b", "scopes": []}});
        assert_eq!(
            create(&store, body, None, None)
                .await
                .expect_err("another endpoint's URL")
                .0,
            StatusCode::BAD_REQUEST
        );

        let mut body = create_body(Some("own"));
        body["mcp_http"] =
            serde_json::json!({"authorization": {"resource": "https://gw.example/mcp/api", "scopes": []}});
        create(&store, body, None, None)
            .await
            .expect("its own URL");

        // Moving the proxy keeps the stored resource, which then names a path
        // it no longer serves.
        let err = super::update_mcp_proxy(
            Extension(store.clone()),
            Extension(Arc::new(super::McpServerManager::new())),
            Extension(None),
            Extension(no_resource_owners()),
            Path("own".to_string()),
            None,
            None,
            Json(serde_json::from_value(serde_json::json!({ "endpoint_path": "/moved" })).unwrap()),
        )
        .await
        .expect_err("moved away from its resource");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    /// Every answer that returns an MCP Proxy carries its `grant_pin`, the
    /// value a surface save sends to pin a grant binding to the proxy as it
    /// is: create, update, get and list. An update that changes what the pin
    /// covers, the name among them, answers the new pin.
    #[tokio::test]
    async fn every_answer_with_an_mcp_proxy_carries_its_grant_pin() {
        let store = store_with(vec![]);
        let manager = Arc::new(super::McpServerManager::new());
        let Json(created) = super::create_mcp_proxy(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(no_resource_owners()),
            None,
            None,
            None,
            Json(serde_json::from_value(create_body(Some("drive"))).unwrap()),
        )
        .await
        .expect("created");
        let pin = created.proxy.grant_pin();
        let answered = serde_json::to_value(&created).unwrap();
        assert_eq!(
            (answered["id"].clone(), answered["grant_pin"].clone()),
            (serde_json::json!("drive"), serde_json::json!(pin))
        );

        let Json(updated) = super::update_mcp_proxy(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(no_resource_owners()),
            Path("drive".to_string()),
            None,
            None,
            Json(serde_json::from_value(serde_json::json!({"name": "Drive, renamed"})).unwrap()),
        )
        .await
        .expect("updated");
        let renamed = serde_json::to_value(&updated).unwrap()["grant_pin"].clone();
        assert_ne!(renamed, serde_json::json!(pin), "the name is part of the pin");
        assert_eq!(renamed, serde_json::json!(updated.proxy.grant_pin()));

        let Json(read) = super::get_mcp_proxy(Extension(store.clone()), Path("drive".to_string()), None, None)
            .await
            .expect("read");
        assert_eq!(serde_json::to_value(&read).unwrap()["grant_pin"], renamed);
        let Json(listed) = super::list_mcp_proxies(Extension(store.clone()), None, None)
            .await
            .expect("listed");
        let listed = serde_json::to_value(&listed).unwrap();
        assert_eq!((listed[0]["id"].clone(), listed[0]["grant_pin"].clone()), (serde_json::json!("drive"), renamed));
    }

    /// A method override is found, in any case, in a spec that loads: a
    /// header parameter named a method override header, and a query parameter
    /// or a request body field named `_method` or a method override header.
    /// Another header, a path parameter of such a name, a header named
    /// `_method`, and a spec that does not load are not one.
    #[tokio::test]
    async fn a_method_override_is_found_among_a_tools_headers_query_and_body() {
        let with = |name: &str, location: &str| {
            let mut proxy = owned("drive", None);
            proxy.openapi_spec = serde_json::json!({
                "openapi": "3.0.0", "info": {"title": "Drive", "version": "1"},
                "paths": {"/files/{id}": {"get": {"operationId": "search_files",
                    "parameters": [
                        {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                        {"name": name, "in": location, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Files"}}}}}
            })
            .to_string();
            proxy
        };
        let with_body_field = |name: &str, media_type: &str| {
            let mut proxy = owned("drive", None);
            proxy.openapi_spec = serde_json::json!({
                "openapi": "3.0.0", "info": {"title": "Drive", "version": "1"},
                "paths": {"/files": {"post": {"operationId": "create_file",
                    "requestBody": {"content": {media_type: {"schema": {"type": "object",
                        "properties": {name: {"type": "string"}}}}}},
                    "responses": {"200": {"description": "File"}}}}}
            })
            .to_string();
            proxy
        };
        for (name, location) in [
            ("X-HTTP-Method-Override", "header"),
            ("x-http-method", "header"),
            ("X-METHOD-OVERRIDE", "header"),
            ("_method", "query"),
            ("_METHOD", "query"),
            ("X-HTTP-Method-Override", "query"),
        ] {
            assert!(super::spec_sends_a_method_override(&with(name, location)).await, "{name} in {location}");
        }
        for media_type in ["application/x-www-form-urlencoded", "application/json"] {
            for name in ["_method", "X-HTTP-Method"] {
                assert!(
                    super::spec_sends_a_method_override(&with_body_field(name, media_type)).await,
                    "{name} in a {media_type} body"
                );
            }
        }
        for (name, location) in [("X-Request-Reason", "header"), ("_method", "header"), ("method", "query")] {
            assert!(!super::spec_sends_a_method_override(&with(name, location)).await, "{name} in {location}");
        }
        assert!(
            !super::spec_sends_a_method_override(&with_body_field("title", "application/json")).await,
            "another body field"
        );
        let mut unloadable = owned("drive", None);
        unloadable.openapi_spec = "X-HTTP-Method-Override: [".into();
        assert!(!super::spec_sends_a_method_override(&unloadable).await, "a spec that does not load sends nothing");
    }

    fn legacy_incompatible_spec() -> String {
        serde_json::json!({
            "openapi": "3.1.0", "info": {"title": "Resources", "version": "1.0"},
            "paths": {"/filter": {"post": {"operationId": "filter", "requestBody": {"required": true,
                "content": {"application/json": {"schema": {
                    "$id": "https://schemas.example/filter", "type": "object",
                    "$defs": {"Proof": {"type": "string"}}, "properties": {"proof": {"$ref": "#/$defs/Proof"}}
                }}}
            }, "responses": {"200": {"description": "OK"}}}}}
        })
        .to_string()
    }

    #[tokio::test]
    async fn create_and_update_warn_when_the_legacy_catalog_is_unavailable() {
        let legacy_incompatible = legacy_incompatible_spec();
        let store = store_with(vec![]);
        let manager = Arc::new(super::McpServerManager::new());
        let mut body = create_body(Some("schema-api"));
        body["openapi_spec"] = serde_json::json!(legacy_incompatible);
        let Json(created) = super::create_mcp_proxy(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(no_resource_owners()),
            None,
            None,
            None,
            Json(serde_json::from_value(body).unwrap()),
        )
        .await
        .expect("created with a modern-only catalog");
        assert_eq!(created.warnings.len(), 1);
        assert!(created.warnings[0].contains(crate::mcp::MCP_LEGACY_VERSION), "{:?}", created.warnings);
        assert_eq!(serde_json::to_value(&created).unwrap()["warnings"], serde_json::json!(created.warnings));
        assert!(
            store
                .get("schema-api")
                .await
                .unwrap()
                .is_some()
        );

        let update = |spec: &str| {
            super::update_mcp_proxy(
                Extension(store.clone()),
                Extension(manager.clone()),
                Extension(None),
                Extension(no_resource_owners()),
                Path("schema-api".to_string()),
                None,
                None,
                Json(serde_json::from_value(serde_json::json!({ "openapi_spec": spec })).unwrap()),
            )
        };
        let Json(fixed) = update(SPEC)
            .await
            .expect("updated");
        assert!(fixed.warnings.is_empty());
        assert!(
            !serde_json::to_value(&fixed)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("warnings")
        );
        let Json(broken) = update(&legacy_incompatible)
            .await
            .expect("updated");
        assert_eq!(broken.warnings, created.warnings);

        let rename = |name: &str| {
            super::update_mcp_proxy(
                Extension(store.clone()),
                Extension(manager.clone()),
                Extension(None),
                Extension(no_resource_owners()),
                Path("schema-api".to_string()),
                None,
                None,
                Json(serde_json::from_value(serde_json::json!({ "name": name })).unwrap()),
            )
        };
        let Json(renamed) = rename("Renamed")
            .await
            .expect("renamed without a reload");
        assert_eq!(renamed.proxy.name, "Renamed");
        assert_eq!(renamed.warnings, created.warnings);

        let failed = update("openapi: [unclosed")
            .await
            .expect_err("an unparseable spec fails the rebuild");
        assert_eq!(failed.0, StatusCode::BAD_REQUEST);
        let Json(after_failure) = rename("After failure")
            .await
            .expect("renamed without a reload");
        assert_eq!(after_failure.warnings, created.warnings);

        let Json(restored) = update(SPEC)
            .await
            .expect("legacy catalog restored");
        assert!(restored.warnings.is_empty());
        let Json(renamed_again) = rename("Renamed again")
            .await
            .expect("renamed without a reload");
        assert!(
            renamed_again
                .warnings
                .is_empty()
        );
    }

    async fn create_with_manager(
        store: &Arc<MemStore>,
        manager: &Arc<super::McpServerManager>,
        body: serde_json::Value,
    ) -> super::McpProxyWriteResponse {
        let Json(created) = super::create_mcp_proxy(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(no_resource_owners()),
            None,
            None,
            None,
            Json(serde_json::from_value(body).unwrap()),
        )
        .await
        .expect("created");
        created
    }

    async fn discover_proxy(
        store: &Arc<MemStore>,
        manager: &Arc<super::McpServerManager>,
        proxy_id: &str,
    ) -> Result<Vec<String>, (StatusCode, String)> {
        let Json(response) = super::discover_mcp_tools(
            Extension(store.clone()),
            Extension(manager.clone()),
            Extension(None),
            Extension(None),
            None,
            None,
            Json(DiscoverMcpToolsRequest {
                mcp_proxy_id: Some(proxy_id.to_string()),
                target_endpoint: None,
                target_auth: None,
                surface_id: None,
            }),
        )
        .await?;
        Ok(response
            .tools
            .into_iter()
            .map(|tool| tool.name)
            .collect())
    }

    struct SurfaceStore(Vec<crate::config::agent_surface::AgentSurface>);

    #[async_trait::async_trait]
    impl crate::surfaces::AgentSurfaceStore for SurfaceStore {
        async fn get_checked(
            &self,
            surface_id: &str,
        ) -> anyhow::Result<Option<crate::config::agent_surface::AgentSurface>> {
            self.get(surface_id).await
        }

        async fn save(
            &self,
            _surface: &crate::config::agent_surface::AgentSurface,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn get(
            &self,
            surface_id: &str,
        ) -> anyhow::Result<Option<crate::config::agent_surface::AgentSurface>> {
            Ok(self
                .0
                .iter()
                .find(|surface| surface.surface_id == surface_id)
                .cloned())
        }

        async fn list_all(&self) -> anyhow::Result<Vec<crate::config::agent_surface::AgentSurface>> {
            Ok(self.0.clone())
        }

        async fn delete(
            &self,
            _surface_id: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn saved_surface(
        protocol: &str,
        endpoint: &str,
        tenant_id: Option<&str>,
    ) -> crate::config::agent_surface::AgentSurface {
        let mut surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "surface_id": "local-mcp", "name": "Local MCP",
            "access_point": {"listen_address": "https://gateway.example", "route": "/mcp", "protocol": protocol},
            "target": {"endpoint": endpoint}
        }))
        .unwrap();
        surface.tenant_id = tenant_id.map(ToOwned::to_owned);
        surface
    }

    async fn discover_with_surfaces(
        surfaces: Vec<crate::config::agent_surface::AgentSurface>,
        request: serde_json::Value,
        context: Option<PatTenantContext>,
    ) -> Result<Vec<String>, (StatusCode, String)> {
        let surface_store: Arc<dyn crate::surfaces::AgentSurfaceStore> = Arc::new(SurfaceStore(surfaces));
        let Json(response) = super::discover_mcp_tools(
            Extension(store_with(vec![])),
            Extension(Arc::new(super::McpServerManager::new())),
            Extension(None),
            Extension(Some(surface_store)),
            context.map(Extension),
            None,
            Json(serde_json::from_value(request).unwrap()),
        )
        .await?;
        Ok(response
            .tools
            .into_iter()
            .map(|tool| tool.name)
            .collect())
    }

    const LOCAL_TOOLS: &str = r#"{"jsonrpc":"2.0","id":"x","result":{"tools":[{"name":"local_tool"}]}}"#;

    #[tokio::test]
    async fn tool_discovery_reaches_a_saved_surface_loopback_target_it_refuses_by_url() {
        let target = crate::component_tests::helpers::MockServer::start_with_response(LOCAL_TOOLS).await;
        let surfaces = vec![saved_surface("mcp", &target.url(), None)];

        assert_eq!(
            discover_with_surfaces(surfaces.clone(), serde_json::json!({"surface_id": "local-mcp"}), None)
                .await
                .unwrap(),
            vec!["local_tool".to_string()]
        );
        assert_eq!(
            discover_with_surfaces(
                surfaces.clone(),
                serde_json::json!({"surface_id": "local-mcp", "target_endpoint": format!(" {} ", target.url())}),
                None
            )
            .await
            .unwrap(),
            vec!["local_tool".to_string()]
        );

        let requests_before = target
            .request_count
            .load(std::sync::atomic::Ordering::SeqCst);
        let refused = discover_with_surfaces(surfaces, serde_json::json!({"target_endpoint": target.url()}), None)
            .await
            .unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(
            refused
                .1
                .starts_with("Invalid MCP target endpoint")
        );
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            requests_before
        );
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_refuses_an_unsaved_target_without_dialing_it() {
        let target = crate::component_tests::helpers::MockServer::start_with_response(LOCAL_TOOLS).await;
        let error = discover_with_surfaces(
            vec![saved_surface("mcp", &target.url(), None)],
            serde_json::json!({"surface_id": "local-mcp", "target_endpoint": "http://127.0.0.1:1/other"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            (
                StatusCode::CONFLICT,
                "The Target differs from the saved surface. Save the surface to discover its tools.".to_string()
            )
        );
        assert_eq!(
            target
                .request_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_refuses_hidden_missing_non_mcp_fabric_and_metadata_targets() {
        let context = PatTenantContext {
            token_id: "token-a".to_string(),
            tenant_id: "tenant-a".to_string(),
        };
        let cases = [
            (saved_surface("mcp", "https://tools.example/mcp", Some("tenant-b")), "local-mcp", Some(context.clone())),
            (saved_surface("mcp", "https://tools.example/mcp", None), "other", None),
            (saved_surface("a2a", "https://tools.example/a2a", None), "local-mcp", None),
            (saved_surface("mcp", "fabric://gw/surface", None), "local-mcp", None),
            (saved_surface("mcp", "http://169.254.169.254/latest/meta-data", None), "local-mcp", None),
        ];
        let expected = [
            (StatusCode::NOT_FOUND, "Surface not found"),
            (StatusCode::NOT_FOUND, "Surface not found"),
            (StatusCode::BAD_REQUEST, "Tool discovery needs an MCP surface"),
            (StatusCode::BAD_REQUEST, "Tool discovery is not supported for fabric:// MCP targets"),
            (StatusCode::BAD_REQUEST, "Invalid MCP target endpoint"),
        ];
        for ((surface, surface_id, context), (status, message)) in cases
            .into_iter()
            .zip(expected)
        {
            assert_eq!(
                discover_with_surfaces(vec![surface], serde_json::json!({"surface_id": surface_id}), context)
                    .await
                    .unwrap_err(),
                (status, message.to_string())
            );
        }
    }

    /// An MCP server on 127.0.0.1 answering every POST with [`LOCAL_TOOLS`], with `key` in the
    /// key header of Response authentication when given, counting every request.
    async fn keyed_tools_server(key: Option<&'static str>) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        keyed_tools_server_with_notification_key(key, key).await
    }

    /// [`keyed_tools_server`] whose answer to `notifications/initialized` carries
    /// `notification_key` instead.
    async fn keyed_tools_server_with_notification_key(
        key: Option<&'static str>,
        notification_key: Option<&'static str>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::response::IntoResponse;
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let app = axum::Router::new().fallback(move |body: String| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let key = if body.contains("notifications/initialized") {
                notification_key
            } else {
                key
            };
            async move {
                let mut response =
                    ([(axum::http::header::CONTENT_TYPE, "application/json")], LOCAL_TOOLS).into_response();
                if let Some(key) = key {
                    response.headers_mut().insert(
                        axum::http::HeaderName::from_static("x-agent-key"),
                        axum::http::HeaderValue::from_static(key),
                    );
                }
                response
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, requests)
    }

    /// Discovers the tools of the saved surface `local-mcp` on `endpoint` with `response_auth`,
    /// whose secrets hold the key of [`crate::proxy::response_auth::api_key_bravo`].
    async fn discover_with_response_auth(
        endpoint: &str,
        response_auth: serde_json::Value,
    ) -> Result<Vec<String>, (StatusCode, String)> {
        let mut surface = saved_surface("mcp", endpoint, None);
        surface.target.response_auth = serde_json::from_value(response_auth).unwrap();
        let surface_store: Arc<dyn crate::surfaces::AgentSurfaceStore> = Arc::new(SurfaceStore(vec![surface]));
        let (_dir, secrets) = crate::proxy::response_auth::bravo_key_store().await;
        let Json(response) = super::discover_mcp_tools(
            Extension(store_with(vec![])),
            Extension(Arc::new(super::McpServerManager::new())),
            Extension(Some(secrets)),
            Extension(Some(surface_store)),
            None,
            None,
            Json(serde_json::from_value(serde_json::json!({"surface_id": "local-mcp"})).unwrap()),
        )
        .await?;
        Ok(response
            .tools
            .into_iter()
            .map(|tool| tool.name)
            .collect())
    }

    const DISCOVERY_REFUSED: &str =
        "The Target's response was refused: it failed the surface's Response authentication";

    #[tokio::test]
    async fn tool_discovery_by_surface_lists_the_tools_of_a_target_whose_responses_carry_the_key() {
        let (endpoint, _) = keyed_tools_server(Some(crate::proxy::response_auth::BRAVO_KEY)).await;
        assert_eq!(
            discover_with_response_auth(&endpoint, crate::proxy::response_auth::api_key_bravo()).await,
            Ok(vec!["local_tool".to_string()])
        );
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_refuses_a_target_response_without_the_key() {
        for key in [None, Some("another-key")] {
            let (endpoint, _) = keyed_tools_server(key).await;
            assert_eq!(
                discover_with_response_auth(&endpoint, crate::proxy::response_auth::api_key_bravo()).await,
                Err((StatusCode::BAD_GATEWAY, DISCOVERY_REFUSED.to_string())),
                "{key:?}"
            );
        }
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_refuses_a_target_whose_initialized_notification_answer_lacks_the_key() {
        let (endpoint, _) =
            keyed_tools_server_with_notification_key(Some(crate::proxy::response_auth::BRAVO_KEY), None).await;
        assert_eq!(
            discover_with_response_auth(&endpoint, crate::proxy::response_auth::api_key_bravo()).await,
            Err((StatusCode::BAD_GATEWAY, DISCOVERY_REFUSED.to_string()))
        );
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_refuses_mtls_it_cannot_use_without_dialing_the_target() {
        let (endpoint, requests) = keyed_tools_server(None).await;
        let https = endpoint.replacen("http://", "https://", 1);
        for target in [endpoint.as_str(), https.as_str()] {
            assert_eq!(
                discover_with_response_auth(target, crate::proxy::response_auth::pinned_bravo()).await,
                Err((StatusCode::BAD_GATEWAY, DISCOVERY_REFUSED.to_string())),
                "{target}"
            );
        }
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn tool_discovery_by_surface_lists_its_mcp_proxy_target() {
        let error = discover_with_surfaces(
            vec![saved_surface("mcp", "proxy://missing-api", None)],
            serde_json::json!({"surface_id": "local-mcp"}),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error, (StatusCode::NOT_FOUND, "MCP Proxy not found".to_string()));
    }

    #[tokio::test]
    async fn tool_discovery_lists_a_modern_only_proxy_from_its_modern_catalog() {
        let store = store_with(vec![]);
        let manager = Arc::new(super::McpServerManager::new());
        let mut body = create_body(Some("schema-api"));
        body["openapi_spec"] = serde_json::json!(legacy_incompatible_spec());
        let created = create_with_manager(&store, &manager, body).await;
        assert_eq!(created.warnings.len(), 1);
        assert!(
            manager
                .get_server("schema-api")
                .await
                .is_none()
        );
        assert_eq!(
            discover_proxy(&store, &manager, "schema-api")
                .await
                .unwrap(),
            vec!["filter".to_string()]
        );

        manager
            .remove_server("schema-api")
            .await;
        assert_eq!(
            discover_proxy(&store, &manager, "schema-api")
                .await
                .unwrap(),
            vec!["filter".to_string()]
        );
        assert!(
            manager
                .get_server("schema-api")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn tool_discovery_lists_a_legacy_capable_proxy_and_rejects_an_unknown_one() {
        let store = store_with(vec![]);
        let manager = Arc::new(super::McpServerManager::new());
        let created = create_with_manager(&store, &manager, create_body(Some("pets-api"))).await;
        assert!(created.warnings.is_empty());
        assert!(
            manager
                .get_server("pets-api")
                .await
                .is_some()
        );
        assert_eq!(
            discover_proxy(&store, &manager, "pets-api")
                .await
                .unwrap(),
            vec!["listPets".to_string()]
        );

        let error = discover_proxy(&store, &manager, "missing-api")
            .await
            .unwrap_err();
        assert_eq!(error.0, StatusCode::NOT_FOUND);
    }

    #[test]
    fn remote_tool_discovery_returns_sorted_tools_with_description_and_read_only_hint() {
        let response = serde_json::json!({"jsonrpc": "2.0", "id": "tools-list", "result": {"tools": [
            {"name": "write_note", "annotations": {"readOnlyHint": false}},
            {"name": "search", "description": "Search the index", "annotations": {"readOnlyHint": true}},
            {"name": 7},
            {"description": "nameless"},
            {"name": "audit", "description": 3, "annotations": {"readOnlyHint": "yes"}}
        ]}});
        assert_eq!(
            tools_from_list_response(&response).unwrap(),
            vec![
                DiscoverMcpTool {
                    name: "audit".to_string(),
                    description: None,
                    read_only: None
                },
                DiscoverMcpTool {
                    name: "search".to_string(),
                    description: Some("Search the index".to_string()),
                    read_only: Some(true),
                },
                DiscoverMcpTool {
                    name: "write_note".to_string(),
                    description: None,
                    read_only: Some(false)
                },
            ]
        );
        assert_eq!(
            serde_json::to_value(&tools_from_list_response(&response).unwrap()[0]).unwrap(),
            serde_json::json!({"name": "audit"})
        );
    }

    #[test]
    fn remote_tool_discovery_rejects_a_response_without_a_tool_list() {
        for response in [
            serde_json::json!({"jsonrpc": "2.0", "id": "tools-list", "result": {}}),
            serde_json::json!({"jsonrpc": "2.0", "id": "tools-list", "result": {"tools": {"name": "x"}}}),
        ] {
            assert_eq!(
                tools_from_list_response(&response).unwrap_err(),
                (StatusCode::BAD_GATEWAY, "MCP server returned an invalid tools/list response".to_string())
            );
        }
    }

    #[tokio::test]
    async fn a_managed_by_label_is_kept_trimmed_and_cleared_on_request() {
        let store = store_with(vec![]);
        let mut body = create_body(Some("boris-a-api"));
        body["managed_by"] = serde_json::json!("  Boris ");
        let proxy = create(&store, body, None, None)
            .await
            .expect("created");
        assert_eq!(proxy.managed_by.as_deref(), Some("Boris"));

        let manager = Arc::new(super::McpServerManager::new());
        let update = |body: serde_json::Value| {
            super::update_mcp_proxy(
                Extension(store.clone()),
                Extension(manager.clone()),
                Extension(None),
                Extension(no_resource_owners()),
                Path("boris-a-api".to_string()),
                None,
                None,
                Json(serde_json::from_value(body).unwrap()),
            )
        };
        let Json(kept) = update(serde_json::json!({ "name": "renamed" }))
            .await
            .expect("updated");
        assert_eq!(
            kept.proxy
                .managed_by
                .as_deref(),
            Some("Boris"),
            "absent keeps the label"
        );
        let Json(cleared) = update(serde_json::json!({ "managed_by": "" }))
            .await
            .expect("cleared");
        assert_eq!(cleared.proxy.managed_by, None);
        assert!(
            !serde_json::to_value(&cleared)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("managed_by")
        );

        let mut bad = create_body(Some("boris-b-api"));
        bad["managed_by"] = serde_json::json!("x".repeat(65));
        assert_eq!(
            create(&store, bad, None, None)
                .await
                .expect_err("too long")
                .0,
            StatusCode::BAD_REQUEST
        );
        let mut bad = create_body(Some("boris-c-api"));
        bad["managed_by"] = serde_json::json!("Bo\nris");
        assert_eq!(
            create(&store, bad, None, None)
                .await
                .expect_err("control char")
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn stored_and_requested_proxies_default_to_direct_access() {
        let stored: McpProxy = serde_json::from_value(serde_json::json!({
            "id": "p1", "name": "p1", "description": "", "base_url": "https://api.example.com",
            "openapi_spec": "openapi: 3.0.0", "status": "active", "channel_prefix": "/mcp",
            "endpoint_path": "/p1", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        }))
        .expect("a record written before direct_access existed still loads");
        assert!(stored.direct_access, "existing proxies keep their direct route");
        let request: crate::mcp_proxies::types::CreateMcpProxyRequest = serde_json::from_value(serde_json::json!({
            "name": "p", "description": "", "base_url": "https://api.example.com",
            "openapi_spec": "openapi: 3.0.0", "channel_prefix": "/mcp", "endpoint_path": "/p"
        }))
        .expect("a request without direct_access is valid");
        assert_eq!(request.direct_access, None);
    }
}
