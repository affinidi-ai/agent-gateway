//! Protocol-agnostic extension inspection and utility functions
//!
//! This module contains functions that work across multiple messaging protocols
//! (A2A, MCP, UCP, ACP, etc.) for inspecting extensions, validating messages,
//! and resolving secret references.

use crate::{channel_debug, channel_error};
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::Value as JsonValue;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

use crate::config::GatewayConfig;

/// Context for extension inspection operations
///
/// Step 7 (extension inspection) is inspection/logging only — it does not
/// validate payloads against the identity rules engine.  Validation of
/// `agent-identity/v1` happens later in Step 12
/// (`resolve_protected_agent_identity`).
pub struct ExtensionInspectionContext<'a> {
    pub config: &'a GatewayConfig,
    pub channel_name: &'a str,
    pub surface: &'a crate::config::agent_surface::AgentSurface,
    pub rules_engine: &'a Option<Arc<crate::proxy::RulesEngine>>,
    /// Identity selector — used to compute agent identity (hash + DID) on the
    /// inbound request path when identity extraction is enabled.
    pub identity_selector: &'a Option<Arc<crate::identity::IdentitySelector>>,
    /// True only after configured source authentication has successfully resolved.
    pub source_authenticated: bool,
    pub metrics_store: &'a Option<Arc<crate::metrics::MetricsStore>>,
    pub ws_state: &'a Option<Arc<crate::server::WsState>>,
    /// The receivers a caller's presentation must name: the Access Point's origins.
    pub receivers: &'a crate::identity::ExpectedReceivers,
}

/// The fixed text a non-MCP request is refused with when an identity
/// presentation it carries names no receiver of this gateway, was already
/// used, or has no replay key.
pub const PRESENTATION_RECEIVER_REFUSED: &str = "Invalid identity presentation";

/// Why an identity binding presentation was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingVpError {
    /// A short diagnostic, never the signed presentation.
    pub detail: String,
    /// Set when the presentation refuses the request rather than leaving it
    /// without a binding.
    pub refusal: Option<crate::identity::ssi::vp_replay::PresentationRefusal>,
    /// Set when the presentation is valid but carries credentials the gateway cannot pass on, which
    /// leaves the request without a binding on every protocol: the proofs of the presentations
    /// verified, which the request has still used.
    pub cannot_pass_on: Option<crate::identity::ssi::vp_replay::Presented>,
}

impl From<String> for BindingVpError {
    fn from(detail: String) -> Self {
        Self {
            detail,
            refusal: None,
            cannot_pass_on: None,
        }
    }
}

impl std::fmt::Display for BindingVpError {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// What the identity presentations in an MCP request's metadata give once verified.
#[derive(Clone, Debug, Default)]
pub struct McpPresentations {
    /// `None` when the request carries no presentation, or one the gateway cannot pass on.
    pub binding: Option<crate::surface_context::IdentityBindingContext>,
    /// The proofs of every presentation verified, whether or not it gives a binding.
    pub presented: crate::identity::ssi::vp_replay::Presented,
}

/// Context for response extension inspection operations
pub struct ResponseExtensionInspectionContext<'a> {
    pub config: &'a GatewayConfig,
    pub channel_name: &'a str,
    pub surface: &'a crate::config::agent_surface::AgentSurface,
    pub response_rules_engine: &'a Option<Arc<crate::proxy::RulesEngine>>,
    pub metrics_store: &'a Option<Arc<crate::metrics::MetricsStore>>,
    /// The answer's identity presentation was verified and its issuer trusted,
    /// so its credential extension is not checked against the raw-payload rules.
    pub verified_presentation: bool,
}

/// What the custom-metadata helpers of a request resolve against. Production code builds it
/// only with [`Self::for_surface`], so every injection site holds `$SECRET:` helpers to the
/// surface's tenant.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(test, derive(Default))]
pub struct MetadataRuntimeContext<'a> {
    request_id: Option<&'a str>,
    surface_id: Option<&'a str>,
    tenancy: crate::tenancy::SurfaceTenancy<'a>,
}

impl<'a> MetadataRuntimeContext<'a> {
    /// The context of request `request_id` on `surface`, held to the surface's tenant under the
    /// configured `tenant_credential_isolation` mode.
    pub fn for_surface(
        surface: &'a crate::config::agent_surface::AgentSurface,
        request_id: Option<&'a str>,
    ) -> Self {
        Self {
            request_id,
            surface_id: Some(surface.surface_id.as_str()),
            tenancy: crate::tenancy::SurfaceTenancy::configured(surface.tenant_id.as_deref()),
        }
    }
}

/// The secret id a whole-string `$SECRET:<id>` custom-metadata helper names.
pub(crate) fn secret_helper_id(value: &str) -> Option<&str> {
    value.strip_prefix("$SECRET:")
}

/// Recursively resolve custom-metadata value helpers in a JSON value.
///
/// Supported whole-string helpers:
/// * `$SECRET:secret_id` — resolved via the secrets store.
/// * `$TIMESTAMP` — UTC RFC3339 timestamp at injection time.
/// * `$REQUEST_ID` — request/trace id for this injection seam.
/// * `$SURFACE_ID` — Agent Surface config id.
pub fn resolve_metadata_references<'a>(
    value: &'a JsonValue,
    secrets_store: &'a Option<Arc<dyn crate::secrets::SecretsStore>>,
    channel_name: &'a str,
    runtime: MetadataRuntimeContext<'a>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<JsonValue>> + Send + 'a>> {
    Box::pin(async move {
        match value {
            JsonValue::String(s) => {
                if let Some(secret_id_ref) = secret_helper_id(s) {
                    let store = secrets_store
                        .as_ref()
                        .ok_or_else(|| {
                            anyhow::anyhow!("Secret reference {} found but secrets store is not configured", s)
                        })?;
                    let not_found = || anyhow::anyhow!("Secret with secret_id '{}' not found", secret_id_ref);
                    let secret = store
                        .get_by_secret_id(secret_id_ref)
                        .await?
                        .ok_or_else(not_found)?;

                    let tenancy = runtime.tenancy;
                    let secret_tenant = secret.tenant_id.as_deref();
                    if tenancy.tenant_id.is_some()
                        && !crate::tenancy::can_reference_with_rule(tenancy.tenant_id, secret_tenant, tenancy.mode)
                    {
                        warn!(
                            channel = channel_name,
                            secret_id = secret_id_ref,
                            "Refusing custom metadata secret outside the surface's tenant"
                        );
                        return Err(not_found());
                    }
                    if crate::tenancy::breaks_tenant_isolation(tenancy.tenant_id, secret_tenant) {
                        warn!(
                            channel = channel_name,
                            secret_id = secret_id_ref,
                            tenant_id = ?tenancy.tenant_id,
                            "Custom metadata secret is appliance-wide on a tenant surface; refused once tenant_credential_isolation is enforce"
                        );
                    }

                    debug!(channel = channel_name, secret_id = secret_id_ref, "Resolved secret reference");

                    Ok(JsonValue::String(secret.value))
                } else if s == "$TIMESTAMP" {
                    Ok(JsonValue::String(chrono::Utc::now().to_rfc3339()))
                } else if s == "$REQUEST_ID" {
                    Ok(runtime
                        .request_id
                        .map(|v| JsonValue::String(v.to_string()))
                        .unwrap_or_else(|| value.clone()))
                } else if s == "$SURFACE_ID" {
                    Ok(runtime
                        .surface_id
                        .map(|v| JsonValue::String(v.to_string()))
                        .unwrap_or_else(|| value.clone()))
                } else {
                    Ok(value.clone())
                }
            }
            JsonValue::Array(arr) => {
                let mut resolved_arr = Vec::new();
                for item in arr {
                    resolved_arr.push(resolve_metadata_references(item, secrets_store, channel_name, runtime).await?);
                }
                Ok(JsonValue::Array(resolved_arr))
            }
            JsonValue::Object(obj) => {
                let mut resolved_obj = serde_json::Map::new();
                for (key, val) in obj {
                    resolved_obj.insert(
                        key.clone(),
                        resolve_metadata_references(val, secrets_store, channel_name, runtime).await?,
                    );
                }
                Ok(JsonValue::Object(resolved_obj))
            }
            _ => Ok(value.clone()),
        }
    })
}

/// Inspect extensions in message body for multiple protocols (A2A, MCP, UCP, ACP, etc.)
/// Returns Ok(Some(IdentityResult)) if validation passes and agent identity is resolved (hash + DID),
/// Ok(None) if validation passes without identity,
/// or Err(Response) with error if validation fails
#[allow(clippy::result_large_err)] // FIXME: Response is not an error
pub async fn inspect_message_extensions(
    body_bytes: &[u8],
    ctx: &ExtensionInspectionContext<'_>,
) -> Result<Option<crate::identity::IdentityResult>, Response> {
    use crate::observability::broadcast_payload_capture_async;

    debug!(channel = ctx.channel_name, "Starting extension inspection");

    // Try to parse as JSON
    let body_json: JsonValue = match serde_json::from_slice::<JsonValue>(body_bytes) {
        Ok(json) => {
            debug!(channel = ctx.channel_name, body_bytes = body_bytes.len(), "Successfully parsed body as JSON");
            json
        }
        Err(e) => {
            debug!(channel = ctx.channel_name, error = %e, "Body is not JSON, skipping inspection");
            // Still broadcast non-JSON payloads for capture
            if let Ok(text) = String::from_utf8(body_bytes.to_vec()) {
                let text_json = serde_json::json!({ "raw_text": text });
                let config_id = ctx
                    .surface
                    .config_id()
                    .unwrap_or("unknown");
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &text_json,
                    None,
                    "Non-JSON Body",
                    None,
                )
                .await;
            }
            return Ok(None);
        }
    };

    // Handle API Key authentication mode (applies to all protocols)
    // NOTE: API Key auth is now handled by SourceAuthMiddleware before reaching this function.

    // Handle mTLS authentication mode (applies to all protocols)
    // NOTE: mTLS auth is now handled by SourceAuthMiddleware before reaching this function.

    // Handle DID Auth authentication mode (applies to all protocols)
    // NOTE: DID Auth is now handled by SourceAuthMiddleware before reaching this function.

    // Check protocol type - handle MCP differently from A2A
    if ctx.surface.channel_protocol() == crate::config::ChannelProtocol::Mcp {
        let metadata = crate::mcp::meta::read_metadata(&body_json)
            .map_err(|error| error.into_response(body_bytes, StatusCode::BAD_REQUEST))?;
        let config_id = ctx
            .surface
            .config_id()
            .unwrap_or("unknown");
        channel_debug!(config_id, "MCP protocol detected, checking for identity extraction");

        // Log the channel config for debugging
        // Slot 1 (CA→AP request): prefer the dedicated inbound_identity slot,
        // fall back to the legacy `managed_identity` alias for unmigrated channels.
        let managed_identity = ctx
            .surface
            .inbound_identity()
            .cloned()
            .or_else(|| ctx.surface.managed_identity());
        channel_debug!(config_id, "MCP channel configuration inbound_identity={:?}", managed_identity,);

        // Determine the meta_field from managed_identity
        let managed_identity_meta_field = match &managed_identity {
            Some(crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg)) => Some(cfg.meta_field.as_str()),
            _ => None,
        };
        let identity_enabled = managed_identity_meta_field.is_some();
        let meta_field_str = managed_identity_meta_field.unwrap_or("agentIdentity");

        if !identity_enabled {
            channel_debug!(config_id, "Identity extraction disabled");

            // Check if extension_rules are configured - this would be a configuration error
            if let Some(extension_rules) = ctx.surface.extension_rules()
                && (extension_rules
                    .json_schema
                    .is_some()
                    || !extension_rules
                        .rules
                        .is_empty())
            {
                let error_msg = format!(
                    "Configuration Error: Channel '{}' has extension_rules configured but identity extraction is disabled. \
                        Either enable identity extraction or remove extension_rules.",
                    ctx.channel_name
                );
                channel_error!(config_id, "Configuration mismatch detected");
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &body_json,
                    None,
                    "Failed Validation",
                    Some(error_msg.clone()),
                )
                .await;
                return Err(crate::a2a::errors::create_error_response(StatusCode::FORBIDDEN, &error_msg));
            }

            // Inspect _meta if present — purely for observability/capture.
            // managed_identity is a response-path config (Step 12) and does not
            // gate inbound request acceptance.
            if metadata.is_some() {
                debug!(channel = ctx.channel_name, "_meta field found in MCP request (inspection only)");
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &body_json,
                    None,
                    "MCP Inspection",
                    None,
                )
                .await;
            } else {
                debug!(channel = ctx.channel_name, "No _meta field in MCP request body");
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &body_json,
                    None,
                    "MCP No Meta",
                    None,
                )
                .await;
            }
            return Ok(None);
        }

        let meta_field = meta_field_str;
        info!(channel = ctx.channel_name, meta_field = %meta_field, "Identity extraction enabled, looking for identity in _meta field");

        if metadata.is_some() {
            info!(channel = ctx.channel_name, meta_field = %meta_field, "_meta field found in request");
            if let Some(wrapped_identity) = metadata
                .as_ref()
                .and_then(|meta| meta.get(crate::mcp::meta::canonical_key(meta_field)))
                .map(|payload| crate::proxy::backend_identity::wrap_mcp_identity(payload.clone(), meta_field))
            {
                info!(channel = ctx.channel_name, meta_field = %meta_field, "Found identity in MCP request");

                // Validate against rules engine if configured
                if let Some(engine) = ctx.rules_engine {
                    match engine.validate(&wrapped_identity, ctx.channel_name) {
                        Ok(()) => {
                            info!(channel = ctx.channel_name, "✓ MCP identity validation passed");
                            if let Some(metrics) = ctx.metrics_store {
                                let channel_config_id = ctx.surface.config_id_string();
                                metrics
                                    .record_rule_validation(channel_config_id, true)
                                    .await;
                            }
                        }
                        Err(e) => {
                            error!(channel = ctx.channel_name, error = %e, "✗ MCP identity validation failed");
                            if let Some(metrics) = ctx.metrics_store {
                                metrics
                                    .record_rule_validation(ctx.channel_name.to_string(), false)
                                    .await;
                            }
                            // For MCP, if managed_identity is set we always require the identity
                            let error_msg = format!("MCP identity validation failed: {}", e);
                            let config_id = ctx
                                .surface
                                .config_id()
                                .unwrap_or("unknown");
                            broadcast_payload_capture_async(
                                ctx.ws_state,
                                ctx.metrics_store,
                                ctx.channel_name,
                                config_id,
                                &body_json,
                                None,
                                "Failed Validation",
                                Some(error_msg.clone()),
                            )
                            .await;
                            return Err(crate::a2a::errors::create_error_response(StatusCode::FORBIDDEN, &error_msg));
                        }
                    }
                } else {
                    // No rules engine configured but identity was found - log warning
                    warn!(channel = ctx.channel_name, meta_field = %meta_field, "Identity extraction enabled but no rules engine configured for validation");
                }

                // Extension validation passed — compute agent identity (hash + DID) from the
                // validated payload so it is available BEFORE credential delegation.
                //
                // When the schema declares no `x-identity` fields, schema validation
                // still runs (so malformed payloads are rejected) but DID computation
                // is skipped — the flatten-based fallback on the response path will
                // produce the identity fields instead.
                if let Some(selector) = ctx.identity_selector.as_ref()
                    && !selector.has_identity_fields()
                {
                    if let Err(e) = selector.validate(&wrapped_identity) {
                        error!(channel = ctx.channel_name, error = %e, "✗ MCP inbound identity schema validation failed");
                        let error_msg = format!("Inbound identity validation failed: {}", e);
                        let config_id = ctx
                            .surface
                            .config_id()
                            .unwrap_or("unknown");
                        broadcast_payload_capture_async(
                            ctx.ws_state,
                            ctx.metrics_store,
                            ctx.channel_name,
                            config_id,
                            &body_json,
                            None,
                            "Failed Validation",
                            Some(error_msg.clone()),
                        )
                        .await;
                        return Err(crate::a2a::create_identity_error_response(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
                            "inbound_identity",
                            ctx.channel_name,
                            &error_msg,
                        ));
                    }
                    info!(
                        channel = ctx.channel_name,
                        "✓ MCP inbound identity schema validation passed (no x-identity fields, skipping DID)"
                    );
                }

                if let Some(selector) = ctx.identity_selector.as_ref()
                    && selector.has_identity_fields()
                {
                    let config_id = ctx
                        .surface
                        .config_id()
                        .map(|s| s.to_string());
                    let issuer_id = ctx.surface.issuer_id.clone();
                    match selector
                        .compute_identity(
                            &wrapped_identity,
                            ctx.channel_name,
                            config_id,
                            issuer_id,
                            crate::identity::filesystem::IdentityOrigin::ExternalCaller,
                        )
                        .await
                    {
                        Ok(result) => {
                            info!(channel = ctx.channel_name, did = %result.did, hash = %result.hash, "✓ MCP agent identity resolved on request path");
                            let config_id = ctx
                                .surface
                                .config_id()
                                .unwrap_or("unknown");
                            broadcast_payload_capture_async(
                                ctx.ws_state,
                                ctx.metrics_store,
                                ctx.channel_name,
                                config_id,
                                &body_json,
                                None,
                                "success",
                                None,
                            )
                            .await;
                            return Ok(Some(result));
                        }
                        Err(e) => {
                            error!(channel = ctx.channel_name, error = %e, "✗ MCP agent identity computation failed (schema or x-identity field violation)");
                            let error_msg = format!("Inbound identity validation failed: {}", e);
                            let config_id = ctx
                                .surface
                                .config_id()
                                .unwrap_or("unknown");
                            broadcast_payload_capture_async(
                                ctx.ws_state,
                                ctx.metrics_store,
                                ctx.channel_name,
                                config_id,
                                &body_json,
                                None,
                                "Failed Validation",
                                Some(error_msg.clone()),
                            )
                            .await;
                            let (status, code) = identity_failure(&e);
                            return Err(crate::a2a::create_identity_error_response(
                                status,
                                code,
                                "inbound_identity",
                                ctx.channel_name,
                                &error_msg,
                            ));
                        }
                    }
                }

                info!(channel = ctx.channel_name, "✓ MCP extension validation passed (no identity selector)");
                let config_id = ctx
                    .surface
                    .config_id()
                    .unwrap_or("unknown");
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &body_json,
                    None,
                    "success",
                    None,
                )
                .await;
                return Ok(None);
            } else {
                warn!(channel = ctx.channel_name, meta_field = %meta_field, "_meta found but identity field missing");
            }
        } else {
            debug!(channel = ctx.channel_name, "No _meta field in MCP request body");
            broadcast_payload_capture_async(
                ctx.ws_state,
                ctx.metrics_store,
                ctx.channel_name,
                config_id,
                &body_json,
                None,
                "MCP No Meta",
                None,
            )
            .await;
        }

        // Slot 1 (`inbound_identity`) is configured with `payload_extraction`
        // ⇒ the caller identity must be carried in the request body. If we got
        // here the request either lacked `_meta` entirely or its `_meta` did
        // not contain the configured `meta_field`. Reject with 422 so
        // misbehaving callers fail loudly instead of silently passing through.
        // Credential-derived modes (`from_jwt_claim`, `from_api_key`, …) source
        // the identity from the validated credential, not the body, so they do
        // NOT require an inbound extension here. The legacy `managed_identity`
        // field is overloaded as a response-path config in many surfaces, so
        // only the explicit slot triggers enforcement.
        if ctx
            .surface
            .inbound_identity_requires_payload()
        {
            let error_msg = format!("Inbound identity required: missing `{}` in MCP `_meta`", meta_field);
            error!(channel = ctx.channel_name, "✗ {}", error_msg);
            broadcast_payload_capture_async(
                ctx.ws_state,
                ctx.metrics_store,
                ctx.channel_name,
                config_id,
                &body_json,
                None,
                "Failed Validation",
                Some(error_msg.clone()),
            )
            .await;
            return Err(crate::a2a::create_identity_error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
                "inbound_identity",
                ctx.channel_name,
                &error_msg,
            ));
        }

        // Legacy `managed_identity`-only surfaces (no slot 1) keep the prior
        // pass-through semantics — `managed_identity` governs the response
        // path; the inbound request is not required to carry identity.
        info!(
            channel = ctx.channel_name,
            "MCP inbound request has no extractable identity \
             (legacy managed_identity, no inbound_identity slot) — passing through"
        );
        return Ok(None);
    }

    // A2A protocol handling follows below
    let payload_identity_config = ctx
        .surface
        .inbound_identity()
        .and_then(|identity| match identity {
            crate::source_auth::ManagedIdentityConfig::PayloadExtraction(cfg) => Some(cfg),
            _ => None,
        });
    let identity_extension_uri = payload_identity_config
        .map(crate::source_auth::models::PayloadExtractionConfig::identity_extension_uri)
        .unwrap_or(crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION);
    let identity_required = ctx
        .surface
        .inbound_identity_requires_payload();
    let identity_uses_non_default_extension =
        identity_extension_uri != crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION;
    if identity_required && identity_uses_non_default_extension && !ctx.source_authenticated {
        let error_msg = format!(
            "Inbound identity from extension '{}' requires configured source authentication to resolve first",
            identity_extension_uri
        );
        error!(channel = ctx.channel_name, "✗ {}", error_msg);
        let config_id = ctx
            .surface
            .config_id()
            .unwrap_or("unknown");
        broadcast_payload_capture_async(
            ctx.ws_state,
            ctx.metrics_store,
            ctx.channel_name,
            config_id,
            &body_json,
            None,
            "Failed Validation",
            Some(error_msg.clone()),
        )
        .await;
        return Err(crate::a2a::create_identity_error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
            "inbound_identity",
            ctx.channel_name,
            &error_msg,
        ));
    }

    // Navigate to message.extensions array
    // For JSON-RPC, check params.message.extensions first, then fall back to message.extensions
    let extensions_array = body_json
        .get("params")
        .and_then(|params| params.get("message"))
        .and_then(|msg| msg.get("extensions"))
        .and_then(|ext| ext.as_array())
        .or_else(|| {
            body_json
                .get("message")
                .and_then(|msg| msg.get("extensions"))
                .and_then(|ext| ext.as_array())
        });

    // Track resolved identity — computed on the inbound request path when
    // identity extraction is enabled and identity_selector is available.
    let mut identity_result: Option<crate::identity::IdentityResult> = None;

    let extensions_array = match extensions_array {
        Some(arr) => {
            debug!(channel = ctx.channel_name, count = arr.len(), "Found extensions array");
            arr
        }
        None => {
            debug!(channel = ctx.channel_name, "No extensions array found in message or params.message");
            // Slot 1 (inbound_identity) governs caller identity extraction
            // from the request body, but only in `payload_extraction` mode.
            // When that mode is configured, an inbound request without an
            // extensions array cannot satisfy it — reject with 422 so
            // misbehaving callers fail loudly. Credential-derived modes
            // (`from_jwt_claim`, `from_api_key`, …) derive the identity from
            // the validated credential, not the body, so they pass through
            // here. The legacy `managed_identity` field is overloaded as a
            // response-path config in many surfaces (see `build_identity_channel`
            // in component tests), so it does NOT trigger inbound enforcement.
            let config_id = ctx
                .surface
                .config_id()
                .unwrap_or("unknown");
            if identity_required {
                let error_msg = format!(
                    "Inbound identity required: A2A request has no `extensions` array carrying `{}`",
                    identity_extension_uri
                );
                error!(channel = ctx.channel_name, "✗ {}", error_msg);
                broadcast_payload_capture_async(
                    ctx.ws_state,
                    ctx.metrics_store,
                    ctx.channel_name,
                    config_id,
                    &body_json,
                    None,
                    "Failed Validation",
                    Some(error_msg.clone()),
                )
                .await;
                return Err(crate::a2a::create_identity_error_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
                    "inbound_identity",
                    ctx.channel_name,
                    &error_msg,
                ));
            }
            // No extensions and identity not required — broadcast for capture and pass through.
            broadcast_payload_capture_async(
                ctx.ws_state,
                ctx.metrics_store,
                ctx.channel_name,
                config_id,
                &body_json,
                None,
                "No Extensions",
                None,
            )
            .await;
            return Ok(None);
        }
    };

    // Get metadata object (try params.message.metadata first, then message.metadata)
    let metadata = body_json
        .get("params")
        .and_then(|params| params.get("message"))
        .and_then(|msg| msg.get("metadata"))
        .or_else(|| {
            body_json
                .get("message")
                .and_then(|msg| msg.get("metadata"))
        });

    // Check for watched extensions
    debug!(
        channel = ctx.channel_name,
        watch_list = ?ctx.config.extension_inspection.watch_extensions,
        "Checking for watched extensions"
    );

    let mut found_identity_extension = false;
    // Once a presented VP has been rejected, no identity is computed from the
    // other extensions of this request, whatever order they arrive in.
    let mut presentation_rejected = false;
    let mut inspected = std::collections::HashSet::new();

    for extension in extensions_array {
        if let Some(extension_uri) = extension.as_str() {
            // A URI listed again names the same payload, which has been inspected.
            if !inspected.insert(extension_uri) {
                continue;
            }
            debug!(channel = ctx.channel_name, extension = extension_uri, "Checking extension");

            if ctx
                .config
                .extension_inspection
                .watch_extensions
                .contains(&extension_uri.to_string())
            {
                info!(channel = ctx.channel_name, extension = extension_uri, "🎯 A2A Extension Detected");

                // Extension detected, no need to print the details
                if let Some(meta) = metadata {
                    if meta
                        .get(extension_uri)
                        .is_none()
                    {
                        debug!(
                            channel = ctx.channel_name,
                            extension = extension_uri,
                            "No metadata found for extension"
                        );
                    }
                } else {
                    debug!(channel = ctx.channel_name, "No metadata object found in message");
                }
            }

            // Identity enforcement: always runs regardless of watch_extensions.
            // Accept the configured raw identity extension. Existing surfaces using
            // the default Affinidi identity URI also continue accepting the signed VP
            // credential extension from an upstream gateway.
            let is_configured_identity_ext = extension_uri == identity_extension_uri;
            let is_credential_ext = identity_extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION
                && extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;
            if (is_configured_identity_ext || is_credential_ext)
                && let Some(meta) = metadata
                && let Some(extension_payload) = meta.get(extension_uri)
            {
                found_identity_extension = true;

                // Validate extension payload against rules engine if configured
                if let Some(engine) = ctx.rules_engine {
                    match engine.validate(extension_payload, ctx.channel_name) {
                        Ok(()) => {
                            info!(
                                channel = ctx.channel_name,
                                extension = extension_uri,
                                "✓ Extension validation passed"
                            );
                            if let Some(metrics) = ctx.metrics_store {
                                let channel_config_id = ctx.surface.config_id_string();
                                metrics
                                    .record_rule_validation(channel_config_id, true)
                                    .await;
                            }
                        }
                        Err(e) => {
                            error!(
                                channel = ctx.channel_name,
                                extension = extension_uri,
                                error = %e,
                                "✗ Extension validation failed"
                            );
                            if let Some(metrics) = ctx.metrics_store {
                                metrics
                                    .record_rule_validation(ctx.channel_name.to_string(), false)
                                    .await;
                            }
                            let error_msg = format!("Extension validation failed: {}", e);
                            let config_id = ctx
                                .surface
                                .config_id()
                                .unwrap_or("unknown");
                            broadcast_payload_capture_async(
                                ctx.ws_state,
                                ctx.metrics_store,
                                ctx.channel_name,
                                config_id,
                                &body_json,
                                None,
                                "Failed Validation",
                                Some(error_msg.clone()),
                            )
                            .await;
                            return Err(crate::a2a::errors::create_error_response(StatusCode::FORBIDDEN, &error_msg));
                        }
                    }
                }

                // A signed VP credential (`agent-identity-credential/v1`) from an
                // upstream hop carries a `verifiablePresentation` / `did`, not the
                // origin agent's raw x-identity fields. Verify the presentation and
                // derive the caller DID from it, instead of running the payload
                // x-identity schema (which would fail on the absent x-identity fields).
                let is_credential_ext = extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;
                if is_credential_ext {
                    match resolve_inbound_credential_identity(
                        extension_payload,
                        ctx.identity_selector,
                        ctx.channel_name,
                        ctx.receivers,
                    )
                    .await
                    {
                        CredentialResolution::Verified(result) => identity_result = Some(result),
                        CredentialResolution::Rejected => {
                            presentation_rejected = true;
                            identity_result = None;
                        }
                        CredentialResolution::NotForThisReceiver => {
                            return Err(crate::a2a::create_identity_error_response(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
                                "inbound_identity",
                                ctx.channel_name,
                                PRESENTATION_RECEIVER_REFUSED,
                            ));
                        }
                        CredentialResolution::Absent => {}
                    }
                }

                // Extension validation passed — compute agent identity from the validated
                // payload so it is available before credential delegation.
                //
                // When the schema declares no `x-identity` fields, schema validation still
                // runs (so malformed payloads are rejected) but DID computation is skipped —
                // the flatten-based fallback on the response path will produce the identity
                // fields instead.
                //
                // Both blocks below are additionally gated on an **inbound identity** element
                // actually being configured (`payload_identity_config.is_some()`). Without
                // this gate, a surface that configures ONLY a protected (MA→AP) Server
                // Identity — and no inbound (CA→AP) identity — would still validate a
                // caller-supplied `agent-identity/v1` extension against the protected
                // schema. That happens because `ctx.identity_selector` is compiled from the
                // first available slot (`compile_identity_engines_from_surface` falls back
                // inbound → protected → external), so it carries the protected schema when
                // no inbound slot exists. The caller must not be judged against the MA→AP
                // schema when there is no identity element on the CA→AP leg, so we skip
                // inbound validation entirely and let the extension pass through.
                if let Some(selector) = ctx.identity_selector.as_ref()
                    && payload_identity_config.is_some()
                    && !selector.has_identity_fields()
                    && !is_credential_ext
                {
                    if let Err(e) = selector.validate(extension_payload) {
                        error!(
                            channel = ctx.channel_name,
                            extension = extension_uri,
                            error = %e,
                            "✗ A2A inbound identity schema validation failed"
                        );
                        let error_msg = format!("Inbound identity validation failed: {}", e);
                        let config_id = ctx
                            .surface
                            .config_id()
                            .unwrap_or("unknown");
                        broadcast_payload_capture_async(
                            ctx.ws_state,
                            ctx.metrics_store,
                            ctx.channel_name,
                            config_id,
                            &body_json,
                            None,
                            "Failed Validation",
                            Some(error_msg.clone()),
                        )
                        .await;
                        return Err(crate::a2a::create_identity_error_response(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
                            "inbound_identity",
                            ctx.channel_name,
                            &error_msg,
                        ));
                    }
                    info!(
                        channel = ctx.channel_name,
                        extension = extension_uri,
                        "✓ A2A inbound identity schema validation passed (no x-identity fields, skipping DID)"
                    );
                }

                if let Some(selector) = ctx.identity_selector.as_ref()
                    && payload_identity_config.is_some()
                    && selector.has_identity_fields()
                    && !is_credential_ext
                    && !presentation_rejected
                {
                    let config_id = ctx
                        .surface
                        .config_id()
                        .map(|s| s.to_string());
                    let issuer_id = ctx.surface.issuer_id.clone();
                    match selector
                        .compute_identity(
                            extension_payload,
                            ctx.channel_name,
                            config_id,
                            issuer_id,
                            crate::identity::filesystem::IdentityOrigin::ExternalCaller,
                        )
                        .await
                    {
                        Ok(result) => {
                            info!(
                                channel = ctx.channel_name,
                                did = %result.did,
                                hash = %result.hash,
                                extension = extension_uri,
                                "✓ A2A agent identity resolved on request path"
                            );
                            identity_result = Some(result);
                        }
                        Err(e) => {
                            error!(
                                channel = ctx.channel_name,
                                extension = extension_uri,
                                error = %e,
                                "✗ A2A agent identity computation failed (schema or x-identity field violation)"
                            );
                            let error_msg = format!("Inbound identity validation failed: {}", e);
                            let config_id = ctx
                                .surface
                                .config_id()
                                .unwrap_or("unknown");
                            broadcast_payload_capture_async(
                                ctx.ws_state,
                                ctx.metrics_store,
                                ctx.channel_name,
                                config_id,
                                &body_json,
                                None,
                                "Failed Validation",
                                Some(error_msg.clone()),
                            )
                            .await;
                            let (status, code) = identity_failure(&e);
                            return Err(crate::a2a::create_identity_error_response(
                                status,
                                code,
                                "inbound_identity",
                                ctx.channel_name,
                                &error_msg,
                            ));
                        }
                    }
                } else if ctx
                    .identity_selector
                    .is_none()
                {
                    debug!(
                        channel = ctx.channel_name,
                        extension = extension_uri,
                        "Extension validation passed (no identity selector available)"
                    );
                }
            }
        }
    }

    // After checking all extensions, if slot 1 (inbound_identity) is
    // configured with `payload_extraction` and the Affinidi extension wasn't
    // found, reject. Credential-derived modes derive identity from the
    // validated credential, not the body, so they do not require the
    // extension. The legacy `managed_identity` field is overloaded as a
    // response-path config (see component tests' `build_identity_channel`)
    // and does NOT imply inbound enforcement.
    if identity_required && !found_identity_extension {
        error!(
            channel = ctx.channel_name,
            "Identity extraction enabled but required extension '{}' not found", identity_extension_uri
        );
        if let Some(metrics) = ctx.metrics_store {
            let channel_config_id = ctx.surface.config_id_string();
            metrics
                .record_rule_validation(channel_config_id, false)
                .await;
        }
        // Missing required extension
        let error_msg =
            format!("Inbound identity required: extension '{}' not present in A2A request", identity_extension_uri);
        let config_id = ctx
            .surface
            .config_id()
            .unwrap_or("unknown");
        broadcast_payload_capture_async(
            ctx.ws_state,
            ctx.metrics_store,
            ctx.channel_name,
            config_id,
            &body_json,
            None,
            "Failed Validation",
            Some(error_msg.clone()),
        )
        .await;
        return Err(crate::a2a::create_identity_error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED,
            "inbound_identity",
            ctx.channel_name,
            &error_msg,
        ));
    }

    // All validations passed
    Ok(identity_result)
}

/// Outcome of resolving the caller identity from a signed
/// `agent-identity-credential/v1` (VP) extension.
#[derive(Debug)]
enum CredentialResolution {
    /// The presentation verified; its holder is the caller.
    Verified(crate::identity::IdentityResult),
    /// A presentation was present and was not accepted: it failed
    /// verification, or no verifier is available. No payload-derived identity
    /// may be computed for this request.
    Rejected,
    /// The presentation names no receiver of this Access Point; the request is
    /// refused.
    NotForThisReceiver,
    /// The extension carries no presentation.
    Absent,
}

/// Resolve the caller identity from a signed `agent-identity-credential/v1`
/// (VP) extension carried by an upstream hop.
///
/// Unlike the raw `agent-identity/v1` extension — whose payload is the origin
/// agent's `x-identity` fields — the credential extension carries a
/// `verifiablePresentation` JWT (and a `did` claim). Only a presentation that
/// verifies yields an identity; the `did` claim is never used on its own.
/// There is no authenticated sender on this path, so nothing vouches for the
/// issuer: the identity is reported as `vp_unanchored`.
async fn resolve_inbound_credential_identity(
    credential_ext: &JsonValue,
    identity_selector: &Option<Arc<crate::identity::IdentitySelector>>,
    channel_name: &str,
    receivers: &crate::identity::ExpectedReceivers,
) -> CredentialResolution {
    let Some(vp_jwt) = credential_ext
        .get("verifiablePresentation")
        .and_then(|v| v.as_str())
    else {
        return CredentialResolution::Absent;
    };
    let Some(selector) = identity_selector.as_ref() else {
        warn!(
            channel = channel_name,
            "A2A inbound VP credential present but no identity selector/VC issuer available to verify it; request carries no caller identity"
        );
        return CredentialResolution::Rejected;
    };
    let verified = selector
        .get_vc_issuer()
        .verify_agent_presentation_for_receivers(vp_jwt, receivers)
        .await;
    if let Err(e) = &verified {
        crate::identity::ssi::vp_replay::track_verify_refusal(crate::identity::ssi::vp_replay::FLOW_ACCESS_POINT, e);
    }
    match verified {
        Ok(verified) => {
            let did = verified.holder_did;
            let identity_fields = verified.identity_fields;
            let hash = crate::identity::compute_canonical_identity_hash(&identity_fields);
            info!(
                channel = channel_name,
                did = %did,
                issuer = ?verified.issuer_did,
                "✓ A2A inbound VP credential verified (issuer unanchored on the direct path)"
            );
            CredentialResolution::Verified(crate::identity::IdentityResult {
                hash,
                did,
                is_new: false,
                verification: crate::surface_context::IdentityVerification::VpUnanchored,
                identity_fields,
                issuer_did: verified.issuer_did,
                presented: verified.presented,
            })
        }
        Err(e) if e.is::<crate::identity::VpDomainRefusal>() => {
            warn!(channel = channel_name, error = %e, "✗ A2A inbound VP refused: it names no receiver of this Access Point");
            CredentialResolution::NotForThisReceiver
        }
        Err(e) => {
            warn!(
                channel = channel_name,
                error = %crate::audit::request_events::capped_identity_binding_detail(&format!("{e:#}")),
                "✗ A2A inbound VP verification failed; request carries no caller identity"
            );
            CredentialResolution::Rejected
        }
    }
}

/// Outcome of issuer trust evaluation for a signature-verified binding VP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingIssuerDecision {
    /// Issuer is vouched for by the sending connection's issuers (its attested
    /// issuer DID plus the issuer DIDs an operator trusts for that connection).
    Trusted,
    /// No trust anchor exists at all (direct path: no authenticated sending
    /// gateway and no configured issuers), so nothing vouches for the issuer.
    /// The binding is surfaced to OPA with `verified: false`, never as trusted.
    Unanchored,
    /// A trust anchor exists and the issuer is not one of that connection's
    /// issuers → hard reject.
    Reject,
}

/// Evaluate issuer trust for an inbound Workload Binding VP. On the fabric
/// receive path the anchor is the sending connection's issuers (its attested
/// issuer DID plus the issuer DIDs an operator trusts for that connection)
/// and the primary VC issuer must be one of them. On the direct path there is
/// no authenticated sender, so there is no anchor: the issuer is reported as
/// unanchored and exposed to OPA as unverified, never as trusted.
pub(crate) fn evaluate_binding_issuer_trust(
    issuer: &str,
    issuer_anchor: Option<&crate::gateways::types::PeerIssuers>,
) -> BindingIssuerDecision {
    match issuer_anchor {
        Some(anchor) if anchor.accepts(issuer) => BindingIssuerDecision::Trusted,
        Some(_) => BindingIssuerDecision::Reject,
        None => BindingIssuerDecision::Unanchored,
    }
}

/// Extract and verify an identity binding VP from an inbound request.
///
/// Returns `Some(IdentityBindingContext)` if a binding VP was found and verified,
/// `None` if no binding VP is present.
/// Returns `Err` if a binding VP is present but verification fails.
/// Extract the raw identity-binding VP string from an inbound request body
/// **without verifying it**. Returns the `verifiablePresentation` from the
/// `agent-identity-binding/v1` extension (preferred) or the
/// `agent-identity-credential/v1` extension, for the given protocol. Used to
/// attach the received presentation to audit events on the fabric-receive path;
/// signature/issuer verification is done separately by
/// [`extract_identity_binding_vp`].
pub fn extract_identity_binding_vp_jwt(
    body_bytes: &[u8],
    protocol: &crate::config::ChannelProtocol,
) -> Option<String> {
    let body_json: JsonValue = serde_json::from_slice(body_bytes).ok()?;

    // The workload binding is embedded in the agent-identity-credential VP —
    // the Workload Binding feature reuses that VP ("no second VP"). A dedicated
    // agent-identity-binding VP may also be present. Check the binding
    // extension first, then fall back to the credential extension.
    let binding_uri = crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION;
    let credential_uri = crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;

    let vp_jwt = match protocol {
        crate::config::ChannelProtocol::Mcp => {
            let meta = crate::mcp::meta::read_metadata(&body_json).ok()??;
            return meta
                .get(crate::config::MCP_AGENT_IDENTITY_BINDING_KEY)
                .or_else(|| meta.get(crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY))
                .and_then(|extension| extension.get("verifiablePresentation"))
                .and_then(JsonValue::as_str)
                .map(String::from);
        }
        crate::config::ChannelProtocol::A2a | crate::config::ChannelProtocol::Ap2 => {
            // Check message.metadata or params.message.metadata
            let message = body_json
                .get("params")
                .and_then(|p| p.get("message"))
                .or_else(|| body_json.get("message"));
            message
                .and_then(|m| m.get("metadata"))
                .and_then(|meta| {
                    meta.get(binding_uri)
                        .or_else(|| meta.get(credential_uri))
                })
                .and_then(|ext| ext.get("verifiablePresentation"))
                .and_then(|v| v.as_str())
        }
        _ => None,
    };

    vp_jwt.map(String::from)
}

pub async fn extract_identity_binding_vp(
    body_bytes: &[u8],
    protocol: &crate::config::ChannelProtocol,
    identity_selector: &Option<Arc<crate::identity::IdentitySelector>>,
    channel_name: &str,
    issuer_anchor: Option<&crate::gateways::types::PeerIssuers>,
    receivers: &crate::identity::ExpectedReceivers,
    flow: &'static str,
) -> Result<Option<crate::surface_context::IdentityBindingContext>, BindingVpError> {
    if *protocol == crate::config::ChannelProtocol::Mcp {
        let Ok(body) = serde_json::from_slice::<JsonValue>(body_bytes) else { return Ok(None) };
        let Some(metadata) = crate::mcp::meta::read_metadata(&body).map_err(|error| error.to_string())? else {
            return Ok(None);
        };
        let mut primary = None;
        let mut cannot_pass_on = None;
        let mut presented = crate::identity::ssi::vp_replay::Presented::default();
        for key in [crate::config::MCP_AGENT_IDENTITY_BINDING_KEY, crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY] {
            let Some(extension) = metadata.get(key) else { continue };
            let vp_jwt = extension
                .get("verifiablePresentation")
                .and_then(JsonValue::as_str)
                .filter(|jwt| !jwt.is_empty())
                .ok_or_else(|| format!("MCP identity extension '{key}' requires a presentation"))?;
            let claimed_did = extension
                .get("did")
                .map(|did| {
                    did.as_str()
                        .filter(|did| !did.is_empty())
                        .ok_or_else(|| format!("MCP identity extension '{key}' has an invalid DID"))
                })
                .transpose()?;
            let verified = verify_identity_binding_presentation(
                vp_jwt,
                claimed_did,
                identity_selector,
                channel_name,
                issuer_anchor,
                receivers,
                flow,
            )
            .await;
            match verified {
                Ok(Some(binding)) => {
                    presented.add(&binding.presented);
                    primary.get_or_insert(binding);
                }
                Ok(None) => {}
                Err(BindingVpError {
                    detail,
                    cannot_pass_on: Some(used),
                    ..
                }) => {
                    presented.add(&used);
                    cannot_pass_on.get_or_insert(detail);
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(detail) = cannot_pass_on {
            return Err(BindingVpError {
                detail,
                refusal: None,
                cannot_pass_on: Some(presented),
            });
        }
        return Ok(primary.map(|binding| crate::surface_context::IdentityBindingContext { presented, ..binding }));
    }
    let Some(vp_jwt) = extract_identity_binding_vp_jwt(body_bytes, protocol) else {
        return Ok(None);
    };
    // A presentation addressed elsewhere is left to verification, which refuses it as misaddressed.
    if let Ok(presentation) = serde_json::from_str::<JsonValue>(&vp_jwt)
        && !addressed_elsewhere(&presentation, receivers)
    {
        match presentation.get("verifiableCredential") {
            Some(JsonValue::Array(credentials)) => {
                refuse_credentials_the_gateway_cannot_pass_on(credentials, channel_name)?
            }
            Some(credential) => {
                refuse_credentials_the_gateway_cannot_pass_on(std::slice::from_ref(credential), channel_name)?
            }
            None => {}
        }
    }
    verify_identity_binding_presentation(&vp_jwt, None, identity_selector, channel_name, issuer_anchor, receivers, flow)
        .await
}

/// Verifies the identity binding VP in an MCP request's metadata and records
/// the outcome against `facts`, which names the surface. `receivers` are the
/// Connection Point DID a fabric request was received on, or the Access
/// Point's origins on a direct request; refusals are counted on `flow`. A valid
/// VP whose credentials the gateway cannot pass on is recorded as refused and
/// leaves the request without a binding, and its proofs are used all the same.
pub async fn verify_mcp_metadata_identity(
    body: &[u8],
    issuer: Option<&Arc<crate::identity::VCIssuer>>,
    facts: &crate::audit::request_events::RequestFacts<'_>,
    issuer_anchor: Option<&crate::gateways::types::PeerIssuers>,
    receivers: &crate::identity::ExpectedReceivers,
    flow: &'static str,
) -> Result<McpPresentations, BindingVpError> {
    let selector = issuer
        .map(|issuer| crate::identity::IdentitySelector::new(&serde_json::json!({}), issuer.clone()).map(Arc::new))
        .transpose()
        .map_err(|error| error.to_string())?;
    let result = extract_identity_binding_vp(
        body,
        &crate::config::ChannelProtocol::Mcp,
        &selector,
        facts.surface_id,
        issuer_anchor,
        receivers,
        flow,
    )
    .await;
    crate::observability::identity_binding_audit::audit_extraction(
        facts,
        issuer_anchor.and_then(|anchor| anchor.attested.as_deref()),
        &result,
    );
    match result {
        Ok(binding) => Ok(McpPresentations {
            presented: binding
                .as_ref()
                .map(|binding| binding.presented.clone())
                .unwrap_or_default(),
            binding,
        }),
        Err(BindingVpError {
            cannot_pass_on: Some(presented),
            ..
        }) => Ok(McpPresentations { binding: None, presented }),
        Err(error) => Err(error),
    }
}

/// Verifies one identity binding presentation. A presentation that names none
/// of `receivers` is refused, and every refusal for its receiver or lifetime
/// is counted on `flow`; with [`crate::identity::ExpectedReceivers::Unchecked`]
/// its `domain` is not read and nothing is counted.
async fn verify_identity_binding_presentation(
    vp_jwt: &str,
    claimed_did: Option<&str>,
    identity_selector: &Option<Arc<crate::identity::IdentitySelector>>,
    channel_name: &str,
    issuer_anchor: Option<&crate::gateways::types::PeerIssuers>,
    receivers: &crate::identity::ExpectedReceivers,
    flow: &'static str,
) -> Result<Option<crate::surface_context::IdentityBindingContext>, BindingVpError> {
    info!(channel = channel_name, "Found identity binding VP in inbound request, verifying...");

    // Verify the VP signature
    let selector = match identity_selector.as_ref() {
        Some(s) => s,
        None => {
            warn!(channel = channel_name, "No identity selector available to verify binding VP");
            return Err("No identity selector available to verify binding VP"
                .to_string()
                .into());
        }
    };

    let vc_issuer = selector.get_vc_issuer();
    match vc_issuer
        .verify_agent_presentation_for_receivers(vp_jwt, receivers)
        .await
    {
        Ok(verified) => {
            identity_binding_from_verified(
                verified,
                claimed_did,
                &vc_issuer,
                channel_name,
                issuer_anchor,
                receivers,
                flow,
            )
            .await
        }
        Err(e) => {
            warn!(
                channel = channel_name,
                error = %crate::audit::request_events::capped_identity_binding_detail(&format!("{e:#}")),
                "Identity binding VP verification FAILED"
            );
            if *receivers != crate::identity::ExpectedReceivers::Unchecked {
                crate::identity::ssi::vp_replay::track_verify_refusal(flow, &e);
            }
            Err(BindingVpError {
                detail: format!("Identity binding VP verification failed: {}", e),
                refusal: e
                    .downcast_ref::<crate::identity::VpDomainRefusal>()
                    .copied()
                    .map(Into::into),
                cannot_pass_on: None,
            })
        }
    }
}

/// Whether verification refuses `presentation` as misaddressed: its proofs name other receivers
/// than `receivers`, or different receivers from each other.
fn addressed_elsewhere(
    presentation: &serde_json::Value,
    receivers: &crate::identity::ExpectedReceivers,
) -> bool {
    match crate::identity::ssi::verifier::presentation_domains(presentation) {
        Ok(domains) => receivers
            .check(&domains)
            .is_err(),
        Err(error) => error.is::<crate::identity::VpDomainRefusal>(),
    }
}

/// Refuses an identity binding whose `credentials` the gateway could not pass on after its own in a
/// presentation a verifier accepts, leaving the request without a binding.
fn refuse_credentials_the_gateway_cannot_pass_on(
    credentials: &[serde_json::Value],
    channel_name: &str,
) -> Result<(), String> {
    crate::identity::ssi::verifier::check_credentials_to_pass_on(credentials).map_err(|refusal| {
        warn!(
            channel = channel_name,
            credentials = credentials.len(),
            error = %refusal,
            "Identity binding VP carries credentials the gateway cannot pass on"
        );
        format!("Identity binding VP {refusal}")
    })
}

/// The identity binding of a presentation whose signatures `vc_issuer` has
/// verified as `verified`: every check [`extract_identity_binding_vp`] makes
/// after signature verification (receiver, claimed DID, holder and subject,
/// issuer trust), with refusals counted on `flow` as there. Whether the gateway
/// can pass the credentials on is checked last, so only a presentation valid in
/// every other way is reported as one it cannot.
pub async fn identity_binding_from_verified(
    verified: crate::identity::vc_issuer::VerifiedAgentPresentation,
    claimed_did: Option<&str>,
    vc_issuer: &crate::identity::VCIssuer,
    channel_name: &str,
    issuer_anchor: Option<&crate::gateways::types::PeerIssuers>,
    receivers: &crate::identity::ExpectedReceivers,
    flow: &'static str,
) -> Result<Option<crate::surface_context::IdentityBindingContext>, BindingVpError> {
    if let Err(refusal) = receivers.check(&verified.domains) {
        warn!(
            channel = channel_name,
            domain_count = verified.domains.len(),
            expected = ?receivers,
            error = %refusal,
            "Identity binding VP names no receiver of this gateway"
        );
        crate::identity::ssi::vp_replay::track_refusal(flow, refusal.into());
        return Err(BindingVpError {
            detail: format!("Identity binding VP verification failed: {refusal}"),
            refusal: Some(refusal.into()),
            cannot_pass_on: None,
        });
    }
    let crate::identity::vc_issuer::VerifiedAgentPresentation {
        holder_did: agent_did,
        subject_id,
        issuer_did,
        identity_fields,
        raw_credentials: inbound_credentials,
        presented,
        ..
    } = verified;

    if claimed_did.is_some_and(|did| did != agent_did) {
        return Err("MCP identity extension DID does not match the verified presentation holder"
            .to_string()
            .into());
    }

    // Holder / subject binding: the VP holder must be the same DID as
    // the primary VC subject (`credentialSubject.id`). A mismatch means
    // the presentation was assembled from someone else's credential.
    if let Some(subject) = &subject_id
        && subject != &agent_did
    {
        warn!(
            channel = channel_name,
            holder = %crate::audit::request_events::capped_identity_binding_detail(&agent_did),
            subject = %crate::audit::request_events::capped_identity_binding_detail(subject),
            "Identity binding VP holder does not match credential subject"
        );
        return Err(format!(
            "identity binding VP holder '{}' does not match credential subject '{}'",
            agent_did, subject
        )
        .into());
    }

    // Issuer trust. The primary VC issuer must be the fabric-authenticated
    // sending gateway or one of the surface's configured trusted issuers.
    // With neither anchor present — the direct, unconfigured path — nothing
    // vouches for the issuer, so the binding reaches OPA with
    // `verified: false` and the issuer as `issuer_gateway` for policy to
    // decide; it is never reported as verified.
    let issuer = issuer_did
        .clone()
        .unwrap_or_default();
    let issuer_trusted = match evaluate_binding_issuer_trust(&issuer, issuer_anchor) {
        BindingIssuerDecision::Trusted => true,
        BindingIssuerDecision::Unanchored => {
            warn!(
                channel = channel_name,
                issuer = %crate::audit::request_events::capped_identity_binding_detail(&issuer),
                "Identity binding VP issuer has no trust anchor; binding surfaced as unverified"
            );
            false
        }
        BindingIssuerDecision::Reject => {
            warn!(
                channel = channel_name,
                issuer = %crate::audit::request_events::capped_identity_binding_detail(&issuer),
                "Identity binding VP issuer is not a trusted gateway"
            );
            return Err(format!("identity binding VP issuer '{}' is not a trusted gateway", issuer).into());
        }
    };

    // The gateway passes these credentials on in a presentation of its own, after its own
    // credential, which must stay within what a verifier accepts. The check is boxed because its
    // future is large enough to overflow the stack of a 2 MiB thread that serves a request.
    let cannot_pass_on = |detail| BindingVpError {
        detail,
        refusal: None,
        cannot_pass_on: Some(presented.clone()),
    };
    refuse_credentials_the_gateway_cannot_pass_on(&inbound_credentials, channel_name).map_err(cannot_pass_on)?;
    if let Err(refusal) =
        Box::pin(crate::identity::ssi::verifier::check_credentials_to_pass_on_are_bounded(&inbound_credentials)).await
    {
        warn!(
            channel = channel_name,
            error = %refusal,
            "Identity binding VP carries credentials the gateway cannot pass on"
        );
        return Err(cannot_pass_on(format!(
            "Identity binding VP carries credentials the gateway cannot pass on: {refusal:#}"
        )));
    }

    // The gateway DID exposed to OPA/audit is the real VC issuer. Fall
    // back to the local issuer only for a degenerate VP with no VC.
    let gateway_did = match issuer_did {
        Some(did) => did,
        None => vc_issuer
            .get_issuer_did()
            .await
            .unwrap_or_default(),
    };
    info!(
        channel = channel_name,
        agent_did = %agent_did,
        issuer = %gateway_did,
        issuer_trusted = issuer_trusted,
        chained_vcs = inbound_credentials.len(),
        "Identity binding VP signature verified"
    );
    Ok(Some(crate::surface_context::IdentityBindingContext {
        presented,
        ..crate::surface_context::IdentityBindingContext::from_verified_parts(
            agent_did,
            gateway_did,
            identity_fields,
            inbound_credentials,
            issuer_trusted,
        )
    }))
}

/// Inspect response message extensions for validation
#[allow(clippy::result_large_err)] // FIXME: Response is not an error
pub async fn inspect_response_extensions(
    response_body: &[u8],
    ctx: &ResponseExtensionInspectionContext<'_>,
) -> Result<(), Response> {
    debug!(channel = ctx.channel_name, "Starting response extension inspection");

    // Try to parse response as JSON
    let response_json: JsonValue = match serde_json::from_slice(response_body) {
        Ok(json) => {
            debug!(channel = ctx.channel_name, "Successfully parsed response as JSON");
            json
        }
        Err(e) => {
            debug!(channel = ctx.channel_name, error = %e, "Response is not JSON, skipping inspection");
            return Ok(());
        }
    };

    // Navigate to extensions arrays in multiple possible locations
    let extensions_array = response_json
        .get("result")
        .and_then(|result| result.get("message"))
        .and_then(|msg| msg.get("extensions"))
        .and_then(|ext| ext.as_array())
        .or_else(|| {
            // Check status message extensions (for Task response)
            response_json
                .get("result")
                .and_then(|result| result.get("status"))
                .and_then(|status| status.get("message"))
                .and_then(|msg| msg.get("extensions"))
                .and_then(|ext| ext.as_array())
        })
        .or_else(|| {
            // Check result.extensions (for direct Message response)
            // A2A spec allows SendMessage to return either Task or Message
            response_json
                .get("result")
                .and_then(|result| result.get("extensions"))
                .and_then(|ext| ext.as_array())
        })
        .or_else(|| {
            // Fallback to direct message.extensions
            response_json
                .get("message")
                .and_then(|msg| msg.get("extensions"))
                .and_then(|ext| ext.as_array())
        });

    let extensions_array = match extensions_array {
        Some(arr) => {
            debug!(channel = ctx.channel_name, count = arr.len(), "Found response extensions array");
            arr
        }
        None => {
            debug!(channel = ctx.channel_name, "No extensions array found in response");
            // Response extensions are optional - no enforcement
            return Ok(());
        }
    };

    // Get response metadata objects from specific locations
    let metadata_locations = [
        response_json
            .get("result")
            .and_then(|result| result.get("metadata")),
        response_json
            .get("result")
            .and_then(|result| result.get("status"))
            .and_then(|status| status.get("message"))
            .and_then(|msg| msg.get("metadata")),
        response_json
            .get("message")
            .and_then(|msg| msg.get("metadata")),
    ];

    // Track if we found the Affinidi agent identity extension
    let mut _found_affinidi_extension = false;

    for extension in extensions_array {
        if let Some(extension_uri) = extension.as_str() {
            debug!(channel = ctx.channel_name, extension = extension_uri, "Checking response extension");

            if ctx
                .config
                .extension_inspection
                .watch_extensions
                .contains(&extension_uri.to_string())
            {
                debug!(channel = ctx.channel_name, extension = extension_uri, "🔍 Response Extension Detected");

                if ctx.verified_presentation
                    && extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION
                {
                    continue;
                }

                // Validate if Affinidi agent identity extension is present (accept both raw identity and VP credential)
                if extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION
                    || extension_uri == crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION
                {
                    _found_affinidi_extension = true;

                    // Check all metadata locations for this extension
                    for (idx, metadata_opt) in metadata_locations
                        .iter()
                        .enumerate()
                    {
                        if let Some(meta) = metadata_opt
                            && let Some(extension_payload) = meta.get(extension_uri)
                        {
                            debug!(
                                channel = ctx.channel_name,
                                extension = extension_uri,
                                location = idx,
                                "Found extension payload at metadata location {}",
                                idx
                            );

                            // Validate extension payload against response rules engine if configured
                            if let Some(engine) = ctx.response_rules_engine {
                                match engine.validate(extension_payload, ctx.channel_name) {
                                    Ok(()) => {
                                        debug!(
                                            channel = ctx.channel_name,
                                            extension = extension_uri,
                                            location = idx,
                                            "✓ Response extension validation passed at location {}",
                                            idx
                                        );
                                        // Record successful validation
                                        if let Some(metrics) = ctx.metrics_store {
                                            let channel_config_id = ctx.surface.config_id_string();
                                            metrics
                                                .record_rule_validation(channel_config_id, true)
                                                .await;
                                        }
                                    }
                                    Err(e) => {
                                        error!(
                                            channel = ctx.channel_name,
                                            extension = extension_uri,
                                            location = idx,
                                            error = %e,
                                            "✗ Response extension validation failed at location {}", idx
                                        );
                                        // Record denied validation
                                        if let Some(metrics) = ctx.metrics_store {
                                            let channel_config_id = ctx.surface.config_id_string();
                                            metrics
                                                .record_rule_validation(channel_config_id, false)
                                                .await;
                                        }
                                        return Err(crate::a2a::errors::create_error_response(
                                            StatusCode::BAD_GATEWAY,
                                            &format!("Response extension validation failed: {}", e),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // All response validations passed  - response extensions are optional
    Ok(())
}

/// Check if header is hop-by-hop
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Returns `true` if a header should be forwarded to an upstream request.
///
/// Excludes:
/// - Hop-by-hop headers (see [`is_hop_by_hop_header`])
/// - `content-length` — reqwest sets this automatically from the body
/// - `host` — must be derived from the target URL so TLS SNI matches the upstream
///   certificate; forwarding the inbound `Host` causes TLS handshake failures when
///   the gateway domain differs from the upstream domain (e.g. ngrok vs Google APIs)
/// - `x-transit-token` — a GW1-local continuity proof between the Access Point request
///   and the later Transit Point call. It authorizes the outbound hop on the issuing
///   gateway only and must never be forwarded to the upstream or to a remote gateway
///   (GW2); the cross-gateway trust artifact is the signed workload-binding VP.
/// - `x-gateway-fabric-hops`: the Fabric crossings a request has made. Every Fabric
///   send sets its own, so a copy a caller, agent or peer sent never passes.
/// - `cookie`: the caller's cookies belong to the host it called, which can be
///   the gateway's own dashboard, never to the target.
pub fn should_forward_request_header(name: &str) -> bool {
    let lower = name.to_lowercase();
    !is_hop_by_hop_header(&lower)
        && lower != "content-length"
        && lower != "host"
        && lower != "cookie"
        && lower != "x-transit-token"
        && lower != crate::proxy::fabric_hops::FABRIC_HOPS_HEADER
}

/// The status and code a failed caller identity is answered with: `503` when
/// the trust agent that issues its credential could not be used, which is not
/// the caller's fault and is worth retrying, and `422` for everything else, as
/// before, a payload the identity schema refuses among them.
fn identity_failure(error: &anyhow::Error) -> (StatusCode, &'static str) {
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<crate::vta::VtaError>()
            .is_some()
    }) {
        return (StatusCode::SERVICE_UNAVAILABLE, crate::a2a::errors::ERR_IDENTITY_DID_FAILED);
    }
    (StatusCode::UNPROCESSABLE_ENTITY, crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED)
}

#[cfg(test)]
mod tests {
    use crate::identity::ExpectedReceivers;
    use crate::identity::ssi::vp_replay::FLOW_ACCESS_POINT;
    use crate::identity::test_helpers::{SignedAgentPresentation, signed_agent_presentation};

    #[test]
    fn a_trust_agent_failure_is_503_and_anything_else_stays_422() {
        let unreachable = anyhow::Error::new(crate::vta::VtaError::Transport("connection refused".to_string()))
            .context("Failed to issue or retrieve DID for identity");
        assert_eq!(
            super::identity_failure(&unreachable),
            (axum::http::StatusCode::SERVICE_UNAVAILABLE, crate::a2a::errors::ERR_IDENTITY_DID_FAILED)
        );
        let schema = anyhow::anyhow!("field `model` is required");
        assert_eq!(
            super::identity_failure(&schema),
            (axum::http::StatusCode::UNPROCESSABLE_ENTITY, crate::a2a::errors::ERR_IDENTITY_VALIDATION_FAILED)
        );
    }

    /// A gateway that inspects extensions, watching both agent identity ones.
    fn inspection_config() -> crate::config::GatewayConfig {
        serde_json::from_value(serde_json::json!({
            "tls": {"cert_path": "unused.pem", "key_path": "unused-key.pem"},
            "integration": {"variable_pattern": "\\$\\{([^}]+)\\}", "custom_variable_prefix": "_", "types": [],
                "categories": []},
            "extension_inspection": {"enabled": true, "watch_extensions": [
                crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION,
                crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION
            ]}
        }))
        .unwrap()
    }

    /// The status inspection refuses `body` with, if any, on a surface whose
    /// rules require `cloudProvider` to be `local`, watching both agent
    /// identity extensions.
    async fn inspected(
        body: serde_json::Value,
        verified_presentation: bool,
    ) -> Option<axum::http::StatusCode> {
        let config = inspection_config();
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(serde_json::json!({
            "name": "a-party",
            "access_point": { "listen_address": "http://localhost:8700", "route": "/agents/a", "protocol": "a2a" },
            "target": { "endpoint": "fabric://gw-2/b-party" }
        }))
        .unwrap();
        let rules = Some(std::sync::Arc::new(
            crate::proxy::RulesEngine::new(&crate::config::ExtensionRules {
                json_schema: None,
                rules: vec![crate::config::ValidationRule::Equals {
                    path: "cloudProvider".to_string(),
                    value: serde_json::json!("local"),
                }],
                filter_rules: vec![],
                default_action: None,
            })
            .unwrap(),
        ));
        let context = super::ResponseExtensionInspectionContext {
            config: &config,
            channel_name: "a-party",
            surface: &surface,
            response_rules_engine: &rules,
            metrics_store: &None,
            verified_presentation,
        };
        super::inspect_response_extensions(&serde_json::to_vec(&body).unwrap(), &context)
            .await
            .err()
            .map(|refusal| refusal.status())
    }

    fn answer_with(
        extension: &str,
        payload: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "kind": "message",
                "role": "agent",
                "parts": [],
                "extensions": [extension],
                "metadata": { extension: payload }
            }
        })
    }

    #[tokio::test]
    async fn a_verified_presentation_is_not_checked_against_the_raw_payload_rules() {
        let answer = answer_with(
            crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION,
            serde_json::json!({ "verifiablePresentation": "signed.vp.jwt" }),
        );

        let unverified = inspected(answer.clone(), false).await;
        let verified = inspected(answer, true).await;

        assert_eq!(unverified, Some(axum::http::StatusCode::BAD_GATEWAY));
        assert_eq!(verified, None, "a verified presentation skips the raw-payload rules");
    }

    #[tokio::test]
    async fn a_raw_identity_is_still_checked_beside_a_verified_presentation() {
        let answer = answer_with(
            crate::config::AFFINIDI_AGENT_IDENTITY_EXTENSION,
            serde_json::json!({ "cloudProvider": "elsewhere" }),
        );

        let result = inspected(answer, true).await;

        assert_eq!(result, Some(axum::http::StatusCode::BAD_GATEWAY));
    }

    fn test_facts() -> crate::audit::request_events::RequestFacts<'static> {
        crate::audit::request_events::RequestFacts {
            surface_id: "test",
            channel_name: "test",
            trace_id: None,
            via_fabric: false,
        }
    }

    #[tokio::test]
    async fn mcp_signed_aliases_preserve_verification_and_reject_spoofing() {
        use crate::identity::ssi::verifier::{LocalVerifier, Verifier};
        use serde_json::json;

        let SignedAgentPresentation {
            issuer_did,
            holder_did,
            presentation,
            issuer,
            _temporary,
        } = signed_agent_presentation().await;
        let verifier = LocalVerifier::new(crate::gateways::did_cache::shared_resolver().clone());
        assert_eq!(
            verifier
                .verify_vp(&presentation)
                .await
                .unwrap()
                .holder_did,
            holder_did
        );

        for key in [
            crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION,
            crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY,
            crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION,
            crate::config::MCP_AGENT_IDENTITY_BINDING_KEY,
        ] {
            let mut body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": {key: {"verifiablePresentation": presentation.to_string(), "did": holder_did}}}});
            let verified = super::verify_mcp_metadata_identity(
                body.to_string().as_bytes(),
                Some(&issuer),
                &test_facts(),
                Some(&peer_issuers(&issuer_did)),
                &crate::identity::ExpectedReceivers::Unchecked,
                FLOW_ACCESS_POINT,
            )
            .await
            .unwrap()
            .binding
            .unwrap();
            assert!(verified.verified);
            assert_eq!(verified.agent_did, holder_did);
            assert_eq!(verified.gateway_did, issuer_did);
            crate::mcp::meta::normalize_metadata(
                &mut body,
                crate::mcp::meta::McpMetadataContext::legacy(Some(crate::config::McpLegacyMetadataOutput::Canonical)),
            )
            .unwrap();
            let canonical = crate::mcp::meta::canonical_key(key);
            assert_eq!(body["params"]["_meta"][canonical]["verifiablePresentation"], presentation.to_string());
            assert!(
                super::verify_mcp_metadata_identity(
                    body.to_string().as_bytes(),
                    Some(&issuer),
                    &test_facts(),
                    Some(&peer_issuers("did:example:untrusted")),
                    &crate::identity::ExpectedReceivers::Unchecked,
                    FLOW_ACCESS_POINT,
                )
                .await
                .is_err()
            );
            body["params"]["_meta"][canonical]["did"] = json!("did:example:spoofed");
            assert!(
                super::verify_mcp_metadata_identity(
                    body.to_string().as_bytes(),
                    Some(&issuer),
                    &test_facts(),
                    Some(&peer_issuers(&issuer_did)),
                    &crate::identity::ExpectedReceivers::Unchecked,
                    FLOW_ACCESS_POINT,
                )
                .await
                .is_err()
            );
        }
        let mut tampered = presentation.clone();
        tampered["proof"]["proofValue"] =
            json!("z11111111111111111111111111111111111111111111111111111111111111111111");
        assert!(
            verifier
                .verify_vp(&tampered)
                .await
                .is_err()
        );
        let mut expired = presentation;
        if expired["verifiableCredential"].is_array() {
            expired["verifiableCredential"][0]["validUntil"] = json!("2000-01-01T00:00:00Z");
        } else {
            expired["verifiableCredential"]["validUntil"] = json!("2000-01-01T00:00:00Z");
        }
        assert!(
            verifier
                .verify_vp(&expired)
                .await
                .is_err()
        );
    }

    fn mcp_body_with_presentation(
        presentation: &serde_json::Value,
        holder_did: &str,
    ) -> String {
        let key = crate::config::MCP_AGENT_IDENTITY_BINDING_KEY;
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": {
            key: {"verifiablePresentation": presentation.to_string(), "did": holder_did}
        }}})
        .to_string()
    }

    #[tokio::test]
    async fn direct_mcp_accepts_a_presentation_forwarded_by_an_upstream_gateway() {
        let SignedAgentPresentation {
            issuer_did,
            holder_did,
            presentation,
            issuer,
            _temporary,
        } = crate::identity::test_helpers::signed_agent_presentation_bound_to("https://gw2.example:8443").await;

        let binding = super::verify_mcp_metadata_identity(
            mcp_body_with_presentation(&presentation, &holder_did).as_bytes(),
            Some(&issuer),
            &test_facts(),
            None,
            &crate::identity::ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap()
        .binding
        .unwrap();

        assert_eq!(binding.agent_did, holder_did);
        assert_eq!(binding.gateway_did, issuer_did);
        assert!(!binding.verified);
    }

    #[tokio::test]
    async fn direct_mcp_refuses_a_forwarded_audit_only_presentation() {
        let SignedAgentPresentation {
            holder_did,
            presentation,
            issuer,
            _temporary,
            ..
        } = crate::identity::test_helpers::signed_agent_presentation_bound_to(
            crate::identity::vc_issuer::AUDIT_ONLY_VP_DOMAIN,
        )
        .await;

        assert!(
            super::verify_mcp_metadata_identity(
                mcp_body_with_presentation(&presentation, &holder_did).as_bytes(),
                Some(&issuer),
                &test_facts(),
                None,
                &crate::identity::ExpectedReceivers::Unchecked,
                FLOW_ACCESS_POINT,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn mcp_binding_aliases_do_not_bypass_validation() {
        use crate::config::{ChannelProtocol, MCP_AGENT_IDENTITY_BINDING_KEY, MCP_AGENT_IDENTITY_CREDENTIAL_KEY};
        use serde_json::json;
        for key in [
            MCP_AGENT_IDENTITY_BINDING_KEY,
            MCP_AGENT_IDENTITY_CREDENTIAL_KEY,
            crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION,
            crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION,
        ] {
            let body = json!({"method": "tools/call", "params": {"_meta": {key: {"did": "did:example:unverified"}}}});
            let error = super::extract_identity_binding_vp(
                body.to_string().as_bytes(),
                &ChannelProtocol::Mcp,
                &None,
                "test",
                None,
                &crate::identity::ExpectedReceivers::Unchecked,
                FLOW_ACCESS_POINT,
            )
            .await
            .unwrap_err();
            assert!(
                error
                    .detail
                    .contains("requires a presentation"),
                "{error}"
            );
            let body = json!({"method": "tools/call", "params": {"_meta": {key: {"verifiablePresentation": "signed.proof.value"}}}});
            assert_eq!(
                super::extract_identity_binding_vp_jwt(body.to_string().as_bytes(), &ChannelProtocol::Mcp).as_deref(),
                Some("signed.proof.value")
            );
            assert!(
                super::extract_identity_binding_vp(
                    body.to_string().as_bytes(),
                    &ChannelProtocol::Mcp,
                    &None,
                    "test",
                    None,
                    &crate::identity::ExpectedReceivers::Unchecked,
                    FLOW_ACCESS_POINT
                )
                .await
                .is_err()
            );
        }
    }

    /// The issuers of a fabric connection whose peer attested `attested`.
    fn peer_issuers(attested: &str) -> crate::gateways::types::PeerIssuers {
        crate::gateways::types::PeerIssuers {
            attested: Some(attested.to_string()),
            trusted: Vec::new(),
        }
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn a_surface_context_holds_secrets_to_the_surfaces_tenant_under_the_configured_mode() {
        use crate::config::credential_policy::{CredentialPolicyConfig, RuleMode, TEST_CREDENTIAL_POLICY};
        let surface = crate::config::agent_surface::AgentSurface {
            surface_id: "surface-456".into(),
            tenant_id: Some("tenant-a".into()),
            ..Default::default()
        };
        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            let policy: &'static CredentialPolicyConfig = Box::leak(Box::new(CredentialPolicyConfig {
                tenant_credential_isolation: mode,
                ..Default::default()
            }));
            let context = TEST_CREDENTIAL_POLICY
                .sync_scope(policy, || MetadataRuntimeContext::for_surface(&surface, Some("trace-123")));
            assert_eq!(context.request_id, Some("trace-123"));
            assert_eq!(context.surface_id, Some("surface-456"));
            assert_eq!(context.tenancy.tenant_id, Some("tenant-a"));
            assert_eq!(context.tenancy.mode, mode);
        }
    }

    #[tokio::test]
    async fn metadata_runtime_helpers_resolve_supported_values() {
        let input = json!({
            "request": "$REQUEST_ID",
            "surface": "$SURFACE_ID",
            "time": "$TIMESTAMP",
            "literal": "$CALLER_DID"
        });
        let resolved = resolve_metadata_references(
            &input,
            &None,
            "test-surface",
            MetadataRuntimeContext {
                request_id: Some("trace-123"),
                surface_id: Some("surface-456"),
                ..Default::default()
            },
        )
        .await
        .expect("metadata helpers resolve");

        assert_eq!(resolved["request"], "trace-123");
        assert_eq!(resolved["surface"], "surface-456");
        assert!(
            resolved["time"]
                .as_str()
                .unwrap()
                .contains('T')
        );
        assert_eq!(resolved["literal"], "$CALLER_DID");
    }

    async fn resolve_secret(
        store: &Option<Arc<dyn crate::secrets::SecretsStore>>,
        tenant_id: Option<&str>,
        mode: crate::config::credential_policy::RuleMode,
        secret_id: &str,
    ) -> Result<JsonValue, String> {
        resolve_metadata_references(
            &json!({"nested": [{"key": format!("$SECRET:{secret_id}")}]}),
            store,
            "test-surface",
            MetadataRuntimeContext {
                tenancy: crate::tenancy::SurfaceTenancy { tenant_id, mode },
                ..Default::default()
            },
        )
        .await
        .map(|resolved| resolved["nested"][0]["key"].clone())
        .map_err(|error| error.to_string())
    }

    #[tokio::test]
    async fn a_metadata_secret_resolves_only_within_the_surfaces_tenant() {
        use crate::config::credential_policy::RuleMode;
        let (_dir, store) = crate::secrets::test_support::tenant_secrets().await;

        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            assert_eq!(resolve_secret(&store, Some("tenant-a"), mode, "own").await, Ok(json!("own-value")));
            assert_eq!(
                resolve_secret(&store, Some("tenant-a"), mode, "other").await,
                Err("Secret with secret_id 'other' not found".to_string()),
                "{mode:?}"
            );
            assert_eq!(
                resolve_secret(&store, Some("tenant-a"), mode, "missing").await,
                Err("Secret with secret_id 'missing' not found".to_string()),
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_surface_with_no_tenant_resolves_a_metadata_secret_of_any_tenant() {
        use crate::config::credential_policy::RuleMode;
        let (_dir, store) = crate::secrets::test_support::tenant_secrets().await;

        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            for secret_id in ["own", "wide", "other"] {
                assert_eq!(
                    resolve_secret(&store, None, mode, secret_id).await,
                    Ok(json!(format!("{secret_id}-value"))),
                    "{mode:?}"
                );
            }
            assert_eq!(
                resolve_secret(&store, None, mode, "missing").await,
                Err("Secret with secret_id 'missing' not found".to_string()),
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_appliance_wide_metadata_secret_resolves_on_a_tenant_surface_only_in_warn_mode() {
        use crate::config::credential_policy::RuleMode;
        let (_dir, store) = crate::secrets::test_support::tenant_secrets().await;

        assert_eq!(resolve_secret(&store, Some("tenant-a"), RuleMode::Warn, "wide").await, Ok(json!("wide-value")));
        assert_eq!(
            resolve_secret(&store, Some("tenant-a"), RuleMode::Enforce, "wide").await,
            Err("Secret with secret_id 'wide' not found".to_string())
        );
    }

    #[test]
    fn transit_token_and_authorization_are_never_forwarded() {
        // GW1-local headers must not cross to the upstream or to GW2.
        assert!(!should_forward_request_header("X-Transit-Token"));
        assert!(!should_forward_request_header("x-transit-token"));
        assert!(should_forward_request_header("Authorization"));
        // Ordinary headers still forward.
        assert!(should_forward_request_header("Content-Type"));
        assert!(should_forward_request_header("X-Custom-Trace"));
    }

    #[test]
    fn the_callers_cookies_are_never_forwarded() {
        assert!(!should_forward_request_header("Cookie"));
        assert!(!should_forward_request_header("cookie"));
        assert!(should_forward_request_header("Cookie-Policy"));
    }

    #[test]
    fn a_fabric_hop_count_is_never_forwarded_as_its_sender_sent_it() {
        // Every Fabric send sets its own; a caller's, agent's or peer's never passes.
        assert!(!should_forward_request_header("X-Gateway-Fabric-Hops"));
        assert!(!should_forward_request_header("x-gateway-fabric-hops"));
    }

    // ── Identity binding issuer trust ────────────────────────────────────────

    #[test]
    fn binding_issuer_trust_accepts_the_sending_connections_attested_issuer() {
        assert_eq!(
            evaluate_binding_issuer_trust("did:web:gw1", Some(&peer_issuers("did:web:gw1"))),
            BindingIssuerDecision::Trusted
        );
    }

    #[test]
    fn binding_issuer_trust_accepts_allowlisted_issuer() {
        let anchor = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: vec!["did:web:relay".to_string(), "did:web:gw1".to_string()],
        };
        assert_eq!(evaluate_binding_issuer_trust("did:web:gw1", Some(&anchor)), BindingIssuerDecision::Trusted);
    }

    #[test]
    fn binding_issuer_trust_rejects_an_issuer_the_connection_does_not_know() {
        let anchor = crate::gateways::types::PeerIssuers {
            attested: Some("did:web:gw1".to_string()),
            trusted: vec!["did:web:relay".to_string()],
        };
        assert_eq!(evaluate_binding_issuer_trust("did:web:attacker", Some(&anchor)), BindingIssuerDecision::Reject);
    }

    #[test]
    fn binding_issuer_trust_rejects_everything_for_a_connection_without_issuers() {
        let anchor = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: Vec::new(),
        };
        assert_eq!(evaluate_binding_issuer_trust("did:web:gw1", Some(&anchor)), BindingIssuerDecision::Reject);
    }

    #[test]
    fn binding_issuer_trust_is_unanchored_when_no_anchor() {
        assert_eq!(evaluate_binding_issuer_trust("did:web:anyone", None), BindingIssuerDecision::Unanchored);
    }

    #[test]
    fn binding_issuer_trust_never_trusts_a_missing_issuer() {
        assert_eq!(evaluate_binding_issuer_trust("", None), BindingIssuerDecision::Unanchored);
        assert_eq!(
            evaluate_binding_issuer_trust("", Some(&peer_issuers("did:web:gw1"))),
            BindingIssuerDecision::Reject
        );
    }

    #[tokio::test]
    async fn a2a_binding_without_trust_anchor_is_surfaced_unverified() {
        use crate::config::{AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION, ChannelProtocol};

        let SignedAgentPresentation {
            issuer_did,
            holder_did,
            presentation,
            issuer,
            _temporary,
        } = signed_agent_presentation().await;
        let selector = Some(std::sync::Arc::new(crate::identity::IdentitySelector::new(&json!({}), issuer).unwrap()));
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {"message": {"metadata": {
                AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION: {"verifiablePresentation": presentation.to_string()}
            }}}
        })
        .to_string();
        let body = body.as_bytes();
        let protocol = ChannelProtocol::A2a;

        let unanchored = extract_identity_binding_vp(
            body,
            &protocol,
            &selector,
            "test",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap()
        .expect("binding is surfaced to OPA");
        assert!(!unanchored.verified, "a binding with no trust anchor must not report verified");
        assert_eq!(unanchored.agent_did, holder_did);
        assert_eq!(unanchored.gateway_did, issuer_did);

        let attested = crate::gateways::types::PeerIssuers {
            attested: Some(issuer_did.clone()),
            trusted: Vec::new(),
        };
        let anchored = extract_identity_binding_vp(
            body,
            &protocol,
            &selector,
            "test",
            Some(&attested),
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(anchored.verified);

        let allowed = crate::gateways::types::PeerIssuers {
            attested: None,
            trusted: vec![issuer_did.clone()],
        };
        let allowlisted = extract_identity_binding_vp(
            body,
            &protocol,
            &selector,
            "test",
            Some(&allowed),
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(allowlisted.verified);

        let other = crate::gateways::types::PeerIssuers {
            attested: Some("did:example:other".to_string()),
            trusted: Vec::new(),
        };
        assert!(
            extract_identity_binding_vp(
                body,
                &protocol,
                &selector,
                "test",
                Some(&other),
                &ExpectedReceivers::Unchecked,
                FLOW_ACCESS_POINT
            )
            .await
            .is_err()
        );
    }

    const ACCESS_POINT_ORIGIN: &str = "https://gateway.example";

    /// Each domain a caller can name that this Access Point refuses, with the
    /// signed presentation naming it.
    async fn presentations_for_another_receiver() -> Vec<(Option<&'static str>, SignedAgentPresentation)> {
        let mut presentations = Vec::new();
        for domain in [
            Some("https://other.example"),
            Some("did:web:receiver.example"),
            None,
            Some("urn:agent-gateway:label:answer"),
        ] {
            let signed = match domain {
                Some(domain) => crate::identity::test_helpers::signed_agent_presentation_bound_to(domain).await,
                None => signed_agent_presentation().await,
            };
            presentations.push((domain, signed));
        }
        presentations
    }

    #[tokio::test]
    async fn a_caller_presentation_naming_another_receiver_refuses_the_request() {
        for (domain, signed) in presentations_for_another_receiver().await {
            let selector = Arc::new(
                crate::identity::IdentitySelector::new(&json!({ "type": "object" }), signed.issuer.clone()).unwrap(),
            );
            let ext = json!({ "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() });
            let resolution = resolve_inbound_credential_identity(
                &ext,
                &Some(selector),
                "test-channel",
                &ExpectedReceivers::origins([ACCESS_POINT_ORIGIN]),
            )
            .await;
            assert!(matches!(resolution, CredentialResolution::NotForThisReceiver), "{domain:?}: {resolution:?}");
        }
    }

    #[tokio::test]
    async fn a_caller_presentation_naming_the_access_point_origin_is_verified() {
        let signed =
            crate::identity::test_helpers::signed_agent_presentation_bound_to("https://Gateway.Example:443/a2a").await;
        let selector = Arc::new(
            crate::identity::IdentitySelector::new(&json!({ "type": "object" }), signed.issuer.clone()).unwrap(),
        );
        let ext = json!({ "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() });
        let receivers = ExpectedReceivers::origins(["http://localhost:8080", ACCESS_POINT_ORIGIN]);

        match resolve_inbound_credential_identity(&ext, &Some(selector.clone()), "test-channel", &receivers).await {
            CredentialResolution::Verified(result) => assert_eq!(result.did, signed.holder_did),
            other => panic!("expected a verified presentation, got {other:?}"),
        }
        assert!(
            matches!(
                resolve_inbound_credential_identity(
                    &ext,
                    &Some(selector),
                    "test-channel",
                    &ExpectedReceivers::origins(Vec::<String>::new())
                )
                .await,
                CredentialResolution::NotForThisReceiver
            ),
            "an Access Point with no external_urls accepts no presentation"
        );
    }

    #[tokio::test]
    async fn a_binding_presentation_naming_another_receiver_is_refused_before_it_is_verified() {
        use crate::config::{AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION, ChannelProtocol};
        let signed = crate::identity::test_helpers::signed_agent_presentation_bound_to("https://other.example").await;
        let (issuer, _files) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer.with_verifier(Arc::new(crate::identity::test_helpers::NeverVerifies)));
        let selector = Some(Arc::new(crate::identity::IdentitySelector::new(&json!({}), issuer).unwrap()));
        let body = json!({"params": {"message": {"metadata": {
            AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION: {"verifiablePresentation": signed.presentation.to_string()}
        }}}})
        .to_string();

        let error = extract_identity_binding_vp(
            body.as_bytes(),
            &ChannelProtocol::A2a,
            &selector,
            "test",
            None,
            &ExpectedReceivers::origins([ACCESS_POINT_ORIGIN]),
            FLOW_ACCESS_POINT,
        )
        .await
        .expect_err("the binding is refused");

        assert!(error.refusal.is_some(), "{error}");
    }

    #[tokio::test]
    async fn a_binding_presentation_naming_another_receiver_is_a_receiver_refusal() {
        use crate::config::{AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION, ChannelProtocol};
        let receivers = ExpectedReceivers::origins([ACCESS_POINT_ORIGIN]);
        for (domain, signed) in presentations_for_another_receiver().await {
            let selector =
                Some(Arc::new(crate::identity::IdentitySelector::new(&json!({}), signed.issuer.clone()).unwrap()));
            let body = json!({"params": {"message": {"metadata": {
                AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION: {"verifiablePresentation": signed.presentation.to_string()}
            }}}})
            .to_string();
            let error = extract_identity_binding_vp(
                body.as_bytes(),
                &ChannelProtocol::A2a,
                &selector,
                "test",
                None,
                &receivers,
                FLOW_ACCESS_POINT,
            )
            .await
            .expect_err("the binding is refused");
            assert!(error.refusal.is_some(), "{domain:?}: {error}");
        }
        let signed = crate::identity::test_helpers::signed_agent_presentation_bound_to(ACCESS_POINT_ORIGIN).await;
        let selector =
            Some(Arc::new(crate::identity::IdentitySelector::new(&json!({}), signed.issuer.clone()).unwrap()));
        let body = json!({"params": {"message": {"metadata": {
            AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION: {"verifiablePresentation": signed.presentation.to_string()}
        }}}})
        .to_string();
        let binding = extract_identity_binding_vp(
            body.as_bytes(),
            &ChannelProtocol::A2a,
            &selector,
            "test",
            None,
            &receivers,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap()
        .expect("a binding naming the Access Point is verified");
        assert_eq!(binding.agent_did, signed.holder_did);
    }

    /// Counts the presentations it is asked to verify, and accepts none.
    #[derive(Default)]
    struct CountsVerifications(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl crate::identity::ssi::verifier::Verifier for CountsVerifications {
        async fn verify_vp(
            &self,
            _presentation: &serde_json::Value,
        ) -> anyhow::Result<crate::identity::ssi::verifier::VpVerificationResult> {
            self.0
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            anyhow::bail!("not verified")
        }
    }

    async fn counting_selector()
    -> (Arc<CountsVerifications>, Option<Arc<crate::identity::IdentitySelector>>, tempfile::TempDir) {
        let verifier = Arc::new(CountsVerifications::default());
        let (issuer, files) = crate::identity::test_helpers::test_vc_issuer().await;
        let selector =
            crate::identity::IdentitySelector::new(&json!({}), Arc::new(issuer.with_verifier(verifier.clone())))
                .unwrap();
        (verifier, Some(Arc::new(selector)), files)
    }

    #[tokio::test]
    async fn a_presentation_whose_extension_is_listed_many_times_is_verified_once() {
        let (verifier, selector, _files) = counting_selector().await;
        let uri = crate::config::AFFINIDI_AGENT_IDENTITY_CREDENTIAL_EXTENSION;
        let config = inspection_config();
        let surface: crate::config::agent_surface::AgentSurface = serde_json::from_value(json!({
            "name": "a-party",
            "access_point": { "listen_address": "http://localhost:8700", "route": "/agents/a", "protocol": "a2a" },
            "target": { "endpoint": "https://agent.example" }
        }))
        .unwrap();
        let context = crate::protocols::extensions::ExtensionInspectionContext {
            config: &config,
            channel_name: "a-party",
            surface: &surface,
            rules_engine: &None,
            identity_selector: &selector,
            source_authenticated: false,
            metrics_store: &None,
            ws_state: &None,
            receivers: &ExpectedReceivers::Unchecked,
        };
        let body = json!({"params": {"message": {
            "extensions": vec![uri; 50],
            "metadata": { uri: { "verifiablePresentation": "{}" } }
        }}})
        .to_string();

        let inspected = crate::protocols::extensions::inspect_message_extensions(body.as_bytes(), &context).await;

        assert!(inspected.is_ok_and(|identity| identity.is_none()));
        assert_eq!(
            verifier
                .0
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn one_request_has_at_most_two_presentations_verified() {
        use crate::observability::policy_audit::{RequestScope, in_request};
        let (verifier, selector, _files) = counting_selector().await;
        let present = |number: usize| {
            let extension = json!({ "verifiablePresentation": json!({ "id": number }).to_string() });
            let selector = selector.clone();
            async move {
                resolve_inbound_credential_identity(&extension, &selector, "test", &ExpectedReceivers::Unchecked).await
            }
        };
        let verified = || {
            verifier
                .0
                .load(std::sync::atomic::Ordering::Relaxed)
        };

        let (last, logs) = warnings_logged_by(in_request(RequestScope::fresh(), async {
            for number in 0..4 {
                present(number).await;
            }
            present(4).await
        }))
        .await;
        assert!(matches!(last, CredentialResolution::Rejected), "{last:?}");
        assert_eq!(verified(), 2, "every presentation after the second is refused unread");
        assert!(logs.contains("more than 2 presentations"), "{logs}");

        in_request(RequestScope::fresh(), present(5)).await;
        assert_eq!(verified(), 3, "another request starts its own count");
    }

    #[tokio::test]
    async fn credential_identity_did_only_yields_no_identity() {
        let ext = json!({ "did": "did:web:agent.example" });
        assert!(
            matches!(
                resolve_inbound_credential_identity(&ext, &None, "test-channel", &ExpectedReceivers::Unchecked).await,
                CredentialResolution::Absent
            ),
            "a bare did claim must not become the caller identity"
        );
    }

    #[tokio::test]
    async fn credential_identity_none_when_neither_vp_nor_did() {
        let ext = json!({ "unrelated": "value" });
        assert!(matches!(
            resolve_inbound_credential_identity(&ext, &None, "test-channel", &ExpectedReceivers::Unchecked).await,
            CredentialResolution::Absent
        ));
    }

    #[tokio::test]
    async fn credential_identity_vp_without_verifier_is_rejected() {
        let ext = json!({
            "verifiablePresentation": "not-a-real-jwt",
            "did": "did:web:agent.example"
        });
        assert!(
            matches!(
                resolve_inbound_credential_identity(&ext, &None, "test-channel", &ExpectedReceivers::Unchecked).await,
                CredentialResolution::Rejected
            ),
            "an unverifiable presentation must not fall back to the did claim"
        );
    }

    /// Writes what the gateway logs into a buffer a test reads.
    struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(
            &mut self,
            bytes: &[u8],
        ) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap()
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `work` returns and the warnings logged while it runs.
    async fn warnings_logged_by<T>(work: impl std::future::Future<Output = T>) -> (T, String) {
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || CapturedLogs(writer.clone()))
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let output = work.await;
        drop(guard);
        let logs = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        (output, logs)
    }

    /// A presentation the gateway refuses before checking any signature: it carries more credentials
    /// than a presentation may.
    fn presentation_of_too_many_credentials() -> String {
        json!({ "holder": "did:web:agent.example", "verifiableCredential": vec![json!({}); 17] }).to_string()
    }

    async fn selector_for_tests() -> (Arc<crate::identity::IdentitySelector>, tempfile::TempDir) {
        let (issuer, dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let selector =
            Arc::new(crate::identity::IdentitySelector::new(&json!({ "type": "object" }), Arc::new(issuer)).unwrap());
        (selector, dir)
    }

    /// A verified binding presentation of `alpha` carrying `count` credentials.
    fn verified_binding_with_credentials(count: usize) -> crate::identity::vc_issuer::VerifiedAgentPresentation {
        crate::identity::vc_issuer::VerifiedAgentPresentation {
            holder_did: "did:example:alpha".to_string(),
            subject_id: Some("did:example:alpha".to_string()),
            issuer_did: Some("did:example:issuer".to_string()),
            identity_fields: std::collections::HashMap::new(),
            raw_credentials: (0..count)
                .map(|_| {
                    json!({
                        "@context": ["https://www.w3.org/ns/credentials/v2"],
                        "type": ["VerifiableCredential"],
                        "issuer": "did:example:issuer",
                        "credentialSubject": { "id": "did:example:alpha" },
                        "proof": {
                            "type": "DataIntegrityProof",
                            "cryptosuite": "eddsa-jcs-2022",
                            "verificationMethod": "did:example:issuer#key-1",
                            "proofPurpose": "assertionMethod",
                            "proofValue": format!("z{}", uuid::Uuid::new_v4().simple()),
                        }
                    })
                })
                .collect(),
            domains: Vec::new(),
            presented: crate::identity::ssi::vp_replay::Presented::new("did:example:alpha", Vec::new()),
        }
    }

    #[tokio::test]
    async fn a_binding_keeps_credentials_the_gateway_can_pass_on_with_its_own() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let binding = identity_binding_from_verified(
            verified_binding_with_credentials(15),
            None,
            &issuer,
            "test",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        .unwrap_or_else(|error| panic!("15 credentials fit with the gateway's own: {}", error.detail))
        .expect("a binding");

        assert_eq!(
            binding
                .inbound_credentials
                .len(),
            15
        );
    }

    #[tokio::test]
    async fn an_a2a_binding_of_more_credentials_than_the_gateway_can_pass_on_is_refused_before_it_is_verified() {
        let (issuer, _files) = crate::identity::test_helpers::test_vc_issuer().await;
        let issuer = Arc::new(issuer.with_verifier(Arc::new(crate::identity::test_helpers::NeverVerifies)));
        let selector = Some(Arc::new(crate::identity::IdentitySelector::new(&json!({}), issuer).unwrap()));
        let presentation =
            json!({ "holder": "did:example:alpha", "verifiableCredential": vec![json!({}); 16] }).to_string();
        let body = json!({ "params": { "message": { "metadata": {
            crate::config::AFFINIDI_AGENT_IDENTITY_BINDING_EXTENSION: { "verifiablePresentation": presentation }
        } } } });

        let Err(error) = extract_identity_binding_vp(
            body.to_string().as_bytes(),
            &crate::config::ChannelProtocol::A2a,
            &selector,
            "test",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        else {
            panic!("16 credentials and the gateway's own would be 17");
        };

        assert!(
            error
                .detail
                .contains("more than 15 credentials"),
            "{}",
            error.detail
        );
    }

    /// Accepts every presentation, as one of `alpha` carrying the credentials it holds.
    struct AcceptsEverything;

    #[async_trait::async_trait]
    impl crate::identity::ssi::verifier::Verifier for AcceptsEverything {
        async fn verify_vp(
            &self,
            presentation: &serde_json::Value,
        ) -> anyhow::Result<crate::identity::ssi::verifier::VpVerificationResult> {
            let raw_credentials = presentation["verifiableCredential"]
                .as_array()
                .unwrap()
                .clone();
            Ok(crate::identity::ssi::verifier::VpVerificationResult {
                holder_did: "did:example:alpha".to_string(),
                credentials: vec![crate::identity::ssi::verifier::VcVerificationResult {
                    issuer_did: "did:example:issuer".to_string(),
                    subject_did: "did:example:alpha".to_string(),
                    identity_fields: std::collections::HashMap::new(),
                }],
                raw_credentials,
                domains: Vec::new(),
                challenge: None,
                replay_keys: vec![None],
            })
        }
    }

    /// Refuses every presentation.
    struct RefusesEverything;

    #[async_trait::async_trait]
    impl crate::identity::ssi::verifier::Verifier for RefusesEverything {
        async fn verify_vp(
            &self,
            _: &serde_json::Value,
        ) -> anyhow::Result<crate::identity::ssi::verifier::VpVerificationResult> {
            anyhow::bail!("refused")
        }
    }

    /// What an MCP request gets whose metadata carries `presentations`, each a key and how many
    /// credentials it carries, each a [`verified_binding_with_credentials`] one changed by `edit`.
    async fn mcp_binding_of(
        verifier: Arc<dyn crate::identity::ssi::verifier::Verifier>,
        presentations: &[(&str, usize)],
        claimed_did: &str,
        edit: impl Fn(&mut serde_json::Value),
        issuers: Option<&crate::gateways::types::PeerIssuers>,
    ) -> Result<McpPresentations, BindingVpError> {
        let (issuer, _files) = crate::identity::test_helpers::test_vc_issuer().await;
        let metadata = presentations
            .iter()
            .map(|(key, count)| {
                let mut credentials = verified_binding_with_credentials(*count).raw_credentials;
                credentials
                    .iter_mut()
                    .for_each(&edit);
                let presentation = json!({ "holder": "did:example:alpha", "verifiableCredential": credentials });
                (key.to_string(), json!({ "verifiablePresentation": presentation.to_string(), "did": claimed_did }))
            })
            .collect::<serde_json::Map<_, _>>();
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": metadata }});
        super::verify_mcp_metadata_identity(
            body.to_string().as_bytes(),
            Some(&Arc::new(issuer.with_verifier(verifier))),
            &test_facts(),
            issuers,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
    }

    const BINDING_KEY: &str = crate::config::MCP_AGENT_IDENTITY_BINDING_KEY;
    const CREDENTIAL_KEY: &str = crate::config::MCP_AGENT_IDENTITY_CREDENTIAL_KEY;

    #[tokio::test]
    async fn an_mcp_request_goes_on_without_a_binding_the_gateway_cannot_pass_on() {
        type Edit = fn(&mut serde_json::Value);
        let cases: [(&str, usize, Edit); 5] = [
            ("more than 15 credentials", 16, |_| {}),
            ("over 224 KiB", 1, |credential| credential["padding"] = json!("x".repeat(225 * 1024))),
            ("a context the gateway does not carry", 1, |credential| {
                credential["@context"] = json!(["https://issuer.example/contexts/employee/v1"]);
            }),
            ("a context of its own", 1, |credential| {
                credential["@context"] = json!([{ "name": "https://vocab.example/name" }]);
            }),
            ("a number the gateway cannot sign", 1, |credential| {
                credential["credentialSubject"]["https://vocab.example/n"] = serde_json::from_str("1e-7").unwrap();
            }),
        ];
        for (what, count, edit) in cases {
            for key in [BINDING_KEY, CREDENTIAL_KEY] {
                let binding =
                    mcp_binding_of(Arc::new(AcceptsEverything), &[(key, count)], "did:example:alpha", edit, None).await;

                let presentations = binding.unwrap_or_else(|error| panic!("{what}: {error}"));
                assert!(
                    presentations
                        .binding
                        .is_none(),
                    "{what}"
                );
                assert_eq!(
                    presentations.presented,
                    crate::identity::ssi::vp_replay::Presented::new("did:example:alpha", vec![None]),
                    "{what}: the presentation is used all the same"
                );
            }
        }

        let binding =
            mcp_binding_of(Arc::new(AcceptsEverything), &[(BINDING_KEY, 15)], "did:example:alpha", |_| {}, None).await;
        assert!(
            matches!(binding, Ok(McpPresentations { binding: Some(_), .. })),
            "15 credentials are passed on: {:?}",
            binding.err()
        );
    }

    #[tokio::test]
    async fn an_mcp_request_with_one_presentation_the_gateway_cannot_pass_on_has_no_binding() {
        for presentations in [[(BINDING_KEY, 16), (CREDENTIAL_KEY, 1)], [(BINDING_KEY, 1), (CREDENTIAL_KEY, 16)]] {
            let binding =
                mcp_binding_of(Arc::new(AcceptsEverything), &presentations, "did:example:alpha", |_| {}, None).await;

            assert!(
                matches!(binding, Ok(McpPresentations { binding: None, .. })),
                "{presentations:?}: {:?}",
                binding.err()
            );
        }
    }

    #[tokio::test]
    async fn an_invalid_mcp_presentation_the_gateway_could_not_pass_on_is_still_refused() {
        let accepts = || Arc::new(AcceptsEverything);
        let sixteen = [(BINDING_KEY, 16)];
        let unverified = mcp_binding_of(Arc::new(RefusesEverything), &sixteen, "did:example:alpha", |_| {}, None).await;
        let another_did = mcp_binding_of(accepts(), &sixteen, "did:example:bravo", |_| {}, None).await;
        let another_subject = mcp_binding_of(
            accepts(),
            &sixteen,
            "did:example:alpha",
            |credential| credential["credentialSubject"]["id"] = json!("did:example:bravo"),
            None,
        )
        .await;
        let untrusted_issuer = mcp_binding_of(
            accepts(),
            &sixteen,
            "did:example:alpha",
            |_| {},
            Some(&peer_issuers("did:example:another-issuer")),
        )
        .await;

        for (what, binding) in [
            ("a presentation that fails verification", unverified),
            ("one of another DID than the request claims", another_did),
            ("one of another subject's credential", another_subject),
            ("one from an issuer the connection does not trust", untrusted_issuer),
        ] {
            assert!(binding.is_err(), "{what} must refuse the request");
        }
    }

    #[tokio::test]
    async fn a_second_mcp_presentation_is_verified_after_one_the_gateway_cannot_pass_on() {
        /// Accepts presentations of 16 credentials only.
        struct AcceptsSixteen;

        #[async_trait::async_trait]
        impl crate::identity::ssi::verifier::Verifier for AcceptsSixteen {
            async fn verify_vp(
                &self,
                presentation: &serde_json::Value,
            ) -> anyhow::Result<crate::identity::ssi::verifier::VpVerificationResult> {
                anyhow::ensure!(
                    presentation["verifiableCredential"]
                        .as_array()
                        .is_some_and(|credentials| credentials.len() == 16),
                    "refused"
                );
                AcceptsEverything
                    .verify_vp(presentation)
                    .await
            }
        }

        let binding = mcp_binding_of(
            Arc::new(AcceptsSixteen),
            &[(BINDING_KEY, 16), (CREDENTIAL_KEY, 1)],
            "did:example:alpha",
            |_| {},
            None,
        )
        .await;

        assert!(binding.is_err(), "an invalid second presentation must refuse the request");
    }

    #[tokio::test]
    async fn a_binding_whose_credentials_leave_no_room_for_the_gateways_own_is_refused() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let mut verified = verified_binding_with_credentials(1);
        verified.raw_credentials[0]["padding"] = json!("x".repeat(225 * 1024));

        let Err(error) = identity_binding_from_verified(
            verified,
            None,
            &issuer,
            "test",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        else {
            panic!("credentials over 224 KiB leave no room for the gateway's own");
        };

        assert!(
            error
                .detail
                .contains("224 KiB"),
            "{}",
            error.detail
        );
    }

    #[tokio::test]
    async fn a_binding_with_more_credentials_than_the_gateway_can_pass_on_is_refused() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let Err(error) = identity_binding_from_verified(
            verified_binding_with_credentials(16),
            None,
            &issuer,
            "test",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        )
        .await
        else {
            panic!("16 credentials and the gateway's own would be 17");
        };

        assert!(
            error
                .detail
                .contains("more than 15 credentials"),
            "{}",
            error.detail
        );
    }

    #[tokio::test]
    async fn a_refused_credential_presentation_is_logged_with_why_it_was_refused() {
        let (selector, _dir) = selector_for_tests().await;
        let ext = json!({ "verifiablePresentation": presentation_of_too_many_credentials() });

        let (resolution, logs) = warnings_logged_by(resolve_inbound_credential_identity(
            &ext,
            &Some(selector),
            "test-channel",
            &ExpectedReceivers::Unchecked,
        ))
        .await;

        assert!(matches!(resolution, CredentialResolution::Rejected));
        assert!(logs.contains("VP carries more than 16 credentials"), "{logs}");
    }

    #[tokio::test]
    async fn a_refused_binding_presentation_is_logged_with_why_it_was_refused() {
        let (selector, _dir) = selector_for_tests().await;

        let (outcome, logs) = warnings_logged_by(verify_identity_binding_presentation(
            &json!({ "holder": "did:web:agent.example", "verifiableCredential": [] }).to_string(),
            None,
            &Some(selector),
            "test-channel",
            None,
            &ExpectedReceivers::Unchecked,
            FLOW_ACCESS_POINT,
        ))
        .await;

        assert!(outcome.is_err());
        assert!(logs.contains("VP has no credentials"), "{logs}");
    }

    #[tokio::test]
    async fn credential_identity_unverifiable_vp_is_rejected() {
        let (issuer, _dir) = crate::identity::test_helpers::test_vc_issuer().await;
        let selector =
            Arc::new(crate::identity::IdentitySelector::new(&json!({ "type": "object" }), Arc::new(issuer)).unwrap());
        let ext = json!({ "verifiablePresentation": "not-a-real-jwt", "did": "did:web:agent.example" });
        assert!(matches!(
            resolve_inbound_credential_identity(&ext, &Some(selector), "test-channel", &ExpectedReceivers::Unchecked)
                .await,
            CredentialResolution::Rejected
        ));
    }

    // The direct path has no authenticated sender, so a presentation from any
    // issuer verifies; the result must say so.
    #[tokio::test]
    async fn credential_identity_verified_on_the_direct_path_is_unanchored() {
        let signed = crate::identity::test_helpers::signed_agent_presentation().await;
        let selector = Arc::new(
            crate::identity::IdentitySelector::new(&json!({ "type": "object" }), signed.issuer.clone()).unwrap(),
        );
        let ext = json!({ "did": signed.holder_did, "verifiablePresentation": signed.presentation.to_string() });
        match resolve_inbound_credential_identity(&ext, &Some(selector), "test-channel", &ExpectedReceivers::Unchecked)
            .await
        {
            CredentialResolution::Verified(result) => {
                assert_eq!(result.did, signed.holder_did);
                assert_eq!(result.issuer_did.as_deref(), Some(signed.issuer_did.as_str()));
                assert_eq!(
                    result.verification,
                    crate::surface_context::IdentityVerification::VpUnanchored,
                    "no sender vouches for the issuer on the direct path"
                );
            }
            other => panic!("expected a verified presentation, got {other:?}"),
        }
    }
}
