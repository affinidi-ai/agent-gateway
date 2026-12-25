use axum::{body::Body, http::StatusCode, response::Response};
use reqwest::Method;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

use crate::a2a::methods::MethodEra as ReplyShape;
use crate::egress::{EgressError, EgressPolicy, guarded_send_inner};
use crate::proxy::handler::CallerAssertion;
use crate::tenancy::SurfaceTenancy;

use super::types::{A2aProxy, A2aProxyBackend, A2aProxyStatus, CopilotDirectLineBackend, DirectLineCredentialMode};

const JSONRPC_PARSE_ERROR: i32 = -32700;
const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
const JSONRPC_INVALID_PARAMS: i32 = -32602;
const JSONRPC_INTERNAL_ERROR: i32 = -32603;
const JSONRPC_TARGET_UNAVAILABLE: i32 = -32020;
const JSONRPC_TARGET_TIMEOUT: i32 = -32021;

/// True when the request method is the **send** operation, in either protocol era.
///
/// This proxy fronts a non-A2A backend and supports only non-streaming send, so it
/// accepts `SendMessage` and nothing else, also in its v0.3 spelling `message/send`.
/// Which versions a caller may negotiate is the surface's setting; the spelling
/// picks the reply shape (see [`ReplyShape`]). Hence the canonical comparison
/// rather than a raw string match.
///
/// Everything else is correctly refused, including the extended-card method: the
/// synthesized card declares `capabilities.extendedAgentCard = false`, so the
/// runtime must not answer it.
fn is_supported_proxy_method(method: &str) -> bool {
    crate::a2a::canonical_method(method) == "message/send"
}

/// The shape of a successful reply: the A2A version the send method is spelled
/// in, rather than the negotiated version. A caller using `message/send` reads
/// the A2A 0.3 reply whatever `A2A-Version` it sent, and one using
/// `SendMessage` reads the 1.0 reply.
fn reply_shape(method: &str) -> ReplyShape {
    ReplyShape::of(method).unwrap_or(ReplyShape::V1_0)
}

/// A `message/send` request the proxy can serve: everything that can be refused
/// without calling the backend has been checked.
#[derive(Debug)]
pub struct PreparedSend {
    request_id: Option<Value>,
    method: String,
    context_id: Option<Value>,
    text: String,
}

/// Checks a request the way [`send_prepared`] needs it: valid JSON, an enabled
/// proxy whose backend may be sent its secret, the one supported method, and a
/// message with text. The error is the caller's response, given before the
/// request is charged. Nothing is sent to the backend.
pub fn prepare_request(
    proxy: &A2aProxy,
    body_bytes: &[u8],
    channel_name: &str,
) -> Result<PreparedSend, Box<Response>> {
    prepare_request_dialling(proxy, body_bytes, channel_name, allow_local_a2a_dial())
}

/// [`prepare_request`], with the hosts a proxy may dial widened to local ones
/// when `allow_local` is set ([`allow_local_a2a_dial`]).
fn prepare_request_dialling(
    proxy: &A2aProxy,
    body_bytes: &[u8],
    channel_name: &str,
    allow_local: bool,
) -> Result<PreparedSend, Box<Response>> {
    let request = match serde_json::from_slice::<Value>(body_bytes) {
        Ok(request) => request,
        Err(e) => {
            warn!(channel = channel_name, proxy_id = %proxy.id, error = %e, "A2A proxy received invalid JSON");
            return Err(Box::new(jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Parse error")));
        }
    };
    let request_id = request.get("id").cloned();

    if proxy.status == A2aProxyStatus::Disabled {
        warn!(channel = channel_name, proxy_id = %proxy.id, proxy_name = %proxy.name, "A2A proxy is disabled");
        return Err(Box::new(jsonrpc_error(request_id, JSONRPC_TARGET_UNAVAILABLE, "A2A proxy is disabled")));
    }

    // A proxy stored with a base URL off the Direct Line hosts, as one saved before the host rule
    // could be, is refused here, before the request is charged. Dispatch checks it again.
    let A2aProxyBackend::CopilotDirectLine(backend) = &proxy.backend;
    if !may_be_sent_its_secret(backend, allow_local) {
        warn!(
            channel = channel_name,
            proxy_id = %proxy.id,
            proxy_name = %proxy.name,
            local_dial = local_dial_note(allow_local),
            "{OFF_THE_DIRECT_LINE_HOSTS}; the request is refused"
        );
        return Err(Box::new(jsonrpc_error(request_id, JSONRPC_TARGET_UNAVAILABLE, TARGET_UNAVAILABLE)));
    }

    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_supported_proxy_method(method) {
        warn!(channel = channel_name, proxy_id = %proxy.id, method = ?crate::a2a::clip_for_log(method), "A2A proxy refused an unsupported method");
        return Err(Box::new(jsonrpc_error(request_id, JSONRPC_METHOD_NOT_FOUND, "Unsupported A2A method")));
    }

    let Some(message) = request
        .get("params")
        .and_then(|params| params.get("message"))
    else {
        warn!(channel = channel_name, proxy_id = %proxy.id, method = ?crate::a2a::clip_for_log(method), "A2A proxy refused a request without params.message");
        return Err(Box::new(jsonrpc_error(request_id, JSONRPC_INVALID_PARAMS, "Missing params.message")));
    };
    let text = match extract_text(message) {
        Ok(text) => text,
        Err(reason) => {
            warn!(channel = channel_name, proxy_id = %proxy.id, method = ?crate::a2a::clip_for_log(method), reason, "A2A proxy refused the message");
            return Err(Box::new(jsonrpc_error(request_id, JSONRPC_INVALID_PARAMS, reason)));
        }
    };
    Ok(PreparedSend {
        context_id: message
            .get("contextId")
            .cloned(),
        method: method.to_string(),
        request_id,
        text,
    })
}

/// Sends a prepared request to the proxy's backend and answers the caller.
pub async fn send_prepared(
    proxy: &A2aProxy,
    prepared: PreparedSend,
    secrets_store: Option<&Arc<dyn crate::secrets::SecretsStore>>,
    channel_name: &str,
    caller: CallerAssertion,
    tenancy: SurfaceTenancy<'_>,
) -> Response {
    let PreparedSend {
        request_id,
        method,
        context_id,
        text,
    } = prepared;
    let allow_local = allow_local_a2a_dial();
    match &proxy.backend {
        A2aProxyBackend::CopilotDirectLine(backend) => {
            let started = Instant::now();
            info!(
                channel = channel_name,
                proxy_id = %proxy.id,
                proxy_name = %proxy.name,
                backend_kind = "copilot_direct_line",
                credential_mode = ?backend.credential_mode,
                timeout_secs = backend.timeout_secs,
                operation = "message/send",
                "A2A proxy dispatch started"
            );
            match send_via_direct_line(proxy, backend, &text, secrets_store, channel_name, caller, tenancy, allow_local)
                .await
            {
                Ok(parts) => {
                    info!(
                        channel = channel_name,
                        proxy_id = %proxy.id,
                        proxy_name = %proxy.name,
                        backend_kind = "copilot_direct_line",
                        result = "ok",
                        replies = parts.len(),
                        duration_ms = started.elapsed().as_millis(),
                        "A2A proxy dispatch completed"
                    );
                    jsonrpc_success(request_id, context_id, parts, reply_shape(&method))
                }
                Err(A2aProxyRuntimeError::Timeout) => {
                    warn!(
                        channel = channel_name,
                        proxy_id = %proxy.id,
                        proxy_name = %proxy.name,
                        backend_kind = "copilot_direct_line",
                        result = "timeout",
                        duration_ms = started.elapsed().as_millis(),
                        "A2A proxy dispatch failed"
                    );
                    jsonrpc_error(request_id, JSONRPC_TARGET_TIMEOUT, "A2A proxy target timed out")
                }
                Err(A2aProxyRuntimeError::TargetUnavailable(reason)) => {
                    warn!(
                        channel = channel_name,
                        proxy_id = %proxy.id,
                        proxy_name = %proxy.name,
                        backend_kind = "copilot_direct_line",
                        result = "target_unavailable",
                        reason = %reason,
                        duration_ms = started.elapsed().as_millis(),
                        "A2A proxy dispatch failed"
                    );
                    jsonrpc_error(request_id, JSONRPC_TARGET_UNAVAILABLE, TARGET_UNAVAILABLE)
                }
                Err(A2aProxyRuntimeError::Internal(message)) => {
                    error!(
                        channel = channel_name,
                        proxy_id = %proxy.id,
                        proxy_name = %proxy.name,
                        backend_kind = "copilot_direct_line",
                        result = "internal_error",
                        duration_ms = started.elapsed().as_millis(),
                        error = %message,
                        "A2A proxy dispatch failed"
                    );
                    jsonrpc_error(request_id, JSONRPC_INTERNAL_ERROR, "A2A proxy request failed")
                }
            }
        }
    }
}

/// What a caller is told when a dispatch through a proxy cannot reach its Target, whatever the
/// reason, such as a base URL that may not be sent its secret ([`OFF_THE_DIRECT_LINE_HOSTS`]), an
/// address the egress policy refuses, a failed connection or a missing secret. The reason, which can
/// say what the Target is and how it is set up, goes only to the log.
const TARGET_UNAVAILABLE: &str = "A2A proxy target is unavailable";

/// Why a proxy's base URL may not be sent its secret, for the log.
const OFF_THE_DIRECT_LINE_HOSTS: &str = "A2A proxy base URL is not an https URL on a Direct Line service host";

/// Whether `backend` may be sent its secret: its base URL is an `https` URL on a Direct Line service
/// host or, with the local dial switch on ([`allow_local_a2a_dial`]), names a loopback, unspecified,
/// private, link-local or unique-local IP address, or the name `localhost`, as a development
/// stand-in does ([`is_local_address_url`](crate::url_validation::is_local_address_url)). The switch
/// lets no other host through, no other name included, since a name is not resolved here.
fn may_be_sent_its_secret(
    backend: &CopilotDirectLineBackend,
    allow_local: bool,
) -> bool {
    backend.sends_to_direct_line()
        || (allow_local && crate::url_validation::is_local_address_url(backend.base_url.trim()))
}

/// What the log says about the local dial switch when a proxy's base URL is refused.
fn local_dial_note(allow_local: bool) -> &'static str {
    if allow_local {
        "on, and it admits only a local IP address or the name localhost"
    } else {
        "off"
    }
}

#[derive(Debug)]
enum A2aProxyRuntimeError {
    TargetUnavailable(String),
    Timeout,
    Internal(String),
}

/// Dev/test escape hatch: when `AG_ALLOW_LOCAL_A2A_PROXY` is `1`/`true`/`yes`
/// (case-insensitive), the A2A-proxy dial may target a loopback / private
/// `base_url` so BDD and local development can point at a mock Direct Line
/// server. Cloud-metadata endpoints stay blocked and redirects are still
/// re-validated even when the hatch is on. A public host off the Direct Line
/// service stays refused, and a save still needs a Direct Line service host.
/// Default off; never set in production.
fn allow_local_a2a_dial() -> bool {
    let value = std::env::var("AG_ALLOW_LOCAL_A2A_PROXY").ok();
    #[cfg(test)]
    let value = value.or_else(|| {
        ALLOW_LOCAL_A2A_DIAL_IN_TESTS
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| "1".to_string())
    });
    let enabled = value
        .map(|v| {
            matches!(
                v.to_ascii_lowercase()
                    .as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false);
    if enabled {
        warn!(
            "AG_ALLOW_LOCAL_A2A_PROXY is set: A2A-proxy egress permits loopback/private base URLs. \
             This is for dev/test only and must never be set in production."
        );
    }
    enabled
}

/// Turns the local dial hatch on for the rest of the test process, as
/// `AG_ALLOW_LOCAL_A2A_PROXY=1` does, without changing the process environment.
#[cfg(test)]
pub(crate) static ALLOW_LOCAL_A2A_DIAL_IN_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Dial a Direct Line endpoint through the shared SSRF egress guard.
///
/// `base_url` is attacker-influenceable (an operator or, on a no-auth deploy, an
/// unauthenticated caller sets it) and every request carries the tenant Direct
/// Line credential, so the dial uses [`EgressPolicy::Strict`]: the credential
/// can never reach loopback / RFC 1918 / link-local / cloud-metadata, and a
/// cross-origin redirect strips the `Authorization` header before re-sending.
/// When the local dev hatch is on, the exact URL is allow-listed so loopback is
/// permitted while metadata stays blocked and redirects stay re-validated.
async fn guarded_direct_line_dial(
    method: Method,
    url: String,
    bearer: Option<&str>,
    json_body: Option<Value>,
    timeout: Duration,
    allow_local: bool,
) -> Result<reqwest::Response, A2aProxyRuntimeError> {
    let mut headers = HeaderMap::new();
    if let Some(bearer) = bearer {
        let auth = HeaderValue::from_str(&format!("Bearer {bearer}"))
            .map_err(|e| A2aProxyRuntimeError::Internal(format!("invalid credential header: {e}")))?;
        headers.insert(AUTHORIZATION, auth);
    }
    let body = match json_body {
        Some(value) => {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Some(
                serde_json::to_vec(&value)
                    .map_err(|e| A2aProxyRuntimeError::Internal(format!("failed to serialize request body: {e}")))?,
            )
        }
        None => None,
    };
    let allowlist = allow_local.then(|| url.clone());
    match guarded_send_inner(method, &url, headers, body, EgressPolicy::Strict, timeout, allowlist.as_deref()).await {
        Ok(response) => Ok(response),
        Err(EgressError::Blocked(message)) => Err(A2aProxyRuntimeError::TargetUnavailable(format!(
            "A2A proxy target blocked by egress policy: {message}"
        ))),
        Err(EgressError::Dns(message)) => {
            Err(A2aProxyRuntimeError::TargetUnavailable(format!("A2A proxy target DNS resolution failed: {message}")))
        }
        Err(EgressError::Parse(message)) => {
            Err(A2aProxyRuntimeError::TargetUnavailable(format!("A2A proxy target URL is invalid: {message}")))
        }
        Err(EgressError::TooManyRedirects) => {
            Err(A2aProxyRuntimeError::TargetUnavailable("A2A proxy target redirected too many times".to_string()))
        }
        Err(EgressError::Http(e)) if e.is_timeout() => Err(A2aProxyRuntimeError::Timeout),
        Err(EgressError::Http(e)) => {
            Err(A2aProxyRuntimeError::TargetUnavailable(format!("A2A proxy request failed: {e}")))
        }
    }
}

fn extract_text(message: &Value) -> Result<String, &'static str> {
    let parts = message
        .get("parts")
        .and_then(Value::as_array)
        .ok_or("Missing message parts")?;
    if parts.is_empty() {
        return Err("message parts must not be empty");
    }

    let mut text_parts = Vec::with_capacity(parts.len());
    for part in parts {
        // A2A v0.3 tags each part with `kind` (`{"kind":"text","text":"…"}`).
        // v1.0 models `Part` as a `oneof { text | raw | url | data }`, so a
        // compliant 1.0 caller sends `{"text":"…"}` with **no** `kind` at all.
        // A part is text when its `kind` is `text`, or when it has no `kind`
        // and carries `text`.
        let is_text = match part
            .get("kind")
            .and_then(Value::as_str)
        {
            Some(kind) => kind == "text",
            None => part.get("text").is_some(),
        };
        if !is_text {
            return Err("A2A proxy supports text parts only");
        }
        let text = part
            .get("text")
            .and_then(Value::as_str)
            .ok_or("Text part is missing text")?;
        text_parts.push(text.to_string());
    }

    Ok(text_parts.join("\n"))
}

async fn send_via_direct_line(
    proxy: &A2aProxy,
    backend: &CopilotDirectLineBackend,
    text: &str,
    secrets_store: Option<&Arc<dyn crate::secrets::SecretsStore>>,
    channel_name: &str,
    caller: CallerAssertion,
    tenancy: SurfaceTenancy<'_>,
    allow_local: bool,
) -> Result<Vec<String>, A2aProxyRuntimeError> {
    if !may_be_sent_its_secret(backend, allow_local) {
        warn!(
            channel = channel_name,
            proxy_id = %proxy.id,
            proxy_name = %proxy.name,
            local_dial = local_dial_note(allow_local),
            "{OFF_THE_DIRECT_LINE_HOSTS}; its secret is not sent"
        );
        return Err(A2aProxyRuntimeError::TargetUnavailable(TARGET_UNAVAILABLE.to_string()));
    }
    let credential =
        resolve_direct_line_credential(proxy, backend, secrets_store, channel_name, caller, tenancy, allow_local)
            .await?;
    let credential = credential.as_deref();
    let base_url = backend
        .base_url
        .trim_end_matches('/');
    let dial_timeout = Duration::from_secs(backend.timeout_secs.into());
    let deadline = Instant::now() + dial_timeout;

    let conversation_started = Instant::now();
    info!(channel = channel_name, proxy_id = %proxy.id, proxy_name = %proxy.name, backend_kind = "copilot_direct_line", operation = "conversations.create", timeout_secs = backend.timeout_secs, "Direct Line operation started");
    let conversation: Value = guarded_direct_line_dial(
        Method::POST,
        format!("{base_url}/conversations"),
        credential,
        Some(serde_json::json!({})),
        dial_timeout,
        allow_local,
    )
    .await?
    .error_for_status()
    .map_err(|e| A2aProxyRuntimeError::TargetUnavailable(format!("Direct Line conversation creation failed: {e}")))?
    .json()
    .await
    .map_err(|e| A2aProxyRuntimeError::Internal(format!("Invalid Direct Line conversation response: {e}")))?;
    let conversation_id = conversation
        .get("conversationId")
        .and_then(Value::as_str)
        .ok_or_else(|| A2aProxyRuntimeError::Internal("Direct Line response omitted conversationId".to_string()))?;
    info!(channel = channel_name, proxy_id = %proxy.id, proxy_name = %proxy.name, backend_kind = "copilot_direct_line", operation = "conversations.create", result = "ok", conversation_id, duration_ms = conversation_started.elapsed().as_millis(), "Direct Line operation completed");

    let post_started = Instant::now();
    debug!(channel = channel_name, proxy_id = %proxy.id, conversation_id, backend_kind = "copilot_direct_line", operation = "activities.post", "Posting Direct Line activity");
    guarded_direct_line_dial(
        Method::POST,
        format!("{base_url}/conversations/{conversation_id}/activities"),
        credential,
        Some(serde_json::json!({
            "type": "message",
            "from": { "id": "agent-gateway" },
            "text": text,
        })),
        dial_timeout,
        allow_local,
    )
    .await?
    .error_for_status()
    .map_err(|e| A2aProxyRuntimeError::TargetUnavailable(format!("Direct Line activity post failed: {e}")))?;
    info!(channel = channel_name, proxy_id = %proxy.id, proxy_name = %proxy.name, backend_kind = "copilot_direct_line", operation = "activities.post", result = "ok", conversation_id, duration_ms = post_started.elapsed().as_millis(), "Direct Line operation completed");

    let mut watermark: Option<String> = None;
    let poll_interval = Duration::from_millis(
        backend
            .poll_interval_ms
            .into(),
    );
    for attempt in 0..backend.max_poll_attempts {
        if Instant::now() >= deadline {
            return Err(A2aProxyRuntimeError::Timeout);
        }
        let poll_url = if let Some(watermark) = watermark.as_deref() {
            format!("{base_url}/conversations/{conversation_id}/activities?watermark={watermark}")
        } else {
            format!("{base_url}/conversations/{conversation_id}/activities")
        };
        let activities: Value =
            guarded_direct_line_dial(Method::GET, poll_url, credential, None, dial_timeout, allow_local)
                .await?
                .error_for_status()
                .map_err(|e| A2aProxyRuntimeError::TargetUnavailable(format!("Direct Line activity poll failed: {e}")))?
                .json()
                .await
                .map_err(|e| A2aProxyRuntimeError::Internal(format!("Invalid Direct Line activities response: {e}")))?;

        watermark = activities
            .get("watermark")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or(watermark);

        let texts = collect_bot_texts(&activities);
        if !texts.is_empty() {
            info!(channel = channel_name, proxy_id = %proxy.id, backend_kind = "copilot_direct_line", operation = "activities.poll", result = "ok", conversation_id, attempt, replies = texts.len(), "Direct Line response collected");
            return Ok(texts);
        }

        tokio::time::sleep(poll_interval).await;
    }

    Err(A2aProxyRuntimeError::Timeout)
}

async fn resolve_direct_line_credential(
    proxy: &A2aProxy,
    backend: &CopilotDirectLineBackend,
    secrets_store: Option<&Arc<dyn crate::secrets::SecretsStore>>,
    channel_name: &str,
    caller: CallerAssertion,
    tenancy: SurfaceTenancy<'_>,
    allow_local: bool,
) -> Result<Option<String>, A2aProxyRuntimeError> {
    if !caller.permits_target_credential() {
        debug!(
            channel = channel_name,
            proxy_id = %proxy.id,
            "Not attaching the Direct Line credential: the request may not carry it"
        );
        return Ok(None);
    }
    let store =
        secrets_store.ok_or_else(|| A2aProxyRuntimeError::Internal("Secrets store is not configured".to_string()))?;
    let secret = store
        .get_by_secret_id(&backend.secret_id)
        .await
        .map_err(|e| A2aProxyRuntimeError::Internal(format!("Failed to load Direct Line secret: {e}")))?
        .ok_or_else(|| A2aProxyRuntimeError::TargetUnavailable("Direct Line secret not found".to_string()))?;
    let secret_tenant_id = secret.tenant_id.as_deref();
    let proxy_tenant_id = proxy.tenant_id.as_deref();
    if !crate::tenancy::can_reference_with_rule(proxy_tenant_id, secret_tenant_id, tenancy.mode) {
        warn!(channel = channel_name, proxy_id = %proxy.id, surface_tenant_id = ?tenancy.tenant_id, secret_id = %backend.secret_id, "Refusing a Direct Line secret outside the A2A proxy's tenant");
        return Err(A2aProxyRuntimeError::TargetUnavailable("Direct Line secret not found".to_string()));
    }
    if crate::tenancy::breaks_tenant_isolation(proxy_tenant_id, secret_tenant_id) {
        warn!(channel = channel_name, proxy_id = %proxy.id, surface_tenant_id = ?tenancy.tenant_id, secret_id = %backend.secret_id, "A2A proxy uses an appliance-wide Direct Line secret; refused once tenant_credential_isolation is enforce");
    }

    match backend.credential_mode {
        DirectLineCredentialMode::Secret => {
            info!(channel = channel_name, proxy_id = %proxy.id, credential_mode = "secret", "Using configured Direct Line credential for A2A proxy request");
            Ok(Some(secret.value))
        }
        DirectLineCredentialMode::GenerateToken => {
            let base_url = backend
                .base_url
                .trim_end_matches('/');
            let token_started = Instant::now();
            info!(channel = channel_name, proxy_id = %proxy.id, credential_mode = "generate_token", operation = "tokens.generate", "Generating Direct Line token for A2A proxy request");
            let response: Value = guarded_direct_line_dial(
                Method::POST,
                format!("{base_url}/tokens/generate"),
                Some(&secret.value),
                None,
                Duration::from_secs(backend.timeout_secs.into()),
                allow_local,
            )
            .await?
            .error_for_status()
            .map_err(|e| A2aProxyRuntimeError::TargetUnavailable(format!("Direct Line token generation failed: {e}")))?
            .json()
            .await
            .map_err(|e| A2aProxyRuntimeError::Internal(format!("Invalid Direct Line token response: {e}")))?;
            let token = response
                .get("token")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    A2aProxyRuntimeError::Internal("Direct Line token response omitted token".to_string())
                })?;
            info!(channel = channel_name, proxy_id = %proxy.id, credential_mode = "generate_token", operation = "tokens.generate", result = "ok", duration_ms = token_started.elapsed().as_millis(), "Direct Line token generated for A2A proxy request");
            Ok(Some(token))
        }
    }
}

fn collect_bot_texts(activities: &Value) -> Vec<String> {
    activities
        .get("activities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|activity| {
            activity
                .get("type")
                .and_then(Value::as_str)
                == Some("message")
        })
        .filter(|activity| {
            activity
                .get("from")
                .and_then(|from| from.get("id"))
                .and_then(Value::as_str)
                != Some("agent-gateway")
        })
        .filter_map(|activity| {
            activity
                .get("text")
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// The JSON-RPC result for the backend's reply, one text part per reply.
///
/// - [`ReplyShape::V1_0`]: the A2A 1.0 `SendMessageResponse`, whose `message`
///   member holds a message with role `ROLE_AGENT` and no `kind` discriminators.
/// - [`ReplyShape::V0_3`]: the A2A 0.3 result, which is the message itself, with
///   `kind: "message"`, role `agent` and `kind: "text"` parts.
fn jsonrpc_success(
    id: Option<Value>,
    context_id: Option<Value>,
    texts: Vec<String>,
    shape: ReplyShape,
) -> Response {
    let parts: Vec<Value> = texts
        .into_iter()
        .map(|text| match shape {
            ReplyShape::V0_3 => serde_json::json!({ "kind": "text", "text": text }),
            ReplyShape::V1_0 => serde_json::json!({ "text": text }),
        })
        .collect();
    let mut message = match shape {
        ReplyShape::V0_3 => serde_json::json!({
            "kind": "message",
            "messageId": uuid::Uuid::new_v4().to_string(),
            "role": "agent",
            "parts": parts,
        }),
        ReplyShape::V1_0 => serde_json::json!({
            "messageId": uuid::Uuid::new_v4().to_string(),
            "role": "ROLE_AGENT",
            "parts": parts,
        }),
    };
    if let Some(context_id) = context_id
        && let Some(object) = message.as_object_mut()
    {
        object.insert("contextId".to_string(), context_id);
    }
    let result = match shape {
        ReplyShape::V0_3 => message,
        ReplyShape::V1_0 => serde_json::json!({ "message": message }),
    };
    json_response(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    }))
}

fn jsonrpc_error(
    id: Option<Value>,
    code: i32,
    message: &str,
) -> Response {
    json_response(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    }))
}

fn json_response(value: Value) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .expect("JSON response builder")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::credential_policy::RuleMode;

    #[test]
    fn accepts_the_send_method_in_either_era() {
        // v0.3 and v1.0 spellings of the one operation this proxy supports.
        assert!(is_supported_proxy_method("message/send"));
        assert!(is_supported_proxy_method("SendMessage"));
    }

    #[test]
    fn rejects_everything_the_proxy_cannot_serve_in_either_era() {
        // Streaming is advertised as unsupported (capabilities.streaming = false).
        assert!(!is_supported_proxy_method("message/stream"));
        assert!(!is_supported_proxy_method("SendStreamingMessage"));
        // Task methods are not implemented by this proxy.
        assert!(!is_supported_proxy_method("tasks/get"));
        assert!(!is_supported_proxy_method("GetTask"));
        assert!(!is_supported_proxy_method("tasks/list"));
        assert!(!is_supported_proxy_method("ListTasks"));
        // Extended card is advertised as unsupported
        // (capabilities.extendedAgentCard = false) — stay consistent with the card.
        assert!(!is_supported_proxy_method("agent/getAuthenticatedExtendedCard"));
        assert!(!is_supported_proxy_method("GetExtendedAgentCard"));
        // Junk and the dropped pre-0.2 alias.
        assert!(!is_supported_proxy_method("tasks/send"));
        assert!(!is_supported_proxy_method(""));
    }

    #[test]
    fn extract_text_joins_multiple_text_parts() {
        let message = serde_json::json!({
            "parts": [
                { "kind": "text", "text": "hello" },
                { "kind": "text", "text": "worker" }
            ]
        });

        assert_eq!(extract_text(&message).unwrap(), "hello\nworker");
    }

    #[test]
    fn extract_text_rejects_non_text_parts() {
        let message = serde_json::json!({
            "parts": [{ "kind": "file", "file": { "name": "a.txt" } }]
        });

        assert_eq!(extract_text(&message).unwrap_err(), "A2A proxy supports text parts only");
    }

    /// A2A v1.0 models `Part` as a `oneof { text | raw | url | data }`, so a
    /// compliant 1.0 caller sends a text part with no `kind` discriminator at
    /// all. The proxy's own synthesized card advertises `protocolVersion: "1.0"`
    /// and accepts the v1.0 `SendMessage` spelling, so refusing the v1.0 message
    /// body left it advertising a version it would not actually serve.
    #[test]
    fn extract_text_accepts_v1_0_parts_without_a_kind_discriminator() {
        let message = serde_json::json!({
            "parts": [{ "text": "hello" }, { "text": "worker" }]
        });

        assert_eq!(extract_text(&message).unwrap(), "hello\nworker");
    }

    /// Both eras can appear while callers migrate, including within one message.
    #[test]
    fn extract_text_accepts_mixed_era_text_parts() {
        let message = serde_json::json!({
            "parts": [{ "kind": "text", "text": "zero-three" }, { "text": "one-oh" }]
        });

        assert_eq!(extract_text(&message).unwrap(), "zero-three\none-oh");
    }

    /// A v1.0 non-text part carries `raw`, `url` or `data` instead of `text`,
    /// and must still be refused rather than silently treated as empty text.
    #[test]
    fn extract_text_rejects_v1_0_non_text_parts_without_a_kind() {
        for part in [
            serde_json::json!({ "url": "https://example.com/a.txt" }),
            serde_json::json!({ "data": { "any": "value" } }),
            serde_json::json!({ "raw": "aGVsbG8=" }),
        ] {
            let message = serde_json::json!({ "parts": [part] });
            assert_eq!(
                extract_text(&message).unwrap_err(),
                "A2A proxy supports text parts only",
                "a v1.0 non-text part must be refused"
            );
        }
    }

    #[tokio::test]
    async fn guarded_dial_blocks_loopback_base_url_without_sending_credential() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
            }
        });

        // Hatch OFF: the strict egress policy must block a loopback base_url so the
        // tenant credential never leaves the process.
        let result = guarded_direct_line_dial(
            Method::POST,
            format!("http://{addr}/v3/directline/conversations"),
            Some("super-secret-credential"),
            Some(serde_json::json!({})),
            Duration::from_secs(2),
            false,
        )
        .await;

        assert!(
            matches!(result, Err(A2aProxyRuntimeError::TargetUnavailable(_))),
            "loopback base_url must be blocked, got {result:?}"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "credential-bearing request must never reach the blocked loopback host"
        );
        server.abort();
    }

    #[tokio::test]
    async fn guarded_dial_blocks_public_to_internal_redirect_without_leaking_credential() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Entry server stands in for a legitimate (allow-listed) base_url that
        // 302-redirects the dial to the cloud-metadata IP. The guard must
        // re-validate the redirect hop and block it — the credential-bearing
        // request must never be followed to the internal target.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_srv = captured.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let n = sock
                    .read(&mut buf)
                    .await
                    .unwrap_or(0);
                *captured_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });

        // Hatch ON allow-lists ONLY the entry URL; the metadata redirect target is
        // never allow-listed and metadata is never relaxed, so the hop is blocked.
        let result = guarded_direct_line_dial(
            Method::POST,
            format!("http://{addr}/v3/directline/conversations"),
            Some("super-secret-credential"),
            Some(serde_json::json!({})),
            Duration::from_secs(2),
            true,
        )
        .await;

        assert!(
            matches!(result, Err(A2aProxyRuntimeError::TargetUnavailable(_))),
            "public->internal redirect on the a2a path must be blocked, got {result:?}"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        // The entry hop is hit exactly once; the redirect to metadata is never
        // followed, so the internal target receives nothing.
        assert_eq!(hits.load(Ordering::SeqCst), 1, "only the entry hop should be contacted");
        let entry_request = captured
            .lock()
            .unwrap()
            .clone();
        assert!(entry_request.contains("super-secret-credential"), "sanity: the entry hop carries the credential");
        server.abort();
    }

    #[test]
    fn collect_bot_texts_ignores_gateway_echo() {
        let activities = serde_json::json!({
            "activities": [
                { "type": "message", "from": { "id": "agent-gateway" }, "text": "hello" },
                { "type": "message", "from": { "id": "bot" }, "text": "hi" },
                { "type": "typing", "from": { "id": "bot" } }
            ]
        });

        assert_eq!(collect_bot_texts(&activities), vec!["hi".to_string()]);
    }

    async fn reply_body(response: Response) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A `SendMessage` caller reads the A2A 1.0 `SendMessageResponse`: the
    /// `message` member of its payload, `ROLE_AGENT`, and text parts without `kind`.
    #[tokio::test]
    async fn a_send_message_reply_is_an_a2a_1_0_send_message_response() {
        let body = reply_body(jsonrpc_success(
            Some(serde_json::json!("req-1")),
            Some(serde_json::json!("ctx-1")),
            vec!["hello".to_string(), "world".to_string()],
            reply_shape("SendMessage"),
        ))
        .await;

        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], "req-1");
        let message = &body["result"]["message"];
        assert_eq!(message["role"], "ROLE_AGENT");
        assert_eq!(message["contextId"], "ctx-1");
        assert!(
            message["messageId"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        );
        assert_eq!(message["parts"], serde_json::json!([{ "text": "hello" }, { "text": "world" }]));
        assert!(
            body["result"]
                .get("kind")
                .is_none(),
            "no 0.3 discriminator on the result"
        );
        assert!(message.get("kind").is_none(), "no 0.3 discriminator on the message");
    }

    /// A `message/send` caller reads the A2A 0.3 result, the message itself,
    /// exactly as the proxy replied before it negotiated versions.
    #[tokio::test]
    async fn a_message_send_reply_is_the_a2a_0_3_message() {
        let body = reply_body(jsonrpc_success(
            Some(serde_json::json!("req-1")),
            Some(serde_json::json!("ctx-1")),
            vec!["hello".to_string()],
            reply_shape("message/send"),
        ))
        .await;

        let result = &body["result"];
        assert_eq!(result["kind"], "message");
        assert_eq!(result["role"], "agent");
        assert_eq!(result["contextId"], "ctx-1");
        assert!(
            result["messageId"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        );
        assert_eq!(result["parts"], serde_json::json!([{ "kind": "text", "text": "hello" }]));
        assert!(
            result
                .get("message")
                .is_none(),
            "no 1.0 payload wrapper"
        );
    }

    #[test]
    fn the_reply_shape_follows_the_method_spelling() {
        assert_eq!(reply_shape("message/send"), ReplyShape::V0_3);
        assert_eq!(reply_shape("SendMessage"), ReplyShape::V1_0);
    }

    #[tokio::test]
    async fn the_reply_omits_a_context_id_the_caller_did_not_send() {
        let body = reply_body(jsonrpc_success(None, None, vec!["hi".to_string()], ReplyShape::V1_0)).await;
        assert_eq!(body["id"], Value::Null);
        assert!(
            body["result"]["message"]
                .get("contextId")
                .is_none()
        );
    }

    fn direct_line_proxy() -> (A2aProxy, CopilotDirectLineBackend) {
        let proxy: A2aProxy = serde_json::from_value(serde_json::json!({
            "id": "worker",
            "name": "worker",
            "backend": { "kind": "copilot_direct_line", "secret_id": "direct-line-secret" },
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        let A2aProxyBackend::CopilotDirectLine(backend) = proxy.backend.clone();
        (proxy, backend)
    }

    const NO_TENANT: SurfaceTenancy<'static> = SurfaceTenancy {
        tenant_id: None,
        mode: RuleMode::Warn,
    };

    /// A caller the credential is withheld from gets none, logged at debug without claiming why:
    /// a withholding credential rule logs its own warning naming the rule.
    #[tokio::test]
    async fn an_unauthenticated_caller_gets_no_direct_line_credential() {
        let (proxy, backend) = direct_line_proxy();
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let credential = resolve_direct_line_credential(
            &proxy,
            &backend,
            None,
            "alpha",
            CallerAssertion::Unauthenticated,
            NO_TENANT,
            false,
        )
        .await
        .unwrap();

        assert_eq!(credential, None);
        let text = logs.text();
        let line: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("Not attaching the Direct Line credential"))
            .collect();
        assert_eq!(line.len(), 1, "{text}");
        assert!(line[0].contains("DEBUG"), "{}", line[0]);
        assert!(!text.contains("WARN"), "{text}");
        assert!(!text.contains("was not authenticated"), "{text}");
    }

    /// A proxy stored with a base URL off the Direct Line service hosts, as one saved before the
    /// host rule could be, is refused before its secret is read or any host is dialled.
    #[tokio::test]
    async fn a_proxy_off_the_direct_line_hosts_is_never_sent_its_secret() {
        let (proxy, mut backend) = direct_line_proxy();
        backend.base_url = "https://directline.invalid/v3/directline".to_string();
        let secrets: Arc<dyn crate::secrets::SecretsStore> =
            Arc::new(crate::integrations::definitions::test_secrets::Secrets(vec![(
                "direct-line-secret",
                None,
                "direct-line-value",
            )]));

        for allow_local in [false, true] {
            let refused = send_via_direct_line(
                &proxy,
                &backend,
                "hello",
                Some(&secrets),
                "alpha",
                CallerAssertion::Authenticated,
                NO_TENANT,
                allow_local,
            )
            .await;

            assert!(
                matches!(&refused, Err(A2aProxyRuntimeError::TargetUnavailable(message)) if message == TARGET_UNAVAILABLE),
                "local dial switch {allow_local}: {refused:?}"
            );
        }
    }

    fn proxy_at(base_url: &str) -> A2aProxy {
        let (mut proxy, mut backend) = direct_line_proxy();
        backend.base_url = base_url.to_string();
        proxy.backend = A2aProxyBackend::CopilotDirectLine(backend);
        proxy
    }

    fn message_send_body() -> String {
        serde_json::json!({
            "jsonrpc": "2.0", "id": 7, "method": "message/send",
            "params": { "message": { "parts": [{ "kind": "text", "text": "hello" }] } }
        })
        .to_string()
    }

    /// The host rule is checked when the request is prepared, which both the direct and the Fabric
    /// paths do before they charge it, and not only when it is sent. The caller is told only that
    /// the Target is unavailable, not what it is or why.
    #[tokio::test]
    async fn a_request_through_a_proxy_off_the_direct_line_hosts_is_refused_when_it_is_prepared() {
        let proxy = proxy_at("https://directline.invalid/v3/directline");

        let refused = prepare_request_dialling(&proxy, message_send_body().as_bytes(), "alpha", false)
            .expect_err("a proxy off the Direct Line hosts is refused when the request is prepared");

        let refused = axum::body::to_bytes(refused.into_body(), usize::MAX)
            .await
            .unwrap();
        let refused: Value = serde_json::from_slice(&refused).unwrap();
        assert_eq!(refused["id"], 7);
        assert_eq!(refused["error"]["code"], JSONRPC_TARGET_UNAVAILABLE);
        assert_eq!(refused["error"]["message"], TARGET_UNAVAILABLE);
        assert!(
            !refused
                .to_string()
                .contains("Direct Line"),
            "{refused}"
        );
    }

    /// A dispatch that fails for any reason tells the caller only that the Target is unavailable.
    /// The reason, which can name the Target's addresses or its secret's state, goes to the log.
    #[tokio::test]
    async fn a_failed_dispatch_tells_the_caller_no_reason() {
        let proxy = proxy_at("https://europe.directline.botframework.com/v3/directline");
        let prepared = prepare_request_dialling(&proxy, message_send_body().as_bytes(), "alpha", false)
            .expect("a proxy on a Direct Line host is prepared");
        let secrets: Arc<dyn crate::secrets::SecretsStore> =
            Arc::new(crate::integrations::definitions::test_secrets::Secrets(Vec::new()));
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        let answer = reply_body(
            send_prepared(&proxy, prepared, Some(&secrets), "alpha", CallerAssertion::Authenticated, NO_TENANT).await,
        )
        .await;

        assert_eq!(answer["error"]["code"], JSONRPC_TARGET_UNAVAILABLE);
        assert_eq!(answer["error"]["message"], TARGET_UNAVAILABLE, "{answer}");
        let text = logs.text();
        assert!(
            text.lines()
                .any(|line| line.contains("A2A proxy dispatch failed") && line.contains("Direct Line secret not found")),
            "{text}"
        );
    }

    /// A refusal under the local dial switch says the switch is on and what it admits, so a stand-in
    /// on a name the switch does not admit, such as a container's service name, is not a mystery.
    #[test]
    fn a_refusal_under_the_local_dial_switch_says_what_it_admits() {
        let proxy = proxy_at("http://directline-mock:8080/v3/directline");
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();

        assert!(prepare_request_dialling(&proxy, message_send_body().as_bytes(), "alpha", true).is_err());
        assert!(prepare_request_dialling(&proxy, message_send_body().as_bytes(), "alpha", false).is_err());

        let text = logs.text();
        let refusals: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(OFF_THE_DIRECT_LINE_HOSTS))
            .collect();
        assert_eq!(refusals.len(), 2, "{text}");
        assert!(refusals[0].contains("local_dial=") && refusals[0].contains("admits only"), "{}", refusals[0]);
        assert!(refusals[1].contains(r#"local_dial="off""#), "{}", refusals[1]);
    }

    /// The local dial switch lets a proxy reach a local stand-in, and no other host off the Direct
    /// Line service.
    #[test]
    fn the_local_dial_switch_admits_only_local_hosts_off_the_direct_line_service() {
        let body = message_send_body();
        for base_url in [
            "http://127.0.0.1:9/v3/directline",
            "http://localhost:9/v3/directline",
            "http://10.1.2.3/v3/directline",
            "http://[::1]:9/v3/directline",
        ] {
            let proxy = proxy_at(base_url);
            assert!(prepare_request_dialling(&proxy, body.as_bytes(), "alpha", true).is_ok(), "{base_url}");
            assert!(prepare_request_dialling(&proxy, body.as_bytes(), "alpha", false).is_err(), "{base_url}");
        }
        for base_url in [
            "https://directline.invalid/v3/directline",
            "https://example.com/v3/directline",
            "http://203.0.113.7/v3/directline",
            "https://directline.botframework.com.example.com/v3/directline",
            "http://stand-in.localhost:9/v3/directline",
            "http://LOCALHOST.example:9/v3/directline",
        ] {
            let proxy = proxy_at(base_url);
            assert!(prepare_request_dialling(&proxy, body.as_bytes(), "alpha", true).is_err(), "{base_url}");
        }
        let proxy = proxy_at("https://europe.directline.botframework.com/v3/directline");
        assert!(prepare_request_dialling(&proxy, body.as_bytes(), "alpha", false).is_ok());
    }

    async fn credential_for(
        proxy_tenant: Option<&str>,
        secret_id: &str,
        tenancy: SurfaceTenancy<'_>,
    ) -> Result<Option<String>, A2aProxyRuntimeError> {
        let (mut proxy, mut backend) = direct_line_proxy();
        proxy.tenant_id = proxy_tenant.map(str::to_string);
        backend.secret_id = secret_id.to_string();
        let secrets: Arc<dyn crate::secrets::SecretsStore> =
            Arc::new(crate::integrations::definitions::test_secrets::Secrets(vec![
                ("appliance-direct-line", None, "appliance-value"),
                ("tenant-a-direct-line", Some("tenant-a"), "tenant-a-value"),
                ("tenant-b-direct-line", Some("tenant-b"), "tenant-b-value"),
            ]));
        resolve_direct_line_credential(
            &proxy,
            &backend,
            Some(&secrets),
            "alpha",
            CallerAssertion::Authenticated,
            tenancy,
            false,
        )
        .await
    }

    fn tenant_a(mode: RuleMode) -> SurfaceTenancy<'static> {
        SurfaceTenancy {
            tenant_id: Some("tenant-a"),
            mode,
        }
    }

    #[tokio::test]
    async fn a_tenant_proxys_appliance_wide_direct_line_secret_is_refused_when_enforced() {
        let refused = credential_for(Some("tenant-a"), "appliance-direct-line", tenant_a(RuleMode::Enforce)).await;
        assert!(
            matches!(&refused, Err(A2aProxyRuntimeError::TargetUnavailable(message)) if message == "Direct Line secret not found"),
            "an appliance-wide secret is refused when enforced"
        );
        assert_eq!(
            credential_for(Some("tenant-a"), "appliance-direct-line", tenant_a(RuleMode::Warn))
                .await
                .unwrap(),
            Some("appliance-value".to_string())
        );
        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            let refused = credential_for(Some("tenant-a"), "tenant-b-direct-line", tenant_a(mode)).await;
            assert!(matches!(refused, Err(A2aProxyRuntimeError::TargetUnavailable(_))), "{mode:?}");
            assert_eq!(
                credential_for(Some("tenant-a"), "tenant-a-direct-line", tenant_a(mode))
                    .await
                    .unwrap(),
                Some("tenant-a-value".to_string())
            );
        }
    }

    #[tokio::test]
    async fn an_operators_proxy_with_an_appliance_wide_secret_serves_a_tenant_surface_in_either_mode() {
        for mode in [RuleMode::Warn, RuleMode::Enforce] {
            assert_eq!(
                credential_for(None, "appliance-direct-line", tenant_a(mode))
                    .await
                    .unwrap(),
                Some("appliance-value".to_string()),
                "{mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_authenticated_caller_resolves_the_direct_line_credential() {
        let (proxy, backend) = direct_line_proxy();

        let result = resolve_direct_line_credential(
            &proxy,
            &backend,
            None,
            "alpha",
            CallerAssertion::Authenticated,
            NO_TENANT,
            false,
        )
        .await;

        assert!(
            matches!(&result, Err(A2aProxyRuntimeError::Internal(message)) if message.contains("Secrets store")),
            "an authenticated caller must look up the stored credential"
        );
    }

    #[tokio::test]
    async fn a_dial_without_a_credential_sends_no_authorization_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener
                .accept()
                .await
                .unwrap();
            let mut buf = [0u8; 2048];
            let n = sock
                .read(&mut buf)
                .await
                .unwrap_or(0);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        });

        let result = guarded_direct_line_dial(
            Method::POST,
            format!("http://{addr}/v3/directline/conversations"),
            None,
            Some(serde_json::json!({})),
            Duration::from_secs(2),
            true,
        )
        .await;

        assert!(result.is_ok(), "dial should reach the local server, got {result:?}");
        let request = server.await.unwrap();
        assert!(request.starts_with("post /v3/directline/conversations"), "unexpected request: {request}");
        assert!(!request.contains("authorization:"), "no credential may be sent: {request}");
    }
}
