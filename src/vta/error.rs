//! Typed errors for the VTA signing connector.
//!
//! The gateway talks to the VTA over HTTP; these variants let callers map a VTA
//! failure to a stable gateway response **without** echoing VTA
//! internals into client-facing error bodies. Transport detail stays in logs.

use std::fmt;

/// Why a VTA operation failed.
#[derive(Debug, Clone)]
pub enum VtaError {
    /// Building or signing the auth/Trust-Task document failed locally (bad
    /// control key, JCS/serialisation error) — never reached the VTA.
    Signing(String),
    /// The HTTP request to the VTA could not be sent or timed out.
    Transport(String),
    /// The VTA returned a non-success HTTP status. `status` is the code; `body`
    /// is captured for server-side logs only, never surfaced to a caller.
    Http { status: u16, body: String },
    /// The VTA's response could not be parsed into the expected shape.
    Protocol(String),
    /// The connector is misconfigured (missing coordinates, bad DID, etc.).
    Config(String),
    /// The VTA holds no key under the id the gateway names. The id is for logs.
    KeyNotFound(String),
    /// The signing quota for the current window is exhausted. The
    /// detail names the limit and a retry hint; it carries no secrets.
    QuotaExceeded(String),
    /// The VTA refused a sign-in signed with an ML-DSA-87 control key. A VTA
    /// gives the same answer for a proof it cannot verify and for a
    /// cryptosuite it does not have, so this says both. `body` is for logs
    /// only.
    MlDsa87SignInRefused { status: u16, body: String },
    /// The VTA refused to make the `did:webvh` it was asked to create a
    /// context's DID. `hint` says what to change; `detail` adds the VTA's answer
    /// and is for logs only.
    ContextDidRefused { hint: String, detail: String },
}

impl fmt::Display for VtaError {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match self {
            // Deliberately terse and free of secrets/tokens: a `VtaError` may be
            // logged or wrapped, and auth documents + bearer tokens must never
            // appear in its text.
            Self::Signing(_) => write!(f, "VTA auth document signing failed"),
            Self::Transport(_) => write!(f, "VTA transport error"),
            Self::Http { status, .. } => match self.trust_task_code() {
                Some(code) if self.is_unserved_task() => {
                    write!(f, "VTA returned HTTP {status} ({code}): {}", self.unserved_task_summary())
                }
                // The Trust-Task error `code` is a namespaced contract slug with
                // no secrets (the body it comes from stays in logs), so naming
                // it makes a contract violation diagnosable at the call site.
                Some(code) => write!(f, "VTA returned HTTP {status} ({code})"),
                None => write!(f, "VTA returned HTTP {status}"),
            },
            Self::Protocol(_) => write!(f, "VTA response was not understood"),
            Self::Config(_) => write!(f, "VTA connector is misconfigured"),
            // The id is the gateway's own configuration, not a VTA internal.
            Self::KeyNotFound(key_id) => write!(f, "VTA holds no key `{key_id}`"),
            // Safe to surface: the detail is a limit and a retry hint, built by
            // the gateway from its own configuration — no VTA internals.
            Self::QuotaExceeded(detail) => write!(f, "VTA signing quota exceeded: {detail}"),
            Self::MlDsa87SignInRefused { status, .. } => write!(
                f,
                "VTA refused the ML-DSA-87 sign-in (HTTP {status}): this VTA may not support ML-DSA-87 control keys \
                 (mldsa87-jcs-2024), or has not granted this control DID; the gateway does not fall back to Ed25519"
            ),
            Self::ContextDidRefused { hint, .. } => write!(f, "{hint}"),
        }
    }
}

impl std::error::Error for VtaError {}

impl VtaError {
    /// Operator-facing detail for **server-side logs only** — may name the
    /// failing step but still never contains token material (the token types
    /// carry their own redacted `Debug`).
    pub fn log_detail(&self) -> &str {
        match self {
            Self::Signing(d)
            | Self::Transport(d)
            | Self::Protocol(d)
            | Self::Config(d)
            | Self::KeyNotFound(d)
            | Self::QuotaExceeded(d) => d,
            Self::ContextDidRefused { detail, .. } => detail,
            Self::Http { body, .. } | Self::MlDsa87SignInRefused { body, .. } => body,
        }
    }

    /// The Trust-Task error `code` carried in an `Http` error body, when the
    /// body is a `trust-task-error` document (flat or in a `#response`
    /// envelope's `payload`).
    ///
    /// The code is a namespaced contract slug — `keys/sign-jws:payloadInvalid`,
    /// `keys/sign-jws:headerMemberForbidden`, `keys:notFound` and the rest — so
    /// it is safe to surface: it names *which* part of the contract failed and
    /// carries no secrets. The `message` and raw body stay in logs only.
    pub fn trust_task_code(&self) -> Option<String> {
        let Self::Http { body, .. } = self else {
            return None;
        };
        let doc: serde_json::Value = serde_json::from_str(body).ok()?;
        doc.get("code")
            .or_else(|| {
                doc.get("payload")
                    .and_then(|p| p.get("code"))
            })
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }

    /// The trust agent does not serve the task, or not the version asked for:
    /// a different release of it, which may serve another version.
    pub fn is_unserved_task(&self) -> bool {
        matches!(
            self.trust_task_code()
                .as_deref(),
            Some("unsupportedVersion" | "unsupportedType")
        )
    }

    /// The task the trust agent refused and the versions it serves instead, as
    /// it sent them: `details.requestedType` (else the request it answers) and
    /// `details.servedVersions`, at most four.
    fn unserved_task_versions(&self) -> (Option<String>, Vec<String>) {
        let Self::Http { body, .. } = self else {
            return (None, Vec::new());
        };
        let doc: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let payload = doc
            .get("payload")
            .unwrap_or(&doc);
        let requested = payload
            .pointer("/details/requestedType")
            .or_else(|| payload.pointer("/inResponseTo/typeUri"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let served = payload
            .pointer("/details/servedVersions")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .take(4)
            .map(str::to_owned)
            .collect();
        (requested, served)
    }

    /// Which side of an unserved task is behind, where the versions say so.
    fn unserved_task_age(&self) -> TaskVersionAge {
        let (requested, served) = self.unserved_task_versions();
        requested
            .map(|requested| TaskVersionAge::of(&requested, &served))
            .unwrap_or(TaskVersionAge::Unordered)
    }

    /// The trust agent serves only older versions of the task asked for, so it
    /// is a release older than this gateway supports.
    pub fn is_trust_agent_too_old(&self) -> bool {
        self.is_unserved_task() && self.unserved_task_age() == TaskVersionAge::TrustAgentBehind
    }

    /// Which task the trust agent does not serve, what it serves instead, and
    /// which side to upgrade when the versions say so.
    ///
    /// The type URIs come from the trust agent's answer, so each is reduced to
    /// the characters a type URI uses and capped before it reaches a log line.
    fn unserved_task_summary(&self) -> String {
        let (requested, served) = self.unserved_task_versions();
        let age = requested
            .as_deref()
            .map(|requested| TaskVersionAge::of(requested, &served))
            .unwrap_or(TaskVersionAge::Unordered);
        let requested = requested
            .as_deref()
            .map(task_name)
            .unwrap_or_else(|| "the task asked for".to_string());
        let served: Vec<String> = served
            .iter()
            .map(|uri| task_name(uri))
            .collect();
        let served = if served.is_empty() {
            String::new()
        } else {
            format!(" (it serves {})", served.join(", "))
        };
        let hint = match age {
            TaskVersionAge::TrustAgentBehind => {
                format!("; this gateway needs VTA {} or later", crate::vta::onboarding::MIN_VTA_VERSION)
            }
            TaskVersionAge::GatewayBehind => {
                "; the trust agent is newer than this gateway, so upgrade the gateway".to_string()
            }
            TaskVersionAge::Unordered => String::new(),
        };
        format!("the trust agent does not serve {requested}{served}{hint}")
    }

    /// The trust agent ended this session because the same DID signed in again:
    /// `401` with `{"error":"unauthorized: token superseded"}`.
    pub fn is_superseded(&self) -> bool {
        let Self::Http { status: 401, body } = self else {
            return false;
        };
        serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|b| {
                b.get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(|e| e == "unauthorized: token superseded")
            })
            .unwrap_or(false)
    }

    /// Whether the agent could not answer for now: it was not reached, or it or
    /// its proxy answered `408`, `429` or a `5xx`. Such an error says nothing
    /// about the grant.
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Transport(_)
                | Self::Http {
                    status: 408 | 429 | 500..=599,
                    ..
                }
        )
    }

    /// Whether the operation may be safely retried once: a transport-level
    /// failure (connection/timeout), or a `429` in which the agent explicitly
    /// told us to come back.
    ///
    /// A `429` is **safer** to retry than a transport failure, not riskier: it
    /// is a definite response meaning the request was rejected before being
    /// processed, whereas a timeout may have been processed. Any other definite
    /// HTTP response, and local signing/config errors, are not retried.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::Http { status: 429, .. })
    }

    /// How long the agent asked us to wait, from a `429` body's
    /// `retryAfterSecs`.
    ///
    /// Capped at [`Self::MAX_RETRY_AFTER`]: signing sits on the request path,
    /// so a misconfigured or hostile agent must not be able to pin a caller's
    /// request open by naming a large delay. Absent or unparseable means retry
    /// without waiting, matching the transport case.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        let Self::Http { status: 429, body } = self else {
            return None;
        };
        let secs = serde_json::from_str::<serde_json::Value>(body)
            .ok()?
            .get("retryAfterSecs")?
            .as_f64()?;
        if !secs.is_finite() || secs <= 0.0 {
            return None;
        }
        Some(std::time::Duration::from_secs_f64(secs.min(Self::MAX_RETRY_AFTER.as_secs_f64())))
    }

    /// Upper bound on an agent-requested wait before the single retry.
    pub const MAX_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(2);
}

/// Which side of an unserved task is behind: every served version newer than
/// the one asked for means the gateway is, every one older means the trust
/// agent is. Anything else, including no served versions (a trust agent built
/// without the task says none), does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskVersionAge {
    TrustAgentBehind,
    GatewayBehind,
    Unordered,
}

impl TaskVersionAge {
    fn of(
        requested: &str,
        served: &[String],
    ) -> Self {
        fn version(uri: &str) -> Option<(u32, u32)> {
            let (major, minor) = uri
                .rsplit('/')
                .next()?
                .split_once('.')?;
            Some((major.parse().ok()?, minor.parse().ok()?))
        }
        let Some(asked) = version(requested) else {
            return Self::Unordered;
        };
        let Some(served) = served
            .iter()
            .map(|uri| version(uri))
            .collect::<Option<Vec<_>>>()
        else {
            return Self::Unordered;
        };
        if served.is_empty() {
            Self::Unordered
        } else if served
            .iter()
            .all(|v| *v < asked)
        {
            Self::TrustAgentBehind
        } else if served
            .iter()
            .all(|v| *v > asked)
        {
            Self::GatewayBehind
        } else {
            Self::Unordered
        }
    }
}

/// Whether a trust agent failure is among the causes of `error`: the trust agent
/// could not be used, which is worth retrying, rather than a fault of the request.
pub(crate) fn is_trust_agent_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<VtaError>()
            .is_some()
    })
}

/// A Trust Task type URI as a short name (`keys/list/0.2`), keeping only the
/// characters a type URI is made of and at most 80 of them.
fn task_name(type_uri: &str) -> String {
    type_uri
        .strip_prefix("https://trusttasks.org/spec/")
        .unwrap_or(type_uri)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ':'))
        .take(80)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unserved(body: serde_json::Value) -> VtaError {
        VtaError::Http {
            status: 422,
            body: body.to_string(),
        }
    }

    #[test]
    fn an_unserved_task_names_the_task_the_served_versions_and_the_oldest_supported_release() {
        let err = unserved(serde_json::json!({
            "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "payload": {
                "code": "unsupportedVersion",
                "inResponseTo": { "typeUri": "https://trusttasks.org/spec/keys/list/0.2" },
                "details": {
                    "requestedType": "https://trusttasks.org/spec/keys/list/0.2",
                    "servedVersions": ["https://trusttasks.org/spec/keys/list/0.1"],
                },
            },
        }));
        assert_eq!(
            err.to_string(),
            "VTA returned HTTP 422 (unsupportedVersion): the trust agent does not serve keys/list/0.2 \
             (it serves keys/list/0.1); this gateway needs VTA 0.79.0 or later"
        );
    }

    #[test]
    fn an_unserved_task_without_details_is_named_from_the_request_it_answers() {
        let err = unserved(serde_json::json!({
            "payload": {
                "code": "unsupportedType",
                "inResponseTo": { "typeUri": "https://trusttasks.org/spec/vta/contexts/create/1.0" },
            },
        }));
        assert_eq!(
            err.to_string(),
            "VTA returned HTTP 422 (unsupportedType): the trust agent does not serve vta/contexts/create/1.0"
        );
    }

    #[test]
    fn an_unserved_task_names_no_more_than_the_trust_agent_can_be_trusted_to_say() {
        let err = unserved(serde_json::json!({
            "payload": {
                "code": "unsupportedVersion",
                "details": {
                    "requestedType": "keys/list/0.2\nFORGED log line",
                    "servedVersions": ["x".repeat(500)],
                },
            },
        }));
        let text = err.to_string();
        assert!(!text.contains('\n'), "a line break from the trust agent must not reach a log line: {text}");
        assert!(text.contains("keys/list/0.2FORGEDlogline"), "{text}");
        assert!(text.len() < 400, "a served version is capped: {} chars", text.len());
    }

    fn refusal_of(
        requested: &str,
        served: &[&str],
    ) -> VtaError {
        let served: Vec<String> = served
            .iter()
            .map(|v| format!("https://trusttasks.org/spec/keys/list/{v}"))
            .collect();
        unserved(serde_json::json!({
            "payload": {
                "code": "unsupportedVersion",
                "details": {
                    "requestedType": format!("https://trusttasks.org/spec/keys/list/{requested}"),
                    "servedVersions": served,
                },
            },
        }))
    }

    #[test]
    fn a_trust_agent_serving_only_older_versions_is_named_as_too_old() {
        let err = refusal_of("0.2", &["0.1"]);
        assert!(err.is_trust_agent_too_old());
        assert!(
            err.to_string()
                .ends_with("this gateway needs VTA 0.79.0 or later"),
            "{err}"
        );
    }

    #[test]
    fn a_trust_agent_serving_only_newer_versions_says_the_gateway_is_behind() {
        let err = refusal_of("0.2", &["0.3", "0.4"]);
        assert!(!err.is_trust_agent_too_old());
        assert_eq!(
            err.to_string(),
            "VTA returned HTTP 422 (unsupportedVersion): the trust agent does not serve keys/list/0.2 \
             (it serves keys/list/0.3, keys/list/0.4); the trust agent is newer than this gateway, so upgrade the gateway"
        );
    }

    #[test]
    fn versions_that_do_not_order_name_no_side_to_upgrade() {
        for err in [refusal_of("0.2", &["0.1", "0.3"]), refusal_of("0.2", &[]), refusal_of("latest", &["0.1"])] {
            assert!(!err.is_trust_agent_too_old(), "{err}");
            let text = err.to_string();
            assert!(!text.contains("upgrade") && !text.contains("needs VTA"), "{text}");
        }
    }

    #[test]
    fn a_refusal_that_is_not_about_the_task_version_keeps_its_terse_form() {
        let err = VtaError::Http {
            status: 403,
            body: serde_json::json!({ "payload": { "code": "permissionDenied" } }).to_string(),
        };
        assert_eq!(err.to_string(), "VTA returned HTTP 403 (permissionDenied)");
    }

    #[test]
    fn a_superseded_session_is_recognised_by_its_status_and_message_only() {
        let body = r#"{"error":"unauthorized: token superseded"}"#.to_string();
        assert!(
            VtaError::Http {
                status: 401,
                body: body.clone()
            }
            .is_superseded()
        );
        assert!(!VtaError::Http { status: 403, body }.is_superseded(), "another status is not it");
        assert!(
            !VtaError::Http {
                status: 401,
                body: r#"{"error":"unauthorized: token expired"}"#.to_string()
            }
            .is_superseded()
        );
        assert!(
            !VtaError::Http {
                status: 401,
                body: "not json".to_string()
            }
            .is_superseded()
        );
        assert!(!VtaError::Transport("x".to_string()).is_superseded());
    }

    /// The agent signals back-pressure with a 429 and a wait; ignoring it
    /// fails a caller's signature that a one-second pause would have served.
    #[test]
    fn a_rate_limited_response_is_retryable_and_carries_its_wait() {
        let err = VtaError::Http {
            status: 429,
            body: r#"{"error":"rate_limited","limiter":"auth","retryAfterSecs":1}"#.to_string(),
        };
        assert!(err.is_retryable());
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_secs(1)));
    }

    /// Signing is on the request path, so an agent naming a huge delay must
    /// not be able to hold a caller's request open.
    #[test]
    fn an_agent_requested_wait_is_capped() {
        for body in [r#"{"retryAfterSecs":3600}"#, r#"{"retryAfterSecs":1e300}"#] {
            let err = VtaError::Http {
                status: 429,
                body: body.to_string(),
            };
            assert_eq!(err.retry_after(), Some(VtaError::MAX_RETRY_AFTER), "{body}");
        }
    }

    /// A 429 without a usable hint still retries, just without waiting.
    #[test]
    fn a_rate_limit_without_a_hint_retries_immediately() {
        for body in [r#"{"error":"rate_limited"}"#, "not json", r#"{"retryAfterSecs":-5}"#] {
            let err = VtaError::Http {
                status: 429,
                body: body.to_string(),
            };
            assert!(err.is_retryable(), "still retryable: {body}");
            assert_eq!(err.retry_after(), None, "no wait: {body}");
        }
    }

    /// Every other definite response is the agent's answer, not back-pressure:
    /// retrying a refusal wastes the budget and doubles the audit noise.
    #[test]
    fn other_http_failures_are_not_retried() {
        for status in [400, 401, 403, 404, 500, 503] {
            let err = VtaError::Http { status, body: "{}".to_string() };
            assert!(!err.is_retryable(), "HTTP {status} must not retry");
            assert_eq!(err.retry_after(), None);
        }
        assert!(!VtaError::Config("bad".into()).is_retryable());
        assert!(!VtaError::Signing("bad".into()).is_retryable());
        assert!(VtaError::Transport("timeout".into()).is_retryable());
    }

    /// A VTA response body could echo a bearer token; the error's `Display`
    /// (which may be logged or returned) must never surface it — only the status.
    #[test]
    fn http_display_never_leaks_the_response_body() {
        let token = "access-token-SECRET-eyJhbGciOiJFZERTQSJ9";
        let err = VtaError::Http {
            status: 401,
            body: format!("{{\"token\":\"{token}\"}}"),
        };
        let shown = format!("{err}");
        assert!(shown.contains("401"), "status is surfaced: {shown}");
        assert!(!shown.contains(token), "token material must not appear in Display: {shown}");
        assert!(!shown.contains("token"), "no body echo in Display: {shown}");
        // The body is available for server-side logs via log_detail (by design).
        assert!(
            err.log_detail()
                .contains(token)
        );
    }

    #[test]
    fn other_variants_display_without_echoing_detail() {
        for err in [
            VtaError::Signing("sensitive-detail".to_string()),
            VtaError::Transport("sensitive-detail".to_string()),
            VtaError::Protocol("sensitive-detail".to_string()),
            VtaError::Config("sensitive-detail".to_string()),
        ] {
            assert!(!format!("{err}").contains("sensitive-detail"), "Display is generic");
        }
    }

    /// A sign-jws contract code (forbidden header, invalid payload, …) is
    /// surfaced in `Display` so the failure is diagnosable, while the body —
    /// which may carry a `message` or echoed material — stays in logs only.
    #[test]
    fn a_trust_task_error_code_is_surfaced_but_the_body_is_not() {
        let err = VtaError::Http {
            status: 422,
            body: r#"{"code":"keys/sign-jws:headerMemberForbidden","message":"bearer SECRET","retryable":false}"#
                .to_string(),
        };
        assert_eq!(
            err.trust_task_code()
                .as_deref(),
            Some("keys/sign-jws:headerMemberForbidden")
        );
        let shown = format!("{err}");
        assert!(shown.contains("422"), "status is surfaced: {shown}");
        assert!(shown.contains("keys/sign-jws:headerMemberForbidden"), "the code aids diagnosis: {shown}");
        assert!(!shown.contains("SECRET"), "the message/body never reaches Display: {shown}");
    }

    /// The real VTA carries the error payload inside a `#response` envelope, so
    /// the code must read through `payload` as well as flat.
    #[test]
    fn a_trust_task_error_code_reads_through_the_response_envelope() {
        let err = VtaError::Http {
            status: 404,
            body: r#"{"type":"…/trust-task-error/0.5#response","payload":{"code":"keys:notFound","retryable":false}}"#
                .to_string(),
        };
        assert_eq!(
            err.trust_task_code()
                .as_deref(),
            Some("keys:notFound")
        );
    }
}
