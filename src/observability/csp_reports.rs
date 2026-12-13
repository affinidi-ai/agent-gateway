//! Content-Security-Policy violation reports the dashboard's browsers send.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use axum::http::StatusCode;
use serde_json::Value;

/// The largest report body read, in bytes.
pub const MAX_REPORT_BYTES: usize = 16 * 1024;

/// Reports logged in one minute, from every caller together; the rest are dropped.
const REPORTS_PER_MINUTE: u64 = 30;

/// Characters of a report field kept in the log line.
const MAX_FIELD_CHARS: usize = 256;

/// What a violation report says, as logged.
#[derive(Debug, PartialEq, Eq)]
struct Violation {
    directive: String,
    blocked: String,
    document: String,
}

impl Violation {
    /// The first violation in `body`: a `report-uri` report (`{"csp-report": {...}}`) or a
    /// Reporting API one (`[{"type": "csp-violation", "body": {...}}]`). Anything else is `None`.
    fn from_body(body: &[u8]) -> Option<Self> {
        let report: Value = serde_json::from_slice(body).ok()?;
        if let Some(report) = report.get("csp-report") {
            return Some(Self::from_fields(
                report,
                "effective-directive",
                "violated-directive",
                "blocked-uri",
                "document-uri",
            ));
        }
        let report = report.as_array()?.first()?;
        if report
            .get("type")
            .and_then(Value::as_str)
            != Some("csp-violation")
        {
            return None;
        }
        Some(Self::from_fields(
            report.get("body")?,
            "effectiveDirective",
            "effectiveDirective",
            "blockedURL",
            "documentURL",
        ))
    }

    fn from_fields(
        report: &Value,
        directive: &str,
        fallback_directive: &str,
        blocked: &str,
        document: &str,
    ) -> Self {
        let field = |name: &str| {
            report
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        let directive = Some(field(directive))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| field(fallback_directive));
        Self {
            directive: loggable(directive),
            blocked: loggable(without_query(field(blocked))),
            document: loggable(without_query(field(document))),
        }
    }
}

/// `value` up to its query or fragment, so a token in a URL is not logged.
fn without_query(value: &str) -> &str {
    value
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
}

/// `value` without control characters, cut to [`MAX_FIELD_CHARS`] characters.
fn loggable(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD_CHARS)
        .collect()
}

/// Admits at most [`REPORTS_PER_MINUTE`] reports in each minute.
struct MinuteLimit {
    minute: AtomicU64,
    admitted: AtomicU64,
}

impl MinuteLimit {
    const fn new() -> Self {
        Self {
            minute: AtomicU64::new(0),
            admitted: AtomicU64::new(0),
        }
    }

    fn admits(
        &self,
        minute: u64,
    ) -> bool {
        let current = self
            .minute
            .load(Ordering::Relaxed);
        if current != minute
            && self
                .minute
                .compare_exchange(current, minute, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.admitted
                .store(0, Ordering::Relaxed);
        }
        self.admitted
            .fetch_add(1, Ordering::Relaxed)
            < REPORTS_PER_MINUTE
    }
}

static LOGGED_REPORTS: MinuteLimit = MinuteLimit::new();

/// `POST /v1/csp-reports`: logs a browser's report of a dashboard Content-Security-Policy
/// violation at warn on the `csp_report` target, at most [`REPORTS_PER_MINUTE`] a minute. It needs
/// no session, because a browser sends the report without one, and answers `204` whatever the
/// body holds.
pub async fn receive_csp_report(body: Bytes) -> StatusCode {
    if let Some(violation) = Violation::from_body(&body)
        && LOGGED_REPORTS.admits(
            chrono::Utc::now()
                .timestamp()
                .div_euclid(60)
                .unsigned_abs(),
        )
    {
        tracing::warn!(
            target: "csp_report",
            directive = %violation.directive,
            blocked = %violation.blocked,
            document = %violation.document,
            "Dashboard Content-Security-Policy violation"
        );
    }
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_uri_report_is_read() {
        let body = br#"{"csp-report": {"document-uri": "https://gw.example/settings?code=secret#x",
            "violated-directive": "script-src-elem", "effective-directive": "script-src-elem",
            "blocked-uri": "https://cdn.example/lib.js?v=1"}}"#;

        assert_eq!(
            Violation::from_body(body),
            Some(Violation {
                directive: "script-src-elem".into(),
                blocked: "https://cdn.example/lib.js".into(),
                document: "https://gw.example/settings".into(),
            })
        );
    }

    #[test]
    fn a_reporting_api_report_is_read() {
        let body = br#"[{"type": "csp-violation", "url": "https://gw.example/",
            "body": {"documentURL": "https://gw.example/", "effectiveDirective": "style-src-elem",
            "blockedURL": "inline"}}]"#;

        assert_eq!(
            Violation::from_body(body),
            Some(Violation {
                directive: "style-src-elem".into(),
                blocked: "inline".into(),
                document: "https://gw.example/".into(),
            })
        );
    }

    #[test]
    fn a_body_that_is_not_a_violation_report_is_ignored() {
        for body in [&b"not json"[..], b"{}", b"[]", br#"[{"type": "deprecation", "body": {}}]"#, b"42"] {
            assert_eq!(Violation::from_body(body), None, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_logged_field_has_no_control_characters_and_a_bounded_length() {
        let long = format!("https://gw.example/{}", "a".repeat(1000));
        let body = serde_json::json!({"csp-report": {
            "effective-directive": "img-src\nforged log line", "blocked-uri": long, "document-uri": "x"
        }});

        let violation = Violation::from_body(body.to_string().as_bytes()).expect("a report");

        assert_eq!(violation.directive, "img-srcforged log line");
        assert_eq!(
            violation
                .blocked
                .chars()
                .count(),
            MAX_FIELD_CHARS
        );
    }

    #[tokio::test]
    async fn every_report_is_answered_no_content() {
        for body in [&br#"{"csp-report": {"effective-directive": "script-src-elem"}}"#[..], b"not a report"] {
            assert_eq!(receive_csp_report(Bytes::from_static(body)).await, StatusCode::NO_CONTENT);
        }
    }

    #[test]
    fn the_report_path_needs_no_session() {
        for path in ["/v1/csp-reports", "/api/v1/csp-reports"] {
            assert!(crate::auth_manager::middleware::is_public_path(path), "{path}");
        }
    }

    #[test]
    fn at_most_the_minute_limit_is_admitted_each_minute() {
        let limit = MinuteLimit::new();

        let first_minute = (0..REPORTS_PER_MINUTE + 5)
            .filter(|_| limit.admits(7))
            .count();
        let next_minute = limit.admits(8);

        assert_eq!(first_minute as u64, REPORTS_PER_MINUTE);
        assert!(next_minute);
    }
}
