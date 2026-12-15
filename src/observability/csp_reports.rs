//! Content-Security-Policy violation reports the dashboard's browsers send.

use crate::observability::loggable::untrusted;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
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
    /// The violations in `body`: the one of a `report-uri` report (`{"csp-report": {...}}`), or
    /// each `csp-violation` of a Reporting API delivery (`[{"type": "csp-violation", "body":
    /// {...}}, ...]`), whose reports of other types are skipped. A report whose body is not an
    /// object, and anything else, holds none.
    fn all_in(body: &[u8]) -> Vec<Self> {
        let Ok(report) = serde_json::from_slice::<Value>(body) else {
            return Vec::new();
        };
        if let Some(report) = report.get("csp-report") {
            return report
                .as_object()
                .map(|_| {
                    Self::from_fields(
                        report,
                        "effective-directive",
                        "violated-directive",
                        "blocked-uri",
                        "document-uri",
                    )
                })
                .into_iter()
                .collect();
        }
        let Some(reports) = report.as_array() else {
            return Vec::new();
        };
        reports
            .iter()
            .filter(|report| {
                report
                    .get("type")
                    .and_then(Value::as_str)
                    == Some("csp-violation")
            })
            .filter_map(|report| {
                report
                    .get("body")
                    .filter(|body| body.is_object())
            })
            .map(|body| {
                Self::from_fields(body, "effectiveDirective", "effectiveDirective", "blockedURL", "documentURL")
            })
            .collect()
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
            directive: loggable(without_query(directive)),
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

/// Whether `c` could start a new line where a log is read: a control character, or a Unicode
/// line or paragraph separator.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// `value` without the characters that could break its log line ([`breaks_a_line`]), cut to
/// [`MAX_FIELD_CHARS`] characters.
fn loggable(value: &str) -> String {
    value
        .chars()
        .filter(|c| !breaks_a_line(*c))
        .take(MAX_FIELD_CHARS)
        .collect()
}

/// Admits at most [`REPORTS_PER_MINUTE`] reports in each minute. The minute and the count of
/// reports admitted in it are one value, the minute in its high 32 bits, so they change in one
/// atomic update and a new minute cannot reset a count another caller has just raised. A report
/// stamped with an earlier minute, such as one whose caller read the clock just before the minute
/// turned, counts against the current minute.
struct MinuteLimit {
    minute_and_count: AtomicU64,
}

impl MinuteLimit {
    const fn new() -> Self {
        Self {
            minute_and_count: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    fn admits(
        &self,
        minute: u64,
    ) -> bool {
        self.admit(minute) == Admission::Admitted
    }

    /// Counts one report in `minute`. The count goes one past [`REPORTS_PER_MINUTE`], for the
    /// first report the limit refuses, and stops there.
    fn admit(
        &self,
        minute: u64,
    ) -> Admission {
        let minute = minute.min(u64::from(u32::MAX));
        let counted = self
            .minute_and_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                let (current, count) = (state >> 32, state & u64::from(u32::MAX));
                if minute > current {
                    Some((minute << 32) | 1)
                } else if count <= REPORTS_PER_MINUTE {
                    Some(state + 1)
                } else {
                    None
                }
            });
        match counted {
            Ok(before) if minute > before >> 32 || before & u64::from(u32::MAX) < REPORTS_PER_MINUTE => {
                Admission::Admitted
            }
            Ok(_) => Admission::FirstRefused,
            Err(_) => Admission::Refused,
        }
    }

    /// Whether `minute` has refused a report already, so no report in it is logged.
    fn is_spent(
        &self,
        minute: u64,
    ) -> bool {
        let state = self
            .minute_and_count
            .load(Ordering::Relaxed);
        minute.min(u64::from(u32::MAX)) <= state >> 32 && state & u64::from(u32::MAX) > REPORTS_PER_MINUTE
    }
}

/// What [`MinuteLimit::admit`] decided for one report.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Admitted,
    /// The first report the minute's limit refuses: it logs [`OVER_THE_LIMIT`].
    FirstRefused,
    Refused,
}

static LOGGED_REPORTS: MinuteLimit = MinuteLimit::new();

/// Logged once a minute, for the first report over [`REPORTS_PER_MINUTE`], so dropped reports
/// are not silent.
const OVER_THE_LIMIT: &str =
    "Dashboard Content-Security-Policy reports over the limit are not logged until the next minute";

/// `POST /v1/csp-reports`: logs each violation in a browser's report of what the dashboard's
/// Content-Security-Policy blocked ([`Violation::all_in`]) at warn on the `csp_report` target, at
/// most [`REPORTS_PER_MINUTE`] a minute. It needs no session, because a browser sends the report
/// without one, and answers `204` whatever the body holds, including a body over
/// [`MAX_REPORT_BYTES`], which it does not read past the limit.
pub async fn receive_csp_report(request: axum::extract::Request) -> StatusCode {
    let minute = chrono::Utc::now()
        .timestamp()
        .div_euclid(60)
        .unsigned_abs();
    receive(request, &LOGGED_REPORTS, minute).await
}

/// Read the report in `request`, within the route's body limit, and log what `limit` admits in
/// `minute`. Once the minute's limit is spent, the body is not read at all.
async fn receive(
    request: axum::extract::Request,
    limit: &MinuteLimit,
    minute: u64,
) -> StatusCode {
    if limit.is_spent(minute) {
        return StatusCode::NO_CONTENT;
    }
    let body: Result<Bytes, BytesRejection> =
        <Bytes as axum::extract::FromRequest<()>>::from_request(request, &()).await;
    if let Ok(body) = body {
        log_violations(&body, limit, minute);
    }
    StatusCode::NO_CONTENT
}

/// Log each violation in `body` that `limit` admits in `minute`, and none after the first it
/// refuses. The first refusal in a minute logs [`OVER_THE_LIMIT`]; after it, a body is not read
/// until the next minute.
fn log_violations(
    body: &[u8],
    limit: &MinuteLimit,
    minute: u64,
) {
    if limit.is_spent(minute) {
        return;
    }
    for violation in Violation::all_in(body) {
        match limit.admit(minute) {
            Admission::Admitted => tracing::warn!(
                target: "csp_report",
                directive = %untrusted(&violation.directive),
                blocked = %untrusted(&violation.blocked),
                document = %untrusted(&violation.document),
                "Dashboard Content-Security-Policy violation"
            ),
            Admission::FirstRefused => {
                tracing::warn!(target: "csp_report", limit = REPORTS_PER_MINUTE, "{OVER_THE_LIMIT}");
                break;
            }
            Admission::Refused => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component_tests::helpers::formatted_logs::FormattedLogs;

    #[test]
    fn a_report_uri_report_is_read() {
        let body = br#"{"csp-report": {"document-uri": "https://gw.example/settings?code=secret#x",
            "violated-directive": "script-src-elem", "effective-directive": "script-src-elem",
            "blocked-uri": "https://cdn.example/lib.js?v=1"}}"#;

        assert_eq!(
            Violation::all_in(body),
            vec![Violation {
                directive: "script-src-elem".into(),
                blocked: "https://cdn.example/lib.js".into(),
                document: "https://gw.example/settings".into(),
            }]
        );
    }

    #[test]
    fn a_reporting_api_report_is_read() {
        let body = br#"[{"type": "csp-violation", "url": "https://gw.example/",
            "body": {"documentURL": "https://gw.example/", "effectiveDirective": "style-src-elem",
            "blockedURL": "inline"}}]"#;

        assert_eq!(
            Violation::all_in(body),
            vec![Violation {
                directive: "style-src-elem".into(),
                blocked: "inline".into(),
                document: "https://gw.example/".into(),
            }]
        );
    }

    /// A Reporting API delivery with a report of another type first, then two violations.
    const BATCH: &[u8] = br#"[{"type": "deprecation", "url": "https://gw.example/", "body": {"id": "old-api"}},
        {"type": "csp-violation", "body": {"documentURL": "https://gw.example/",
            "effectiveDirective": "script-src-elem", "blockedURL": "https://one.example/a.js"}},
        {"type": "csp-violation", "body": {"documentURL": "https://gw.example/",
            "effectiveDirective": "img-src", "blockedURL": "https://two.example/b.png"}}]"#;

    #[test]
    fn every_violation_of_a_reporting_api_delivery_is_read_and_its_other_reports_skipped() {
        let blocked: Vec<String> = Violation::all_in(BATCH)
            .into_iter()
            .map(|violation| violation.blocked)
            .collect();

        assert_eq!(blocked, ["https://one.example/a.js", "https://two.example/b.png"]);
    }

    #[test]
    fn a_body_that_is_not_a_violation_report_is_ignored() {
        for body in [
            &b"not json"[..],
            b"{}",
            b"[]",
            br#"[{"type": "deprecation", "body": {}}]"#,
            b"42",
            br#"{"csp-report": null}"#,
            br#"{"csp-report": "script-src-elem"}"#,
            br#"[{"type": "csp-violation", "body": null}]"#,
        ] {
            assert!(Violation::all_in(body).is_empty(), "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_logged_field_has_no_control_characters_or_line_separators_and_a_bounded_length() {
        let long = format!("https://gw.example/{}", "a".repeat(1000));
        let body = serde_json::json!({"csp-report": {
            "effective-directive": "img-src\nforged\u{2028}log\u{2029}line", "blocked-uri": long, "document-uri": "x"
        }});

        let violations = Violation::all_in(body.to_string().as_bytes());

        assert_eq!(violations[0].directive, "img-srcforgedlogline");
        assert_eq!(
            violations[0]
                .blocked
                .chars()
                .count(),
            MAX_FIELD_CHARS
        );
    }

    #[test]
    fn every_field_loses_its_query_and_fragment() {
        let body = serde_json::json!({"csp-report": {
            "effective-directive": "", "violated-directive": "script-src https://cdn.example/lib.js?token=secret#x",
            "blocked-uri": "https://cdn.example/lib.js?token=secret", "document-uri": "https://gw.example/#token"
        }});

        let violations = Violation::all_in(body.to_string().as_bytes());

        assert_eq!(
            violations,
            [Violation {
                directive: "script-src https://cdn.example/lib.js".into(),
                blocked: "https://cdn.example/lib.js".into(),
                document: "https://gw.example/".into(),
            }]
        );
    }

    #[test]
    fn each_violation_of_a_delivery_is_logged_until_the_limit_refuses_one() {
        let limit = MinuteLimit::new();
        for _ in 0..REPORTS_PER_MINUTE - 1 {
            assert!(limit.admits(7));
        }
        let logs = FormattedLogs::capture();

        log_violations(BATCH, &limit, 7);

        let text = logs.text();
        assert_eq!(
            text.matches("Dashboard Content-Security-Policy violation")
                .count(),
            1,
            "{text}"
        );
        assert!(text.contains(r#"blocked="https://one.example/a.js""#), "{text}");

        log_violations(BATCH, &limit, 8);

        let text = logs.text();
        assert!(text.contains(r#"blocked="https://two.example/b.png""#), "{text}");
        assert_eq!(
            text.matches("Dashboard Content-Security-Policy violation")
                .count(),
            3,
            "{text}"
        );
    }

    /// A report's fields are logged as quoted tokens, so a value with spaces, `=` or quotes cannot
    /// read as another field of the log line.
    #[test]
    fn each_logged_field_is_one_quoted_token() {
        let body = br#"{"csp-report": {"effective-directive": "img-src document=https://forged.example",
            "blocked-uri": "inline", "document-uri": "https://gw.example/\"x\""}}"#;
        let logs = FormattedLogs::capture();

        log_violations(body, &MinuteLimit::new(), 7);

        let text = logs.text();
        assert!(text.contains(r#"directive="img-src document=https://forged.example""#), "{text}");
        assert!(text.contains(r#"document="https://gw.example/\"x\"""#), "{text}");
        assert_eq!(
            text.matches(r#"document=""#)
                .count(),
            1,
            "only the real field starts a value: {text}"
        );
    }

    /// Reports dropped once the minute's limit is reached are not silent: the first refused one
    /// logs one notice, the rest of that minute log nothing, and the next minute logs again.
    #[test]
    fn the_first_report_over_the_minute_limit_logs_one_notice() {
        let limit = MinuteLimit::new();
        for _ in 0..REPORTS_PER_MINUTE {
            assert!(limit.admits(7));
        }
        let logs = FormattedLogs::capture();

        log_violations(BATCH, &limit, 7);
        log_violations(BATCH, &limit, 7);

        let text = logs.text();
        assert_eq!(
            text.matches(OVER_THE_LIMIT)
                .count(),
            1,
            "{text}"
        );
        assert!(!text.contains("Dashboard Content-Security-Policy violation"), "{text}");

        log_violations(BATCH, &limit, 8);

        let text = logs.text();
        assert_eq!(
            text.matches(OVER_THE_LIMIT)
                .count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches("Dashboard Content-Security-Policy violation")
                .count(),
            2,
            "{text}"
        );
    }

    /// The report path as the Admin API serves it (`identity/router.rs`).
    fn report_route() -> axum::Router {
        axum::Router::new().route(
            "/v1/csp-reports",
            axum::routing::post(receive_csp_report).layer(axum::extract::DefaultBodyLimit::max(MAX_REPORT_BYTES)),
        )
    }

    #[tokio::test]
    async fn every_report_is_answered_no_content_also_one_over_the_size_limit() {
        use tower::ServiceExt as _;
        for body in [
            br#"{"csp-report": {"effective-directive": "script-src-elem"}}"#.to_vec(),
            b"not a report".to_vec(),
            vec![b' '; MAX_REPORT_BYTES + 1],
        ] {
            let length = body.len();
            let request = axum::http::Request::post("/v1/csp-reports")
                .header("content-type", "application/csp-report")
                .body(axum::body::Body::from(body))
                .unwrap();

            let response = report_route()
                .oneshot(request)
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::NO_CONTENT, "a body of {length} bytes");
        }
    }

    /// Once a minute's limit is spent, a report's body is not read until the next minute.
    #[tokio::test]
    async fn a_report_is_not_read_once_the_minute_is_spent() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let read = |flag: Arc<AtomicBool>| {
            axum::http::Request::post("/v1/csp-reports")
                .header("content-type", "application/csp-report")
                .body(axum::body::Body::from_stream(futures::stream::poll_fn(move |_| {
                    flag.store(true, Ordering::SeqCst);
                    std::task::Poll::Ready(None::<Result<Bytes, std::io::Error>>)
                })))
                .unwrap()
        };
        let limit = MinuteLimit::new();
        (0..=REPORTS_PER_MINUTE).for_each(|_| {
            limit.admits(7);
        });

        let spent = Arc::new(AtomicBool::new(false));
        assert_eq!(receive(read(spent.clone()), &limit, 7).await, StatusCode::NO_CONTENT);
        assert!(!spent.load(Ordering::SeqCst), "a report was read after the minute's limit was spent");

        let next_minute = Arc::new(AtomicBool::new(false));
        assert_eq!(receive(read(next_minute.clone()), &limit, 8).await, StatusCode::NO_CONTENT);
        assert!(next_minute.load(Ordering::SeqCst), "a report in the next minute was not read");
    }

    /// The route keeps its size limit: a report padded past [`MAX_REPORT_BYTES`] is not read, and
    /// one within it is.
    #[tokio::test]
    async fn the_route_reads_a_report_only_within_the_size_limit() {
        use tower::ServiceExt as _;
        static OVER: MinuteLimit = MinuteLimit::new();
        static WITHIN: MinuteLimit = MinuteLimit::new();
        let report = br#"{"csp-report": {"effective-directive": "script-src-elem"}}"#;
        for (limit, length) in [(&OVER, MAX_REPORT_BYTES + 1), (&WITHIN, MAX_REPORT_BYTES)] {
            let mut body = report.to_vec();
            body.resize(length, b' ');
            let route = axum::Router::new().route(
                "/v1/csp-reports",
                axum::routing::post(move |request| receive(request, limit, 7))
                    .layer(axum::extract::DefaultBodyLimit::max(MAX_REPORT_BYTES)),
            );
            let request = axum::http::Request::post("/v1/csp-reports")
                .body(axum::body::Body::from(body))
                .unwrap();

            assert_eq!(
                route
                    .oneshot(request)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NO_CONTENT
            );
        }

        let admitted = |limit: &MinuteLimit| {
            (0..REPORTS_PER_MINUTE)
                .filter(|_| limit.admits(7))
                .count() as u64
        };
        assert_eq!(admitted(&OVER), REPORTS_PER_MINUTE, "a report over the size limit was read");
        assert_eq!(admitted(&WITHIN), REPORTS_PER_MINUTE - 1, "a report within the size limit was not read");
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

    #[test]
    fn a_report_stamped_with_an_earlier_minute_counts_against_the_current_one() {
        let limit = MinuteLimit::new();
        let admitted = (0..REPORTS_PER_MINUTE)
            .filter(|_| limit.admits(8))
            .count();
        assert_eq!(admitted as u64, REPORTS_PER_MINUTE);

        // A caller that read the clock just before the minute turned reports after the others.
        assert!(!limit.admits(7), "the late report started a new count");
        assert!(!limit.admits(8), "the late report reset the current minute's count");
    }
}
