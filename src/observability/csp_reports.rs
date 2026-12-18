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

/// The type a browser sends a `report-uri` report as. A page on another site cannot send it
/// without a CORS preflight, which the gateway grants only to the origins `network.cors` lists.
const CSP_REPORT_TYPE: &str = "application/csp-report";

/// What a violation report says, as logged: each field without its query or fragment.
#[derive(Debug, PartialEq, Eq)]
struct Violation {
    directive: String,
    blocked: String,
    document: String,
}

impl Violation {
    /// The violation of a `report-uri` report (`{"csp-report": {...}}`), the only format the
    /// dashboard's policy asks for. A body that is not such a report holds none.
    fn in_report(body: &[u8]) -> Option<Self> {
        let report = serde_json::from_slice::<Value>(body).ok()?;
        let report = report
            .get("csp-report")
            .filter(|report| report.is_object())?;
        let field = |name: &str| {
            report
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        let directive = Some(field("effective-directive"))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| field("violated-directive"));
        Some(Self {
            directive: without_query(directive).to_string(),
            blocked: without_query(field("blocked-uri")).to_string(),
            document: without_query(field("document-uri")).to_string(),
        })
    }
}

/// `value` up to its query or fragment, so a token in a URL is not logged.
fn without_query(value: &str) -> &str {
    value
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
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

/// Whole minutes since the gateway's first report, on a monotonic clock, so a step of the wall
/// clock neither spends a minute's limit early nor keeps it spent.
fn current_minute() -> u64 {
    static FIRST_REPORT: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
    FIRST_REPORT
        .elapsed()
        .as_secs()
        / 60
}

/// The Admin API's `POST /v1/csp-reports`: it logs the violation in a browser's report of what the
/// dashboard's Content-Security-Policy blocked, at warn on the `csp_report` target, at most
/// [`REPORTS_PER_MINUTE`] a minute. It needs no session, because a browser sends the report without
/// one, and answers `204` whatever it is sent. It reads a body only when it is sent as
/// [`CSP_REPORT_TYPE`], and only up to [`MAX_REPORT_BYTES`].
pub fn route<S: Clone + Send + Sync + 'static>() -> axum::routing::MethodRouter<S> {
    route_for(&LOGGED_REPORTS, current_minute)
}

/// The report route, logging what `limit` admits in the minute `minute` gives when a report comes.
fn route_for<S: Clone + Send + Sync + 'static>(
    limit: &'static MinuteLimit,
    minute: fn() -> u64,
) -> axum::routing::MethodRouter<S> {
    axum::routing::post(move |request: axum::extract::Request| receive(request, limit, minute()))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REPORT_BYTES))
}

/// Read the report in `request`, within the route's body limit, and log what `limit` admits in
/// `minute`. A body is not read at all once the minute's limit is spent, or when it is not sent as
/// [`CSP_REPORT_TYPE`].
async fn receive(
    request: axum::extract::Request,
    limit: &MinuteLimit,
    minute: u64,
) -> StatusCode {
    if limit.is_spent(minute) || !is_sent_as_a_csp_report(&request) {
        return StatusCode::NO_CONTENT;
    }
    let body: Result<Bytes, BytesRejection> =
        <Bytes as axum::extract::FromRequest<()>>::from_request(request, &()).await;
    if let Ok(body) = body {
        log_violation(&body, limit, minute);
    }
    StatusCode::NO_CONTENT
}

/// Whether `request` says its body is a [`CSP_REPORT_TYPE`], in any case, parameters aside.
fn is_sent_as_a_csp_report(request: &axum::extract::Request) -> bool {
    request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case(CSP_REPORT_TYPE)
        })
}

/// Log the violation in `body` if `limit` admits it in `minute`. Each field is logged through
/// [`untrusted`], which escapes what could break the line and marks a field it cuts. The first
/// refusal in a minute logs [`OVER_THE_LIMIT`]; after it, a body is not read until the next minute.
fn log_violation(
    body: &[u8],
    limit: &MinuteLimit,
    minute: u64,
) {
    let Some(violation) = Violation::in_report(body) else {
        return;
    };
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
        }
        Admission::Refused => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component_tests::helpers::formatted_logs::FormattedLogs;
    use tower::ServiceExt as _;

    /// A `report-uri` report of a blocked script, as a browser sends it.
    const REPORT: &[u8] = br#"{"csp-report": {"document-uri": "https://gw.example/",
        "effective-directive": "script-src-elem", "blocked-uri": "https://one.example/a.js"}}"#;

    fn report_request(
        content_type: Option<&str>,
        body: impl Into<axum::body::Body>,
    ) -> axum::extract::Request {
        let mut request = axum::http::Request::post("/v1/csp-reports");
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        request
            .body(body.into())
            .unwrap()
    }

    /// How many more reports `limit` admits in minute 7.
    fn left_in_minute_seven(limit: &MinuteLimit) -> u64 {
        (0..=REPORTS_PER_MINUTE)
            .filter(|_| limit.admits(7))
            .count() as u64
    }

    #[test]
    fn a_report_uri_report_is_read() {
        let body = br#"{"csp-report": {"document-uri": "https://gw.example/settings?code=secret#x",
            "violated-directive": "script-src-elem", "effective-directive": "script-src-elem",
            "blocked-uri": "https://cdn.example/lib.js?v=1"}}"#;

        assert_eq!(
            Violation::in_report(body),
            Some(Violation {
                directive: "script-src-elem".into(),
                blocked: "https://cdn.example/lib.js".into(),
                document: "https://gw.example/settings".into(),
            })
        );
    }

    #[test]
    fn a_body_that_is_not_a_violation_report_is_ignored() {
        for body in [
            &b"not json"[..],
            b"{}",
            b"[]",
            b"42",
            br#"{"csp-report": null}"#,
            br#"{"csp-report": "script-src-elem"}"#,
            br#"[{"type": "csp-violation", "body": null}]"#,
        ] {
            assert_eq!(Violation::in_report(body), None, "{}", String::from_utf8_lossy(body));
        }
    }

    /// The policy names only `report-uri`, so a browser never sends a Reporting API delivery here.
    #[test]
    fn a_reporting_api_delivery_is_not_read() {
        let delivery = br#"[{"type": "csp-violation", "body": {"documentURL": "https://gw.example/",
            "effectiveDirective": "script-src-elem", "blockedURL": "https://one.example/a.js"}}]"#;

        assert_eq!(Violation::in_report(delivery), None);
    }

    /// A field is logged through `untrusted`, which escapes what could break the line and marks a
    /// field it cuts, so a shortened URL does not look complete.
    #[test]
    fn a_logged_field_is_escaped_not_stripped_and_marked_when_cut() {
        let long = format!("https://gw.example/{}", "a".repeat(1000));
        let body = serde_json::json!({"csp-report": {
            "effective-directive": "img-src\nforged\u{2028}log\u{2029}line\u{202e}", "blocked-uri": long, "document-uri": "x"
        }});
        let logs = FormattedLogs::capture();

        log_violation(body.to_string().as_bytes(), &MinuteLimit::new(), 7);

        let text = logs.text();
        assert!(text.contains(r#"directive="img-src\nforged\u{2028}log\u{2029}line\u{202e}""#), "{text}");
        assert!(!text.contains("forged\u{2028}"), "{text}");
        assert!(text.contains(&format!(r#"blocked="https://gw.example/{}"..."#, "a".repeat(256 - 19))), "{text}");
    }

    #[test]
    fn every_field_loses_its_query_and_fragment() {
        let body = serde_json::json!({"csp-report": {
            "effective-directive": "", "violated-directive": "script-src https://cdn.example/lib.js?token=secret#x",
            "blocked-uri": "https://cdn.example/lib.js?token=secret", "document-uri": "https://gw.example/#token"
        }});

        assert_eq!(
            Violation::in_report(body.to_string().as_bytes()),
            Some(Violation {
                directive: "script-src https://cdn.example/lib.js".into(),
                blocked: "https://cdn.example/lib.js".into(),
                document: "https://gw.example/".into(),
            })
        );
    }

    /// A report's fields are logged as quoted tokens, so a value with spaces, `=` or quotes cannot
    /// read as another field of the log line.
    #[test]
    fn each_logged_field_is_one_quoted_token() {
        let body = br#"{"csp-report": {"effective-directive": "img-src document=https://forged.example",
            "blocked-uri": "inline", "document-uri": "https://gw.example/\"x\""}}"#;
        let logs = FormattedLogs::capture();

        log_violation(body, &MinuteLimit::new(), 7);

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

    /// Reports are logged until the minute's limit; the first one over it logs one notice, the
    /// rest of that minute log nothing, and the next minute logs again.
    #[test]
    fn reports_are_logged_up_to_the_minute_limit_and_the_first_one_over_it_logs_one_notice() {
        let limit = MinuteLimit::new();
        for _ in 0..REPORTS_PER_MINUTE - 1 {
            assert!(limit.admits(7));
        }
        let logs = FormattedLogs::capture();

        for _ in 0..3 {
            log_violation(REPORT, &limit, 7);
        }

        let text = logs.text();
        assert_eq!(
            text.matches("Dashboard Content-Security-Policy violation")
                .count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches(OVER_THE_LIMIT)
                .count(),
            1,
            "{text}"
        );

        log_violation(REPORT, &limit, 8);

        let text = logs.text();
        assert_eq!(
            text.matches("Dashboard Content-Security-Policy violation")
                .count(),
            2,
            "{text}"
        );
        assert_eq!(
            text.matches(OVER_THE_LIMIT)
                .count(),
            1,
            "{text}"
        );
    }

    /// The route the Admin API serves answers `204` to anything, a body over the size limit
    /// included.
    #[tokio::test]
    async fn every_report_is_answered_no_content_also_one_over_the_size_limit() {
        for (content_type, body) in [
            (Some(CSP_REPORT_TYPE), REPORT.to_vec()),
            (Some(CSP_REPORT_TYPE), b"not a report".to_vec()),
            (Some(CSP_REPORT_TYPE), vec![b' '; MAX_REPORT_BYTES + 1]),
            (Some("text/plain"), REPORT.to_vec()),
            (None, REPORT.to_vec()),
        ] {
            let length = body.len();
            let response = axum::Router::new()
                .route("/v1/csp-reports", route())
                .oneshot(report_request(content_type, body))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{content_type:?}, {length} bytes");
        }
    }

    /// Once a minute's limit is spent, a report's body is not read until the next minute.
    #[tokio::test]
    async fn a_report_is_not_read_once_the_minute_is_spent() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let read = |flag: Arc<AtomicBool>| {
            report_request(
                Some(CSP_REPORT_TYPE),
                axum::body::Body::from_stream(futures::stream::poll_fn(move |_| {
                    flag.store(true, Ordering::SeqCst);
                    std::task::Poll::Ready(None::<Result<Bytes, std::io::Error>>)
                })),
            )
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

    /// The route the Admin API serves keeps its size limit: a report padded past
    /// [`MAX_REPORT_BYTES`] is not read, and one padded up to it is.
    #[tokio::test]
    async fn the_route_reads_a_report_only_within_the_size_limit() {
        static OVER: MinuteLimit = MinuteLimit::new();
        static WITHIN: MinuteLimit = MinuteLimit::new();
        for (limit, length) in [(&OVER, MAX_REPORT_BYTES + 1), (&WITHIN, MAX_REPORT_BYTES)] {
            let mut body = REPORT.to_vec();
            body.resize(length, b' ');
            let response = axum::Router::new()
                .route("/v1/csp-reports", route_for(limit, || 7))
                .oneshot(report_request(Some(CSP_REPORT_TYPE), body))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        assert_eq!(left_in_minute_seven(&OVER), REPORTS_PER_MINUTE, "a report over the size limit was read");
        assert_eq!(
            left_in_minute_seven(&WITHIN),
            REPORTS_PER_MINUTE - 1,
            "a report within the size limit was not read"
        );
    }

    /// A body not sent as `application/csp-report`, the type a browser gives a `report-uri`
    /// report, is not read. A page on another site can send a form or `text/plain` without asking,
    /// but not that type.
    #[tokio::test]
    async fn a_report_not_sent_as_a_csp_report_is_not_read() {
        let read = |content_type: Option<&str>| {
            let limit = MinuteLimit::new();
            let request = report_request(content_type, REPORT.to_vec());
            async move {
                assert_eq!(receive(request, &limit, 7).await, StatusCode::NO_CONTENT);
                left_in_minute_seven(&limit) == REPORTS_PER_MINUTE - 1
            }
        };

        for content_type in [
            None,
            Some("text/plain"),
            Some("text/plain;charset=UTF-8"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
            Some("application/json"),
            Some("application/reports+json"),
            Some("application/csp-reports"),
        ] {
            assert!(!read(content_type).await, "a body sent as {content_type:?} was read");
        }
        for content_type in ["application/csp-report", "Application/CSP-Report; charset=utf-8"] {
            assert!(read(Some(content_type)).await, "a body sent as {content_type} was not read");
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

    /// A caller that read the clock just before the minute turned can report after the others.
    #[test]
    fn a_report_stamped_with_an_earlier_minute_counts_against_the_current_one() {
        let limit = MinuteLimit::new();
        let admitted = (0..REPORTS_PER_MINUTE)
            .filter(|_| limit.admits(8))
            .count();
        assert_eq!(admitted as u64, REPORTS_PER_MINUTE);

        assert!(!limit.admits(7), "the late report started a new count");
        assert!(!limit.admits(8), "the late report reset the current minute's count");
    }
}
