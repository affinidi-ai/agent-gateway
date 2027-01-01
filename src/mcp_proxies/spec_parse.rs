//! Parses an MCP Proxy's OpenAPI spec, written as YAML or JSON, into a JSON value within a size
//! cap and a budget on what the parse builds, so the work of parsing a spec stays bounded.

use std::cell::Cell;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use tokio::sync::Semaphore;

/// The largest spec parsed, in bytes: the management API's request body limit.
const MAX_SPEC_BYTES: usize = 2 * 1024 * 1024;
/// The most values and mapping keys the parsed spec may hold.
const MAX_SPEC_NODES: usize = 1_000_000;
/// The most bytes of text, strings and mapping keys together, the parsed spec may hold.
const MAX_SPEC_TEXT_BYTES: usize = 4 * MAX_SPEC_BYTES;
/// The longest a number may be written, in bytes, before its text is charged to the budget.
const UNCHARGED_NUMBER_BYTES: usize = 256;

#[derive(Debug)]
pub(super) enum SpecParseError {
    /// The spec is over [`MAX_SPEC_BYTES`], or its parsed form would be past the budget.
    PastTheBudget,
    /// The spec is not a YAML or JSON document that reads as a JSON value.
    Invalid(serde_yaml::Error),
}

impl fmt::Display for SpecParseError {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match self {
            Self::PastTheBudget => f.write_str("OpenAPI spec is too large or too complex"),
            Self::Invalid(error) => fmt::Display::fmt(error, f),
        }
    }
}

/// Parses `spec` as YAML, JSON included, into the JSON value `serde_yaml` would give, or refuses
/// it when it is over [`MAX_SPEC_BYTES`] or its parsed form would hold more than
/// [`MAX_SPEC_NODES`] values and keys or [`MAX_SPEC_TEXT_BYTES`] of text. The parse stops at the
/// first value past the budget. One mapping reads differently: `serde_json` takes its own private
/// number key for a number, and here it stays a key. It runs on the calling thread: call it
/// through [`on_a_parse_slot`].
pub(super) fn parse_spec(spec: &str) -> Result<Value, SpecParseError> {
    parse_within(spec, Limits::SPEC)
}

/// The most spec parses that run at once, across the process. The budget bounds what each parse
/// builds; this bounds how many build at once, so requests sent together do not add up.
const MAX_CONCURRENT_PARSES: usize = 4;

/// One slot for each spec parse running now: [`on_a_parse_slot`] holds one while it parses.
static PARSE_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_PARSES);

/// A spec parse that did not run to its end: its task panicked or was cancelled.
#[derive(Debug)]
pub(super) struct ParseNotRun;

impl fmt::Display for ParseNotRun {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        f.write_str("the parse did not run to its end")
    }
}

/// Runs `parse`, work that parses a spec, on the blocking pool once one of the
/// [`MAX_CONCURRENT_PARSES`] parse slots is free, and keeps the slot until `parse` returns. A
/// caller waits for a slot rather than being refused; meanwhile it holds only its request,
/// which the management API's body limit bounds.
pub(super) async fn on_a_parse_slot<T: Send + 'static>(
    parse: impl FnOnce() -> T + Send + 'static
) -> Result<T, ParseNotRun> {
    on_a_slot(&PARSE_SLOTS, parse).await
}

async fn on_a_slot<T: Send + 'static>(
    slots: &'static Semaphore,
    parse: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ParseNotRun> {
    let slot = slots
        .acquire()
        .await
        .map_err(|_| ParseNotRun)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        parse()
    })
    .await
    .map_err(|_| ParseNotRun)
}

#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    nodes: usize,
    text_bytes: usize,
}

impl Limits {
    const SPEC: Self = Self {
        bytes: MAX_SPEC_BYTES,
        nodes: MAX_SPEC_NODES,
        text_bytes: MAX_SPEC_TEXT_BYTES,
    };
}

fn parse_within(
    spec: &str,
    limits: Limits,
) -> Result<Value, SpecParseError> {
    if spec.len() > limits.bytes {
        return Err(SpecParseError::PastTheBudget);
    }
    let budget = Budget {
        nodes: Cell::new(limits.nodes),
        text_bytes: Cell::new(limits.text_bytes),
        number_bytes: match longest_number_run(spec) {
            0..=UNCHARGED_NUMBER_BYTES => 0,
            longest => longest,
        },
        exceeded: Cell::new(false),
    };
    let parsed = ValueSeed(&budget).deserialize(serde_yaml::Deserializer::from_str(spec));
    if budget.exceeded.get() {
        return Err(SpecParseError::PastTheBudget);
    }
    parsed.map_err(SpecParseError::Invalid)
}

/// The length in bytes of the longest run of `spec` that could be the text of one number: at least
/// as long as the text of any number in it. `serde_yaml` also reads a number from a quoted scalar
/// tagged as one, so the characters of an escape count, and an escaped line break joins its lines.
fn longest_number_run(spec: &str) -> usize {
    let (mut longest, mut run) = (0, 0);
    let mut characters = spec.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '0'..='9' | 'a'..='f' | 'A'..='F' | '.' | '+' | '-' | 'x' | 'o' | 'u' | 'U' => run += 1,
            '\\' => {
                run += 1;
                while characters
                    .next_if(|next| matches!(next, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' | ' ' | '\t'))
                    .is_some()
                {}
            }
            _ => run = 0,
        }
        longest = longest.max(run);
    }
    longest
}

/// What is left of the budget while one spec is parsed. Every value and every mapping key costs
/// one node, and every string and key also costs its length in text bytes. A number arrives
/// without its text, which `serde_yaml` reads again each time an alias repeats it, so every number
/// costs the length of the longest the spec could hold, once that is over
/// [`UNCHARGED_NUMBER_BYTES`].
struct Budget {
    nodes: Cell<usize>,
    text_bytes: Cell<usize>,
    number_bytes: usize,
    exceeded: Cell<bool>,
}

impl Budget {
    fn charge<E: de::Error>(
        &self,
        text_bytes: usize,
    ) -> Result<(), E> {
        match (
            self.nodes
                .get()
                .checked_sub(1),
            self.text_bytes
                .get()
                .checked_sub(text_bytes),
        ) {
            (Some(nodes), Some(text)) => {
                self.nodes.set(nodes);
                self.text_bytes.set(text);
                Ok(())
            }
            _ => {
                self.exceeded.set(true);
                Err(E::custom("past the parse budget"))
            }
        }
    }
}

/// Builds a JSON value as `serde_json::Value`'s own `Deserialize` does, charging the budget.
struct ValueSeed<'budget>(&'budget Budget);

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_> {
    type Value = Value;

    fn expecting(
        &self,
        formatter: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E: de::Error>(
        self,
        value: bool,
    ) -> Result<Value, E> {
        self.0.charge(0)?;
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(
        self,
        value: i64,
    ) -> Result<Value, E> {
        self.0
            .charge(self.0.number_bytes)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_i128<E: de::Error>(
        self,
        value: i128,
    ) -> Result<Value, E> {
        self.0
            .charge(self.0.number_bytes)?;
        Number::deserialize(de::value::I128Deserializer::new(value)).map(Value::Number)
    }

    fn visit_u64<E: de::Error>(
        self,
        value: u64,
    ) -> Result<Value, E> {
        self.0
            .charge(self.0.number_bytes)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_u128<E: de::Error>(
        self,
        value: u128,
    ) -> Result<Value, E> {
        self.0
            .charge(self.0.number_bytes)?;
        Number::deserialize(de::value::U128Deserializer::new(value)).map(Value::Number)
    }

    fn visit_f64<E: de::Error>(
        self,
        value: f64,
    ) -> Result<Value, E> {
        self.0
            .charge(self.0.number_bytes)?;
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: de::Error>(
        self,
        value: &str,
    ) -> Result<Value, E> {
        self.0.charge(value.len())?;
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(
        self,
        value: String,
    ) -> Result<Value, E> {
        self.0.charge(value.len())?;
        Ok(Value::String(value))
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        self.0.charge(0)?;
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.0.charge(0)?;
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut sequence: A,
    ) -> Result<Value, A::Error> {
        self.0.charge(0)?;
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(ValueSeed(self.0))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut mapping: A,
    ) -> Result<Value, A::Error> {
        self.0.charge(0)?;
        let mut values = Map::new();
        while let Some(key) = mapping.next_key_seed(KeySeed(self.0))? {
            let value = mapping.next_value_seed(ValueSeed(self.0))?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

/// Reads a mapping key as a string, as `serde_json::Value` does, charging the budget.
struct KeySeed<'budget>(&'budget Budget);

impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<String, D::Error> {
        deserializer.deserialize_string(self)
    }
}

impl<'de> Visitor<'de> for KeySeed<'_> {
    type Value = String;

    fn expecting(
        &self,
        formatter: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        formatter.write_str("a string key")
    }

    fn visit_str<E: de::Error>(
        self,
        value: &str,
    ) -> Result<String, E> {
        self.0.charge(value.len())?;
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(
        self,
        value: String,
    ) -> Result<String, E> {
        self.0.charge(value.len())?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use serde_json::json;

    use super::{
        Limits, MAX_CONCURRENT_PARSES, MAX_SPEC_BYTES, MAX_SPEC_NODES, MAX_SPEC_TEXT_BYTES, PARSE_SLOTS, ParseNotRun,
        SpecParseError, UNCHARGED_NUMBER_BYTES, longest_number_run, on_a_slot, parse_spec, parse_within,
    };
    use crate::mcp_proxies::handlers::{McpServerManager, ValidateSpecRequest, validate_openapi_spec};
    use crate::mcp_proxies::types::McpProxy;

    /// Parses started together run at most as many at a time as there are slots, and each
    /// one runs.
    #[tokio::test]
    async fn parses_beyond_the_free_slots_wait_for_one() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let slots: &'static tokio::sync::Semaphore = Box::leak(Box::new(tokio::sync::Semaphore::new(2)));
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let parses: Vec<_> = (0..8)
            .map(|_| {
                let (running, most) = (running.clone(), most.clone());
                tokio::spawn(on_a_slot(slots, move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    running.fetch_sub(1, Ordering::SeqCst);
                }))
            })
            .collect();
        for parse in parses {
            parse
                .await
                .expect("the task joins")
                .expect("the parse ran");
        }
        assert_eq!(most.load(Ordering::SeqCst), 2);
        assert_eq!(slots.available_permits(), 2);
    }

    fn one_slot() -> &'static tokio::sync::Semaphore {
        Box::leak(Box::new(tokio::sync::Semaphore::new(1)))
    }

    #[tokio::test]
    async fn a_parse_that_panics_is_reported_and_frees_its_slot() {
        let slots = one_slot();

        let result = on_a_slot(slots, || -> () { panic!("a parse that panics") }).await;

        assert!(matches!(result, Err(ParseNotRun)));
        assert_eq!(slots.available_permits(), 1);
    }

    /// A parse cannot be stopped once it runs, so a caller that goes away must not free its slot:
    /// more parses than there are slots would then run.
    #[tokio::test]
    async fn a_parse_whose_caller_went_away_keeps_its_slot_until_it_ends() {
        let slots = one_slot();
        let (started, parse_started) = tokio::sync::oneshot::channel();
        let (finish, may_finish) = std::sync::mpsc::channel::<()>();
        let caller = tokio::spawn(on_a_slot(slots, move || {
            let _ = started.send(());
            let _ = may_finish.recv();
        }));
        parse_started
            .await
            .expect("the parse started");

        caller.abort();
        assert!(
            caller
                .await
                .expect_err("the caller went away")
                .is_cancelled()
        );
        assert_eq!(slots.available_permits(), 0, "the running parse lost its slot");

        finish
            .send(())
            .expect("the parse is still running");
        let freed = tokio::time::timeout(std::time::Duration::from_secs(5), slots.acquire()).await;
        assert!(freed.is_ok(), "the finished parse kept its slot");
    }

    /// Validate and the catalog load behind create, update and the startup load wait while every
    /// parse slot is taken, and finish once one is free.
    #[tokio::test]
    async fn validate_and_create_wait_for_a_parse_slot() {
        let wait = std::time::Duration::from_millis(200);
        let manager = McpServerManager::new();
        let proxy = proxy(WEATHER_SPEC);
        let every_slot = PARSE_SLOTS
            .acquire_many(MAX_CONCURRENT_PARSES as u32)
            .await
            .expect("the parse slots are open");

        let waiting = tokio::time::timeout(wait, validate(WEATHER_SPEC.into())).await;
        assert!(waiting.is_err(), "validate did not wait for a parse slot");
        let waiting = tokio::time::timeout(wait, manager.create_server(&proxy)).await;
        assert!(waiting.is_err(), "create did not wait for a parse slot");

        drop(every_slot);
        assert_eq!(validate(WEATHER_SPEC.into()).await, (true, None));
        manager
            .create_server(&proxy)
            .await
            .expect("the weather fixture is registered");
    }

    /// The host is resolved off the runtime worker, and without a parse slot: a slow name server
    /// must not hold up other parses.
    #[tokio::test]
    async fn validate_checks_the_base_url_without_a_parse_slot_and_names_the_spec_first() {
        let resolved_before = crate::url_validation::resolutions_on_this_thread();
        let validate = |spec: &str, base_url: &str| {
            let request = ValidateSpecRequest {
                openapi_spec: spec.into(),
                base_url: base_url.into(),
            };
            async move {
                let Json(answer) = validate_openapi_spec(Json(request))
                    .await
                    .expect("the validate route answers");
                assert!(!answer.valid);
                answer
                    .error
                    .expect("a refusal says why")
            }
        };

        // A name under `.invalid` never resolves, and is looked up because nothing refuses it by name.
        let error = validate(WEATHER_SPEC, "http://spec-host.invalid").await;
        assert!(error.starts_with("DNS resolution failed"), "{error}");
        assert_eq!(
            crate::url_validation::resolutions_on_this_thread(),
            resolved_before,
            "the host was resolved on the runtime worker"
        );
        assert!(
            validate(WEATHER_SPEC, "not a url")
                .await
                .starts_with("Invalid base URL: ")
        );
        assert!(
            validate("openapi: [not, a, spec", "not a url")
                .await
                .starts_with("Invalid YAML: ")
        );
    }

    const WEATHER_SPEC: &str = include_str!("../../tests/bdd_support/fixtures/weather-openapi.yaml");
    const BASE_URL: &str = "https://203.0.113.10";
    const PAST_THE_BUDGET: &str = "OpenAPI spec is too large or too complex";

    /// Small specs, valid OpenAPI documents, whose parsed form is past the parse budget.
    fn specs_past_the_budget() -> [String; 2] {
        let values = ["0"; 1_000].join(",");
        let copies = ["*v"; 1_100].join(",");
        let text = "x".repeat(64 * 1024);
        let texts = ["*t"; 256].join(",");
        [
            format!("{WEATHER_SPEC}x-values: &v [{values}]\nx-copies: [{copies}]\n"),
            format!("{WEATHER_SPEC}x-text: &t {text}\nx-copies: [{texts}]\n"),
        ]
    }

    fn proxy(spec: &str) -> McpProxy {
        McpProxy::new(
            "Spec budget".into(),
            String::new(),
            BASE_URL.into(),
            spec.into(),
            "/mcp".into(),
            format!("/spec-budget-{}", uuid::Uuid::new_v4()),
        )
    }

    async fn validate(spec: String) -> (bool, Option<String>) {
        let Json(answer) = validate_openapi_spec(Json(ValidateSpecRequest {
            openapi_spec: spec,
            base_url: BASE_URL.into(),
        }))
        .await
        .expect("the validate route answers");
        (answer.valid, answer.error)
    }

    #[tokio::test]
    async fn validate_accepts_the_weather_fixture() {
        assert_eq!(validate(WEATHER_SPEC.into()).await, (true, None));
    }

    #[tokio::test]
    async fn validate_refuses_a_spec_past_the_parse_budget() {
        for spec in specs_past_the_budget() {
            assert!(spec.len() < 128 * 1024, "the spec is small: {} bytes", spec.len());
            assert_eq!(validate(spec).await, (false, Some(PAST_THE_BUDGET.into())));
        }
    }

    #[tokio::test]
    async fn create_registers_the_weather_fixture() {
        let manager = McpServerManager::new();
        let proxy = proxy(WEATHER_SPEC);

        manager
            .create_server(&proxy)
            .await
            .expect("the weather fixture is registered");

        assert!(
            manager
                .get_server(&proxy.id)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn create_and_update_refuse_a_spec_past_the_parse_budget() {
        for spec in specs_past_the_budget() {
            let manager = McpServerManager::new();
            let refused = proxy(&spec);

            let error = manager
                .create_server(&refused)
                .await
                .expect_err("create refuses the spec");

            assert_eq!(error, format!("Failed to parse OpenAPI spec: {PAST_THE_BUDGET}"));
            assert!(
                manager
                    .get_server(&refused.id)
                    .await
                    .is_none()
            );

            let mut updated = proxy(WEATHER_SPEC);
            manager
                .create_server(&updated)
                .await
                .expect("the weather fixture is registered");
            updated.openapi_spec = spec;

            let error = manager
                .reload_server(&updated)
                .await
                .expect_err("update refuses the spec");

            assert_eq!(error, format!("Failed to parse OpenAPI spec: {PAST_THE_BUDGET}"));
            assert!(
                manager
                    .get_server(&updated.id)
                    .await
                    .is_some(),
                "the proxy keeps the server it had"
            );
        }
    }

    fn limits(
        bytes: usize,
        nodes: usize,
        text_bytes: usize,
    ) -> Limits {
        Limits { bytes, nodes, text_bytes }
    }

    fn is_past_the_budget(result: Result<serde_json::Value, SpecParseError>) -> bool {
        matches!(result, Err(SpecParseError::PastTheBudget))
    }

    #[test]
    fn a_spec_at_its_limits_parses_and_one_past_any_of_them_is_refused() {
        let spec = "{k: [v, 1]}";

        assert_eq!(parse_within(spec, limits(spec.len(), 5, 2)).unwrap(), json!({"k": ["v", 1]}));
        assert!(is_past_the_budget(parse_within(spec, limits(spec.len() - 1, 5, 2))));
        assert!(is_past_the_budget(parse_within(spec, limits(spec.len(), 4, 2))));
        assert!(is_past_the_budget(parse_within(spec, limits(spec.len(), 5, 1))));
    }

    #[test]
    fn the_budget_counts_the_parsed_form_not_the_text() {
        let nodes = "a: &x [1, 2]\nb: *x\n";
        let text = "a: &x abc\nb: *x\n";

        assert_eq!(parse_within(nodes, limits(nodes.len(), 9, 2)).unwrap(), json!({"a": [1, 2], "b": [1, 2]}));
        assert!(is_past_the_budget(parse_within(nodes, limits(nodes.len(), 8, 2))));
        assert_eq!(parse_within(text, limits(text.len(), 5, 8)).unwrap(), json!({"a": "abc", "b": "abc"}));
        assert!(is_past_the_budget(parse_within(text, limits(text.len(), 5, 7))));
    }

    /// A number's text is read again each time an alias repeats it, so it counts against the
    /// budget however the number is written.
    #[test]
    fn the_budget_counts_the_text_of_long_numbers() {
        let zeros = "0".repeat(64 * 1024);
        let escaped = "\\x30".repeat(64 * 1024);
        let joined = format!("{}\\\n  ", "0".repeat(200)).repeat(320);
        let copies = ["*n"; 200].join(",");
        for number in [
            format!("1.{zeros}"),
            format!("0x{zeros}1"),
            format!("!!float '1.{zeros}'"),
            format!("!!float \"1.{escaped}\""),
            format!("!!float \"1.{joined}\""),
        ] {
            let once = format!("number: &n {number}\n");
            assert!(parse_spec(&once).unwrap()["number"].is_number(), "{}", &once[..40]);
            assert!(is_past_the_budget(parse_spec(&format!("{once}copies: [{copies}]\n"))), "{}", &once[..40]);
        }
    }

    /// Long digits that are not repeated, such as a key or a signature in an example, are charged
    /// for each number beside them and still fit.
    #[test]
    fn a_spec_with_a_long_digit_string_and_many_numbers_parses() {
        let modulus = "7".repeat(1_234);
        let numbers = ["1"; 5_000].join(",");

        let parsed = parse_spec(&format!("example: '{modulus}'\nvalues: [{numbers}]\n")).unwrap();

        assert_eq!(parsed["example"], json!(modulus));
        assert_eq!(
            parsed["values"]
                .as_array()
                .map(Vec::len),
            Some(5_000)
        );
    }

    #[test]
    fn numbers_written_in_up_to_the_uncharged_length_cost_no_text() {
        let spec = |digits: usize| format!("[1{}]", "0".repeat(digits - 1));
        let (free, charged) = (spec(UNCHARGED_NUMBER_BYTES), spec(UNCHARGED_NUMBER_BYTES + 1));

        assert!(parse_within(&free, limits(free.len(), 2, 0)).is_ok());
        assert!(is_past_the_budget(parse_within(&charged, limits(charged.len(), 2, UNCHARGED_NUMBER_BYTES))));
        assert!(parse_within(&charged, limits(charged.len(), 2, UNCHARGED_NUMBER_BYTES + 1)).is_ok());
    }

    #[test]
    fn the_longest_number_run_is_never_shorter_than_a_number() {
        for (spec, longest) in [
            ("", 0),
            ("title: Weather", 2),
            ("n: -1.5e+10, m: 7", 8),
            ("n: 0x1F", 4),
            (r#"n: "\x31\u0032""#, 10),
            ("n: \"12\\\n   34\"", 5),
            ("n: \"12\n   34\"", 2),
        ] {
            assert_eq!(longest_number_run(spec), longest, "{spec:?}");
        }
    }

    #[test]
    fn a_spec_over_the_size_cap_is_refused() {
        let at_the_cap = format!("a: 1\n#{}", "x".repeat(MAX_SPEC_BYTES - 6));

        assert_eq!(at_the_cap.len(), MAX_SPEC_BYTES);
        assert_eq!(parse_spec(&at_the_cap).unwrap(), json!({"a": 1}));
        assert!(is_past_the_budget(parse_spec(&format!("{at_the_cap}x"))));
    }

    #[test]
    fn the_weather_fixture_uses_under_a_hundredth_of_the_budget() {
        let hundredth = limits(MAX_SPEC_BYTES, MAX_SPEC_NODES / 100, MAX_SPEC_TEXT_BYTES / 100);

        assert_eq!(
            parse_within(WEATHER_SPEC, hundredth).unwrap(),
            serde_yaml::from_str::<serde_json::Value>(WEATHER_SPEC).unwrap()
        );
    }

    #[test]
    fn a_spec_inside_the_budget_parses_as_serde_yaml_parses_it() {
        for spec in [
            WEATHER_SPEC,
            r#"{"openapi": "3.0.0", "info": {"title": "T", "version": "1"}, "paths": {}}"#,
            "responses:\n  200: {description: OK}\n  default: {description: Error}\n",
            "values: [true, false, null, ~, 0, -1, 1.5, .inf, -.inf, .nan, 0x1F, 0o17, 1e3, '7', \"x\\ty\"]\n",
            "limits: [18446744073709551615, -9223372036854775808, 18446744073709551616, -9223372036854775809]\n",
            "a: 1\nb: 2\na: 3\n",
            "schema: &shared {type: string}\nalso: *shared\n",
            "",
            "plain text\n",
            "openapi: [not, a, spec",
            "a: 1\n---\nb: 2\n",
            "? [a, b]\n: c\n",
            "a: !tagged value\n",
        ] {
            let ours = parse_spec(spec).map_err(|error| error.to_string());
            let theirs = serde_yaml::from_str::<serde_json::Value>(spec).map_err(|error| error.to_string());

            assert_eq!(ours, theirs, "{spec:?}");
        }
    }
}
