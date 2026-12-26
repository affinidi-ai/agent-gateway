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
/// first value past the budget. It runs on the calling thread: call it through
/// [`on_a_parse_slot`].
pub(super) fn parse_spec(spec: &str) -> Result<Value, SpecParseError> {
    parse_within(spec, Limits::SPEC)
}

/// The most spec parses that run at once, across the process. The budget bounds each parse on
/// its own (on the order of 100 MB at the most); this bounds them together, so many requests
/// at once cannot add up past what the host has.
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
        exceeded: Cell::new(false),
    };
    let parsed = ValueSeed(&budget).deserialize(serde_yaml::Deserializer::from_str(spec));
    if budget.exceeded.get() {
        return Err(SpecParseError::PastTheBudget);
    }
    parsed.map_err(SpecParseError::Invalid)
}

/// What is left of the budget while one spec is parsed. Every value and every mapping key costs
/// one node, and every string and key also costs its length in text bytes.
struct Budget {
    nodes: Cell<usize>,
    text_bytes: Cell<usize>,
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
        self.0.charge(0)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_i128<E: de::Error>(
        self,
        value: i128,
    ) -> Result<Value, E> {
        self.0.charge(0)?;
        Number::deserialize(de::value::I128Deserializer::new(value)).map(Value::Number)
    }

    fn visit_u64<E: de::Error>(
        self,
        value: u64,
    ) -> Result<Value, E> {
        self.0.charge(0)?;
        Ok(Value::Number(value.into()))
    }

    fn visit_u128<E: de::Error>(
        self,
        value: u128,
    ) -> Result<Value, E> {
        self.0.charge(0)?;
        Number::deserialize(de::value::U128Deserializer::new(value)).map(Value::Number)
    }

    fn visit_f64<E: de::Error>(
        self,
        value: f64,
    ) -> Result<Value, E> {
        self.0.charge(0)?;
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
        Limits, MAX_SPEC_BYTES, MAX_SPEC_NODES, MAX_SPEC_TEXT_BYTES, SpecParseError, on_a_slot, parse_spec,
        parse_within,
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
            assert_eq!(validate(spec).await, (false, Some(format!("Invalid YAML: {PAST_THE_BUDGET}"))));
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
