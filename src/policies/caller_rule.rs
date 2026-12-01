//! The gateway caller rule: `caller_deny`, a set of deny reasons a gateway policy may
//! define. It is evaluated once the caller's identity is resolved, beside the gateway's
//! `allow`, and refuses the request when it holds any reason.

/// What a gateway policy's caller rule decided for one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerRuleOutcome {
    /// The policy defines no `caller_deny`.
    NotDefined,
    /// `caller_deny` is defined and holds no reason.
    Allow,
    /// `caller_deny` holds reasons (sorted, joined with `", "`), or is not a set of
    /// strings.
    Deny(String),
}

/// The Regorus error for a rule path no loaded module defines.
const UNDEFINED_RULE_MARKER: &str = "not a valid rule path";

const NOT_A_SET_OF_STRINGS: &str = "Gateway caller rule `caller_deny` must be a set of strings";

/// Evaluate `data.<package>.caller_deny` on `engine`, whose input is already set.
pub fn evaluate(
    engine: &mut regorus::Engine,
    package: &str,
) -> Result<CallerRuleOutcome, String> {
    let value = match engine.eval_rule(format!("data.{package}.caller_deny")) {
        Ok(value) => value,
        Err(e)
            if e.to_string()
                .contains(UNDEFINED_RULE_MARKER) =>
        {
            return Ok(CallerRuleOutcome::NotDefined);
        }
        Err(e) => return Err(format!("Failed to evaluate the gateway caller rule: {e}")),
    };
    if value == regorus::Value::Undefined {
        return Ok(CallerRuleOutcome::Allow);
    }
    let Ok(reasons) = value.as_set() else {
        return Ok(CallerRuleOutcome::Deny(NOT_A_SET_OF_STRINGS.to_string()));
    };
    let mut joined = Vec::with_capacity(reasons.len());
    for reason in reasons {
        match reason.as_string() {
            Ok(reason) => joined.push(reason.to_string()),
            Err(_) => return Ok(CallerRuleOutcome::Deny(NOT_A_SET_OF_STRINGS.to_string())),
        }
    }
    if joined.is_empty() {
        return Ok(CallerRuleOutcome::Allow);
    }
    joined.sort();
    Ok(CallerRuleOutcome::Deny(joined.join(", ")))
}

/// Whether a compiled policy defines `caller_deny`, decided once when it is compiled so a
/// policy without one is never evaluated for it. A policy whose rule fails to evaluate
/// without input counts as defining it, so each request still decides, failing closed.
pub fn defines(
    engine: &regorus::Engine,
    package: &str,
) -> bool {
    let mut engine = engine.clone();
    !matches!(evaluate(&mut engine, package), Ok(CallerRuleOutcome::NotDefined))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(
        rego: &str,
        input: serde_json::Value,
    ) -> Result<CallerRuleOutcome, String> {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("caller_rule_test".to_string(), rego.to_string())
            .expect("the test policy compiles");
        engine
            .set_input_json(&input.to_string())
            .expect("the test input is set");
        evaluate(&mut engine, crate::policies::GATEWAY_POLICY_PACKAGE)
    }

    const UNVERIFIED_ONLY: &str = r#"package gateway.policy

default allow := true

caller_deny contains "caller identity not proven" if {
    not input.extension_identity.verified
}
"#;

    #[test]
    fn a_policy_without_a_caller_rule_does_not_use_it() {
        let result = outcome("package gateway.policy\n\ndefault allow := true\n", serde_json::json!({}));

        assert_eq!(result, Ok(CallerRuleOutcome::NotDefined));
    }

    fn compiled(rego: &str) -> regorus::Engine {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("caller_rule_test".to_string(), rego.to_string())
            .expect("the test policy compiles");
        engine
    }

    #[test]
    fn only_a_policy_with_a_caller_rule_defines_it() {
        let package = crate::policies::GATEWAY_POLICY_PACKAGE;

        assert!(!defines(&compiled("package gateway.policy\n\ndefault allow := true\n"), package));
        assert!(defines(&compiled(UNVERIFIED_ONLY), package));
    }

    #[test]
    fn a_caller_rule_that_fails_without_input_still_defines_it() {
        let rego = "package gateway.policy\n\ndefault allow := true\n\ncaller_deny contains msg if {\n    msg := concat(\", \", 7)\n}\n";

        assert!(defines(&compiled(rego), crate::policies::GATEWAY_POLICY_PACKAGE));
    }

    #[test]
    fn a_caller_rule_with_no_reason_allows() {
        let result = outcome(UNVERIFIED_ONLY, serde_json::json!({ "extension_identity": { "verified": true } }));

        assert_eq!(result, Ok(CallerRuleOutcome::Allow));
    }

    #[test]
    fn a_caller_rule_with_a_reason_denies_with_it() {
        let result = outcome(UNVERIFIED_ONLY, serde_json::json!({}));

        assert_eq!(result, Ok(CallerRuleOutcome::Deny("caller identity not proven".to_string())));
    }

    #[test]
    fn several_reasons_are_sorted_and_joined() {
        let rego = r#"package gateway.policy

default allow := true

caller_deny contains "zulu" if { true }
caller_deny contains "alpha" if { true }
"#;

        let result = outcome(rego, serde_json::json!({}));

        assert_eq!(result, Ok(CallerRuleOutcome::Deny("alpha, zulu".to_string())));
    }

    #[test]
    fn a_caller_rule_that_is_not_a_set_of_strings_denies() {
        let not_a_set = "package gateway.policy\n\ndefault allow := true\n\ncaller_deny := true\n";
        let not_strings = "package gateway.policy\n\ndefault allow := true\n\ncaller_deny contains 7 if { true }\n";

        for rego in [not_a_set, not_strings] {
            let result = outcome(rego, serde_json::json!({}));

            assert_eq!(
                result,
                Ok(CallerRuleOutcome::Deny("Gateway caller rule `caller_deny` must be a set of strings".to_string())),
                "{rego}"
            );
        }
    }

    #[test]
    fn a_caller_rule_that_fails_to_evaluate_is_an_error() {
        let rego = r#"package gateway.policy

default allow := true

caller_deny contains msg if {
    msg := concat(", ", input.not_an_array)
}
"#;

        let result = outcome(rego, serde_json::json!({ "not_an_array": 7 }));

        assert!(result.is_err(), "expected an evaluation error, got {result:?}");
    }
}
