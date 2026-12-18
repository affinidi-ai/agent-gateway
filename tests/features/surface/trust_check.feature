Feature: Trust Check on the Access Point request edge
  A Trust Check is a per-leg TRQP query the gateway runs before forwarding a
  request. Caller-leg checks probe the authenticated caller; target-leg checks
  probe the target agent (using its agent card). The stage itself never denies —
  it exposes an ordered result list per leg at
  `input.trust_check_results.{caller|target}` and lets surface OPA decide.

  Each result carries `{ ok, error: { code, message } | null }`. Error codes
  include NOT_RECOGNIZED, NOT_AUTHORIZED, TRUST_REGISTRY_UNREACHABLE,
  QUERY_FAILED, QUERY_TIMEOUT, TRUST_REGISTRY_PROBLEM_REPORT,
  TRUST_REGISTRY_PARSE_ERROR, TEMPLATE_RESOLUTION_FAILED,
  AGENT_CARD_UNAVAILABLE, TARGET_AGENT_IDENTITY_UNAVAILABLE,
  IDENTITY_VP_VERIFICATION_FAILED, and AUTHORITY_NOT_FOUND.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the caller has DID "did:web:example.com:agent"

  Scenario: Target-leg Trust Check is denied when the target agent card cannot be fetched
    Given the surface has a transit point "tr1" to external agent "charlie"
    And external agent "charlie" is unreachable
    And transit point "tr1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And the surface has a policy that denies a target Trust Check reporting error code "AGENT_CARD_UNAVAILABLE"
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1"
    Then the response status is 403
    And the target Trust Check reported error code "AGENT_CARD_UNAVAILABLE"
    And external agent "charlie" was not called

  Scenario: Target-leg Trust Check is denied when the target agent card carries no agent-identity-credential
    Given the surface has a transit point "tr1" to external agent "charlie"
    And external agent "charlie" publishes an agent card without an agent-identity-credential
    And transit point "tr1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And the surface has a policy that denies a target Trust Check reporting error code "TARGET_AGENT_IDENTITY_UNAVAILABLE"
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1"
    Then the response status is 403
    And the target Trust Check reported error code "TARGET_AGENT_IDENTITY_UNAVAILABLE"
    And external agent "charlie" received only the target Trust Check agent-card fetch

  Scenario: Target-leg Trust Check is denied when the target agent-identity-credential cannot be verified
    Given the surface has a transit point "tr1" to external agent "charlie"
    And external agent "charlie" publishes an agent card with an unverifiable agent-identity-credential
    And transit point "tr1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And the surface has a policy that denies a target Trust Check reporting error code "IDENTITY_VP_VERIFICATION_FAILED"
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1"
    Then the response status is 403
    And the target Trust Check reported error code "IDENTITY_VP_VERIFICATION_FAILED"
    And external agent "charlie" received only the target Trust Check agent-card fetch

  Scenario: Only the routed Transit Point's checks run
    Given the surface has a transit point "tp1" to external agent "charlie"
    And transit point "tp1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And transit point "tp1" has a policy that denies unless every target Trust Check succeeded
    And the surface has a transit point "tp2" to external agent "delta"
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tp2"
    Then the response status is 200
    And external agent "delta" received a forwarded request
    And external agent "delta" received no Trust Check agent-card fetch
    And no Trust Check audit event is recorded

  Scenario: A Transit Point's own checks still decide its traffic
    Given the surface has a transit point "tp1" to external agent "charlie"
    And transit point "tp1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And transit point "tp1" has a policy that denies unless every target Trust Check succeeded
    And the surface has a transit point "tp2" to external agent "delta"
    And external agent "charlie" is unreachable
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tp1"
    Then the response status is 403
    And the target Trust Check reported error code "AGENT_CARD_UNAVAILABLE"
    And external agent "charlie" was not called
    And external agent "delta" was not called

  # ── Template resolution error ──────────────────────────────────────

  Scenario: Trust Check surfaces TEMPLATE_RESOLUTION_FAILED when an entity template cannot be resolved from the request
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "{{ input.nonexistent.field }}"
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 403
    And managed agent "bravo" was not called
    And the caller Trust Check for trust registry "alpha-registry" of type "recognition" reported result "error"
    And the caller Trust Check reported error code "TEMPLATE_RESOLUTION_FAILED"

  # ── Several authorities ────────────────────────────────────────────

  Scenario: A caller Trust Check that lists several authorities asks about each one
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the caller-leg Trust Check lists authorities "did:web:authority-a, did:web:authority-b"
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 403
    And managed agent "bravo" was not called
    And the caller Trust Check reported error code "TRUST_REGISTRY_UNREACHABLE" for authority "did:web:authority-a"
    And the caller Trust Check reported error code "TRUST_REGISTRY_UNREACHABLE" for authority "did:web:authority-b"

  Scenario: A Transit Point Trust Check that lists several authorities fails each one when the target agent card cannot be fetched
    Given the surface has a transit point "tp1" to external agent "charlie"
    And transit point "tp1" has a target-leg Trust Check for trust registry "alpha-registry" of type "recognition"
    And the target-leg Trust Check of transit point "tp1" lists authorities "did:web:authority-a, did:web:authority-b"
    And transit point "tp1" has a policy that denies unless every target Trust Check succeeded
    And external agent "charlie" is unreachable
    And the VP Audit Log keeps every audit event
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tp1"
    Then the response status is 403
    And the target Trust Check reported error code "AGENT_CARD_UNAVAILABLE" 2 times
    And external agent "charlie" was not called

  # ── Deleted Authority ──────────────────────────────────────────────

  Scenario: A Trust Check whose Authority no longer exists fails without asking its trust registry
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "{{ input.agent.did }}"
    And the caller-leg Trust Check takes its authority from an Authority that no longer exists
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 403
    And managed agent "bravo" was not called
    And the caller Trust Check reported error code "AUTHORITY_NOT_FOUND"

  Scenario: A Trust Check that lists several authorities fails the one whose Authority no longer exists and still asks about the others
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the caller-leg Trust Check lists authorities "did:web:authority-a, did:web:authority-b"
    And the caller-leg Trust Check takes listed authority "did:web:authority-a" from an Authority that no longer exists
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 403
    And the caller Trust Check reported error code "AUTHORITY_NOT_FOUND" for authority "did:web:authority-a"
    And the caller Trust Check reported error code "TRUST_REGISTRY_UNREACHABLE" for authority "did:web:authority-b"

  # ── Trust registry not reached ─────────────────────────────────────

  Scenario: A caller refused because its trust registry did not answer is told so
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And trust registry "alpha-registry" is stored but cannot be reached
    When the caller sends a request to the surface
    Then the response status is 403
    And the response body contains "trust registry could not be reached (TRUST_REGISTRY_UNREACHABLE)"
    And managed agent "bravo" was not called

  Scenario: A policy with its own deny reason does not tell the caller about the trust registry
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the surface has a policy that denies unless every caller Trust Check succeeded, with deny reason "caller is not trusted"
    And trust registry "alpha-registry" is stored but cannot be reached
    When the caller sends a request to the surface
    Then the response status is 403
    And the response body is error "request_policy_denied"
    And the response body does not contain "trust registry could not be reached"
    And managed agent "bravo" was not called

  Scenario: A policy can let a request through when its trust registry did not answer
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the surface has a policy that lets a request through when a caller Trust Check got no answer from its trust registry
    And the VP Audit Log keeps every audit event
    And trust registry "alpha-registry" is stored but cannot be reached
    When the caller sends a request to the surface
    Then the response status is 200
    And managed agent "bravo" received a forwarded request
    And the caller Trust Check reported error code "TRUST_REGISTRY_UNREACHABLE"
