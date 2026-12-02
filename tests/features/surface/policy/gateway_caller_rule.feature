Feature: Gateway caller rule
  A gateway policy may define a caller rule, `caller_deny`, that judges the caller once its
  identity presentation has been checked and before any surface policy runs. A reason in the
  rule refuses the request, and no surface policy can admit it again.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the caller's DID document lists its key for assertions and authentication

  Scenario: A gateway caller rule refuses a caller without a verified identity, whatever the surface policy says
    Given the surface has a request policy that allows all requests
    And the gateway has a caller rule that refuses a caller without a verified identity
    When the caller sends a request to the surface
    Then the response status is 403
    And the response body is error "request_denied_gateway_policy"
    And managed agent "bravo" was not called

  Scenario: A gateway caller rule's refusal is recorded with stage caller
    Given the gateway has a caller rule that refuses a caller without a verified identity
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 403
    And the VP Audit Log records a gateway policy denial by the caller rule

  Scenario: Testing a gateway policy shows its caller rule's decision
    Given the operator has created gateway policy definition "BDD tested caller rule" whose caller rule refuses a caller without a verified identity
    When the operator tests the policy definition on a caller without a verified identity
    Then the admin API response status is 200
    And the test result shows the caller rule refusing with reason "caller identity not proven"

  Scenario: A gateway caller rule admits a caller whose presentation verified
    Given the gateway has a caller rule that refuses a caller without a verified identity
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A gateway caller rule admits a caller whose credential issuer it trusts
    Given the gateway has a caller rule that admits only credentials the caller issued itself
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A gateway caller rule refuses a caller whose credential issuer it does not trust
    Given the gateway has a caller rule that admits only credentials from issuer "did:example:trusted"
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A gateway caller rule does not see a credential issuer beside a DID the request asserts
    Given the surface has a request policy that allows all requests
    And the gateway has a caller rule that admits only credentials the caller issued itself
    When the caller sends a request with a presentation of a credential it issued itself, asserting DID "did:example:asserted-by-the-body"
    Then the response status is 403
    And the response body is error "request_denied_gateway_policy"
    And managed agent "bravo" was not called

  Scenario: A gateway caller rule that fails to evaluate refuses the caller
    Given the gateway has a caller rule that fails to evaluate
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 403
    And the response body is error "request_denied_gateway_policy"
    And managed agent "bravo" was not called

  Scenario: A monitor-only appliance-wide caller rule does not refuse the caller
    Given an appliance-wide gateway policy "BDD monitor-only caller rule" has a monitor-only caller rule that refuses a caller without a verified identity
    And the VP Audit Log keeps every audit event
    When the caller sends a request to the surface
    Then the response status is 200
    And managed agent "bravo" received the forwarded request
    And the VP Audit Log records a gateway policy allow by the caller rule

  Scenario: A discovery read is not judged by the gateway caller rule
    Given the gateway has a caller rule that refuses a caller without a verified identity
    When the caller sends a GET request to the surface route path "/agent-card.json"
    Then the response status is 200
    And managed agent "bravo" received the agent card request at path "/agent-card.json"
