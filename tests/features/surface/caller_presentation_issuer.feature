Feature: Caller presentation issuer in policy input
  A policy reads the issuer of the caller's verified identity presentation in
  input.agent.identity_issuer_did. It is set only beside the DID that presentation proved,
  so a request whose body asserts another DID carries no issuer, and a policy that admits by
  issuer refuses it.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the caller's DID document lists its key for assertions and authentication
    And the surface has a request policy that allows all requests
    And the Access Point has a policy that admits only credentials the caller issued itself

  Scenario: An Access Point policy admits a caller by the issuer of its presentation
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: An Access Point policy does not see a presentation's issuer beside a DID the request asserts
    When the caller sends a request with a presentation of a credential it issued itself, asserting DID "did:example:asserted-by-the-body"
    Then the response status is 403
    And managed agent "bravo" was not called
