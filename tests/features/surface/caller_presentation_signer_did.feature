Feature: Caller presentation signer DID
  A presentation signed with a did:peer counts only when that DID lists no more keys and services
  than the gateway's DID cache resolves. Otherwise it is rejected like a bad signature, so the
  request carries no caller identity.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the surface has a request policy that requires a verified caller identity

  Scenario: A caller whose did:peer lists as many keys as the gateway resolves is accepted
    When a caller whose did:peer lists 11 keys sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A caller whose did:peer lists more keys than the gateway resolves gives no caller identity
    When a caller whose did:peer lists 12 keys sends a request with a presentation of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called
