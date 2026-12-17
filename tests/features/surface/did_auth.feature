Feature: DID Auth sign-in
  A caller proves it holds the key of its DID by signing the challenge the surface gave it, and
  presents the session it gets back. A challenge is bound to the DID it was issued for, a
  stranger cannot spend or spoil it, and an answered challenge cannot be used again.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "DID Auth" source authentication
    And a caller that holds the did:key identity "alice"
    And the operator has created the surface for route "/example"

  Scenario: A caller that answered its challenge is let in with its session
    Given the caller has asked the surface for a DID Auth challenge
    And the caller has answered the challenge with its key
    When the caller sends a request to the surface with its DID Auth session
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: An answer signed without the caller's key is refused
    Given the caller has asked the surface for a DID Auth challenge
    When someone without the caller's key answers the challenge in the caller's name
    Then the response status is 401

  Scenario: A refused forged answer does not use up the caller's challenge
    Given the caller has asked the surface for a DID Auth challenge
    And someone without the caller's key has answered the challenge in the caller's name
    When the caller answers the challenge with its key
    Then the response status is 200

  Scenario: Other challenges requested for the same DID do not spoil the first
    Given the caller has asked the surface for a DID Auth challenge
    And someone else has asked the surface for 20 more DID Auth challenges for the caller's DID
    When the caller answers the challenge with its key
    Then the response status is 200

  Scenario: An answered challenge cannot be answered again
    Given the caller has asked the surface for a DID Auth challenge
    And the caller has answered the challenge with its key
    When the caller answers the same challenge again
    Then the response status is 401

  Scenario: An answer that names no challenge is refused
    When the caller answers with a response that names no challenge
    Then the response status is 401
