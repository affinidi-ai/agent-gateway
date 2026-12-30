Feature: DID Auth requests are limited per client address
  When gateway.json limits DID Auth, one client address that asks for too many challenges, or sends
  too many answers, is told to wait, and another client address is still served.

  Background:
    Given the gateway allows 2 DID Auth requests a minute from each client address
    And an A2A surface targeting managed agent "bravo"
    And the surface requires "DID Auth" source authentication
    And a caller that holds the did:key identity "alice"
    And the operator has created the surface for route "/example"

  Scenario: A client address that asks for too many challenges is told to wait
    Given the caller has asked the surface for a DID Auth challenge
    And the caller has asked the surface for a DID Auth challenge
    When the caller asks the surface for another DID Auth challenge
    Then the response status is 429
    And the response asks the caller to retry after a wait

  Scenario: A client address that sends too many answers is told to wait
    Given the caller has asked the surface for a DID Auth challenge
    And someone without the caller's key has answered the challenge in the caller's name
    And someone without the caller's key has answered the challenge in the caller's name
    When someone without the caller's key answers the challenge in the caller's name
    Then the response status is 429
    And the response asks the caller to retry after a wait

  Scenario: Another client address is still served while one is told to wait
    Given the caller has asked the surface for a DID Auth challenge
    And the caller has asked the surface for a DID Auth challenge
    When the caller asks the surface for a DID Auth challenge from client address "203.0.113.9"
    Then the response status is 200
