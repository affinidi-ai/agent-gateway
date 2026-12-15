Feature: Caller presentation receiver
  A caller's presentation names the gateway it is meant for in its proof's domain: an origin
  the Access Point is published under. A presentation that names another receiver, names none,
  or names a label the gateway reserves for its own answers is refused, and the Target is never
  called, so a copy of a presentation cannot be used at another gateway. The receiver is checked
  before the presentation's signatures, so one addressed elsewhere is refused without being
  verified. A presentation is accepted once: sent again, it is refused before the Target is
  called. A presentation in a proof format the gateway cannot record as used is refused the same
  way.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the caller's DID document lists its key for assertions

  Scenario: A presentation that names the Access Point origin is accepted
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A presentation that names another gateway is refused
    When the caller sends a request with a presentation that names another gateway
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: A presentation that names another gateway is refused as misaddressed before its signature is checked
    When the caller sends a request with a presentation that names another gateway and whose signature does not verify
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: A presentation that names no receiver is refused
    When the caller sends a request with a presentation that names no receiver
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: A presentation that names a reserved label is refused
    When the caller sends a request with a presentation that names a label the gateway reserves for its answers
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: A presentation in a proof format the gateway does not accept is refused
    When the caller sends a request with a presentation in a proof format the gateway does not accept
    Then the response status is 422
    And managed agent "bravo" was not called
    And the gateway counts 1 presentation refused at the Access Point for reason "suite"

  Scenario: A presentation sent a second time is refused
    Given the gateway has accepted a presentation from the caller of a credential it issued itself
    When the caller sends that presentation again
    Then the response status is 422
    And managed agent "bravo" received exactly 1 request

  Scenario: A request the gateway sends again carries a new presentation addressed to the Target
    Given the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the surface retries a Target answer of 503 once
    And managed agent "bravo" is unavailable for its first request
    When the caller sends a request to the surface with a valid API key and a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received exactly 2 requests
    And every presentation managed agent "bravo" received is addressed to it
    And the presentations managed agent "bravo" received are different

  Scenario: A presentation the gateway could not deliver is not refused as a replay when sent again
    Given managed agent "bravo" is unreachable
    And the caller has sent a presentation of a credential it issued itself
    When the caller sends that presentation again
    Then the response status is 502
