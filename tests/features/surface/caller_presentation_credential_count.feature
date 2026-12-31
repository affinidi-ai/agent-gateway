Feature: Caller presentation size and credential count
  A caller's presentation may take at most 256 KiB written as JSON and carry at most 16
  credentials, each with at most 4 proofs and 8 status entries. A presentation that is larger or
  carries more is refused before any credential in it is verified, like a bad signature, so the
  request carries no caller identity. So is one whose signature, or a key in
  its proof, is longer than any accepted format's. An extension a request lists more than once
  is read once.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the surface has a request policy that requires a verified caller identity
    And the caller's DID document lists its key for assertions and authentication

  Scenario: A presentation of 16 credentials gives a verified caller identity
    When the caller sends a request with a presentation of 16 credentials it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A presentation of 17 credentials gives no caller identity
    When the caller sends a request with a presentation of 17 credentials it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation whose extension a request lists many times is verified once
    When the caller sends a request listing the identity credential extension 5000 times, with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received the forwarded request
    And the gateway answered the presentation within 2 seconds

  Scenario: A presentation larger than 256 KiB gives no caller identity
    When the caller sends a request with a presentation larger than 256 KiB, of a credential it issued itself
    Then the response status is 403
    And managed agent "bravo" was not called

  Scenario: A presentation larger than 256 KiB whose proofs name many receivers is refused at once
    When the caller sends a request with a presentation whose first proof names 60000 receivers and that carries 15000 later proofs
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

  Scenario Outline: A presentation whose signature is too long to decode is refused at once
    When the caller sends a request with a presentation whose <document> has a signature of 200000 characters
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

    Examples:
      | document     |
      | presentation |
      | credential   |

  Scenario Outline: A presentation with a key too long to decode in a proof is refused at once
    When the caller sends a request with a presentation whose <document> has a key of 200000 characters embedded in its proof
    Then the response status is 403
    And managed agent "bravo" was not called
    And the gateway answered the presentation within 2 seconds

    Examples:
      | document     |
      | presentation |
      | credential   |
