Feature: Credentials an identity binding presentation passes on
  The gateway passes on the credentials of a caller's identity binding presentation in the
  identity presentation it signs for the answer, after its own credential. A presentation may carry
  at most 16 credentials and take at most 256 KiB, so a binding presentation of more than 15
  credentials, or whose credentials take more than 224 KiB, is not passed on and gives no binding.
  The gateway signs that presentation in eddsa-rdfc-2022, so credentials that would take more work
  to canonicalise there than a verifier allows are not passed on either, whatever suite signed them.

  Background:
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the caller's DID document lists its key for assertions and authentication

  Scenario: The credentials of a binding presentation of 15 are passed on in the answer
    When the caller sends a request with an identity binding presentation of 15 credentials it issued itself
    Then the response status is 200
    And the identity presentation in the response carries 16 credentials

  Scenario: The credentials of a binding presentation of 16 are not passed on
    When the caller sends a request with an identity binding presentation of 16 credentials it issued itself
    Then the response status is 200
    And the identity presentation in the response carries 1 credential

  Scenario: A binding presentation of 16 credentials that names another gateway is refused as misaddressed
    When the caller sends a request with an identity binding presentation of 16 credentials it issued itself that names another gateway
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: A binding presentation of 16 credentials whose proofs name different receivers is refused as misaddressed
    When the caller sends a request with an identity binding presentation of 16 credentials it issued itself with a second proof that names another gateway
    Then the response status is 422
    And managed agent "bravo" was not called

  Scenario: The credential of a binding presentation of just over 200 KiB is passed on in the answer
    When the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself larger than 200 KiB
    Then the response status is 200
    And the identity presentation in the response carries 2 credentials

  Scenario: The credential of a binding presentation of over 224 KiB is not passed on
    When the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself larger than 225 KiB
    Then the response status is 200
    And the identity presentation in the response carries 1 credential

  Scenario: The credential of a binding presentation that would take too much work to canonicalise in the answer is not passed on
    When the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself carrying 4 blank nodes that cannot be told apart
    Then the response status is 200
    And the gateway answered the presentation within 2 seconds
    And the identity presentation in the response carries 1 credential

  Scenario: The credential of a binding presentation that names a JSON-LD context the gateway does not carry is not passed on
    When the caller sends a request with an identity binding presentation signed in eddsa-jcs-2022 of a credential it issued itself that names the context "https://issuer.example/contexts/employee/v1"
    Then the response status is 200
    And the identity presentation in the response carries 1 credential

  Scenario: A verified binding presentation whose credential is not passed on is accepted once
    Given the gateway has accepted a request with an identity binding presentation of a credential the caller issued itself that names the context "https://issuer.example/contexts/employee/v1"
    When the caller sends that identity binding presentation again
    Then the response status is 422
    And managed agent "bravo" received exactly 1 request
