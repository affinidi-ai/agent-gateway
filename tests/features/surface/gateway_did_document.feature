Feature: Gateway DID document
  The gateway signs the credentials and presentations it issues with its signing
  key, so its published DID document lists that key under assertionMethod and
  authentication for verifiers to accept them.

  Scenario: The gateway DID document authorizes the gateway signing key for assertions and authentication
    When the caller fetches the gateway DID document
    Then the response status is 200
    And the DID document lists the gateway signing key under assertionMethod and authentication

  Scenario: A new gateway publishes its DID log with the signing key under assertionMethod and authentication
    When the caller fetches the gateway DID log
    Then the response status is 200
    And the gateway DID log has 1 version
    And the latest version of the gateway DID log lists the gateway signing key under assertionMethod and authentication

  Scenario: A gateway adds the signing key to its published DID document under the same DID
    Given the gateway published its DID document without its signing key under assertionMethod
    When the caller fetches the gateway DID log
    Then the response status is 200
    And the gateway DID log has 2 versions
    And every version of the gateway DID log describes the same did:webvh DID
    And the first version of the gateway DID log does not list the gateway signing key under assertionMethod
    And the latest version of the gateway DID log lists the gateway signing key under assertionMethod and authentication
    And the gateway DID log verifies as a did:webvh log

  Scenario: A repaired gateway DID log is signed by the update keys it commits to
    Given the gateway published its DID document without its signing key under assertionMethod
    When the caller fetches the gateway DID log
    Then the response status is 200
    And the gateway DID log has 2 versions
    And every version of the gateway DID log commits to its next update key
    And each version of the gateway DID log after the first is signed by the update key the version before committed to
    And no version of the gateway DID log is signed by a key the gateway DID publishes

  Scenario: The gateway resolves its repaired DID to the document that lists the signing key
    Given the gateway published its DID document without its signing key under assertionMethod
    When the caller resolves the gateway DID through the gateway resolver
    Then the response status is 200
    And the DID document lists the gateway signing key under assertionMethod and authentication
