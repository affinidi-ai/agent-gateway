@in-process-mediator
Feature: Requiring the ML-DSA-87 signature of a DIDComm peer
  A Remote gateway whose Connection Point publishes an ML-DSA-87 key signs its
  DIDComm messages with it. A message from it without that signature is logged,
  and with did.require_didcomm_signature it is dropped, in requests and in
  replies.

  The messages without that signature come from a peer that kept the other
  gateway's Connection Point DID and sends in the classical envelope, signed
  with its Ed25519 key only. The gateways do not refuse classical envelopes.

  Scenario: Gateways that require signatures exchange signed messages
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 signs with ML-DSA-87
    And gateway 2 signs with ML-DSA-87
    And gateway 1 requires DIDComm signatures
    And gateway 2 requires DIDComm signatures
    When gateway 2 pings gateway 1
    Then the ping from gateway 2 to gateway 1 succeeds

  Scenario: A gateway that requires signatures drops a request without the ML-DSA-87 signature
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 signs with ML-DSA-87
    And gateway 2 signs with ML-DSA-87
    And gateway 1 requires DIDComm signatures
    And gateway 2 has pinged gateway 1
    When gateway 2 pings gateway 1 without its ML-DSA-87 signature
    Then the ping from gateway 2 to gateway 1 times out

  Scenario: A gateway that requires signatures drops a reply without the ML-DSA-87 signature
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 signs with ML-DSA-87
    And gateway 2 signs with ML-DSA-87
    And gateway 1 requires DIDComm signatures
    And gateway 1 has pinged gateway 2
    And gateway 2 replies to gateway 1 without its ML-DSA-87 signature
    When gateway 1 pings gateway 2 once
    Then the ping from gateway 1 to gateway 2 times out

  Scenario: A gateway that does not require signatures accepts a request without the ML-DSA-87 signature
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 signs with ML-DSA-87
    And gateway 2 signs with ML-DSA-87
    And gateway 2 has pinged gateway 1
    When gateway 2 pings gateway 1 without its ML-DSA-87 signature
    Then the ping from gateway 2 to gateway 1 succeeds

  Scenario: A gateway that requires signatures accepts a peer that publishes no ML-DSA-87 key
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 signs with ML-DSA-87
    And gateway 1 requires DIDComm signatures
    When gateway 2 pings gateway 1
    Then the ping from gateway 2 to gateway 1 succeeds
