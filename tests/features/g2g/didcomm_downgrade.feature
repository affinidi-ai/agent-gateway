@in-process-mediator
Feature: DIDComm downgrade detection
  A Connection Point that publishes ML-KEM keys records, for each Remote gateway
  it admits, whether that peer last sent it a post-quantum or a classical DIDComm
  envelope, in requests and in replies. A classical envelope after a
  post-quantum one is a downgrade: the gateway notifies its Appliance
  administrator, and with did.refuse_didcomm_downgrade it also drops the
  message. A peer that has never sent a post-quantum envelope is not tracked.

  The gateways pair through did:webvh Connection Points, and only a gateway on
  ML-KEM-1024 key agreement carries ML-KEM keys. A classical envelope after a
  post-quantum one comes from a peer that kept the other gateway's Connection
  Point DID but sends in the classical envelope, as a peer would that resolves a
  stale classical document. Each gateway has one signed-in administrator, and
  "the administrator of gateway N" is that one.

  Scenario: A classical message after post-quantum ones is delivered and alerts the administrator
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 2 has pinged gateway 1 with a post-quantum envelope
    When gateway 2 pings gateway 1 with a classical envelope
    Then the ping from gateway 2 to gateway 1 succeeds
    And the administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2 saying the message was accepted
    And gateway 1 shows 1 DIDComm downgrade from gateway 2
    And gateway 1 holds did:webvh Connection Points with ML-KEM-1024 keys toward gateway 2

  Scenario: A gateway that refuses downgrades drops a classical message after post-quantum ones
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 refuses DIDComm downgrades
    And gateway 2 has pinged gateway 1 with a post-quantum envelope
    When gateway 2 pings gateway 1 with a classical envelope
    Then the ping from gateway 2 to gateway 1 times out
    And the administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2 saying the message was refused
    And gateway 1 shows 1 DIDComm downgrade from gateway 2
    And gateway 1 holds did:webvh Connection Points with ML-KEM-1024 keys toward gateway 2

  Scenario: A gateway that refuses downgrades drops a classical reply after post-quantum ones
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 refuses DIDComm downgrades
    And gateway 1 has pinged gateway 2 and holds a post-quantum record of it
    And gateway 2 replies to gateway 1 with classical envelopes
    When gateway 1 pings gateway 2 once
    Then the ping from gateway 1 to gateway 2 times out
    And the administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2 saying the message was refused
    And gateway 1 shows 1 DIDComm downgrade from gateway 2
    And gateway 1 holds did:webvh Connection Points with ML-KEM-1024 keys toward gateway 2

  Scenario: A gateway that does not refuse downgrades accepts a classical reply after post-quantum ones
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 has pinged gateway 2 and holds a post-quantum record of it
    And gateway 2 replies to gateway 1 with classical envelopes
    When gateway 1 pings gateway 2 once
    Then the ping from gateway 1 to gateway 2 succeeds
    And the administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2 saying the message was accepted
    And gateway 1 shows 1 DIDComm downgrade from gateway 2

  Scenario: A peer that has only sent classical messages is not alerted on
    Given a fabric with 2 gateways where only gateway 1 is on ML-KEM-1024 key agreement
    And gateway 2 has pinged gateway 1
    When gateway 2 pings gateway 1
    Then the ping from gateway 2 to gateway 1 succeeds
    And the administrator of gateway 1 has no DIDComm downgrade notification
    And gateway 1 shows no DIDComm envelope from gateway 2
    And gateway 1 holds did:webvh Connection Points with ML-KEM-1024 keys toward gateway 2
