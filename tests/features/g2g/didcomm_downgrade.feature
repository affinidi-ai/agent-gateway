Feature: DIDComm downgrade detection
  A Connection Point that publishes ML-KEM keys records, for each Remote gateway
  it admits, whether that peer last sent it a post-quantum or a classical DIDComm
  envelope, in requests and in replies. A classical envelope after a
  post-quantum one is a downgrade: the gateway notifies every approved Appliance
  administrator, and with did.refuse_didcomm_downgrade it also drops the
  message. A peer that has never sent a post-quantum envelope is not tracked.

  Every scenario is a draft: the fabric harness pairs gateways through did:peer
  Connection Points, which carry no ML-KEM keys, and has no peer that sends a
  classical envelope after a post-quantum one. Until it does, unit tests in
  src/gateways/peer_envelope.rs cover this behaviour.

  @wip
  Scenario: A classical message after post-quantum ones is delivered and alerts the administrators
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 2 has pinged gateway 1 with a post-quantum envelope
    When gateway 2 pings gateway 1 with a classical envelope
    Then the ping from gateway 2 to gateway 1 succeeds
    And every administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2
    And gateway 1 shows 1 DIDComm downgrade from gateway 2

  @wip
  Scenario: A gateway that refuses downgrades drops a classical message after post-quantum ones
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 refuses DIDComm downgrades
    And gateway 2 has pinged gateway 1 with a post-quantum envelope
    When gateway 2 pings gateway 1 with a classical envelope
    Then the ping from gateway 2 to gateway 1 times out
    And every administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2

  @wip
  Scenario: A gateway that refuses downgrades drops a classical reply after post-quantum ones
    Given a fabric with 2 gateways on ML-KEM-1024 key agreement
    And gateway 1 refuses DIDComm downgrades
    And gateway 1 has pinged gateway 2 and received a post-quantum reply
    And gateway 2 replies with classical envelopes
    When gateway 1 pings gateway 2
    Then the ping from gateway 1 to gateway 2 times out
    And every administrator of gateway 1 has a DIDComm downgrade notification naming gateway 2

  @wip
  Scenario: A peer that has only sent classical messages is not alerted on
    Given a fabric with 2 gateways where only gateway 1 is on ML-KEM-1024 key agreement
    And gateway 2 has pinged gateway 1
    When gateway 2 pings gateway 1
    Then the ping from gateway 2 to gateway 1 succeeds
    And no administrator of gateway 1 has a DIDComm downgrade notification
    And gateway 1 shows no DIDComm envelope from gateway 2
