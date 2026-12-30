Feature: Connection Point post-quantum key agreement
  A gateway whose did.key_agreement_algorithm is mlkem1024 gives every new did:web or did:webvh
  Connection Point an ML-KEM-1024 and an ML-KEM-768 key under keyAgreement, after its classical
  keys, and its DIDComm service accepts the post-quantum hybrid envelope first. A peer that also
  publishes ML-KEM keys then sends it hybrid envelopes. With mlkem768 the Connection Point gets
  only an ML-KEM-768 key, so a peer sending the hybrid envelope uses ML-KEM-768. By default a new Connection Point
  publishes its classical keys only, and peers keep sending it classical envelopes.

  Scenario: A gateway set to ML-KEM-1024 publishes ML-KEM keys for a new Connection Point
    Given the gateway's DIDComm key agreement is "mlkem1024"
    And mediator "local" is stored at "http://localhost:7037"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "webvh" through mediator "local" that waits for mediator access
    Then the admin API response status is 200
    And the Connection Point DID lists its classical keys, then an ML-KEM-1024 and an ML-KEM-768 key under keyAgreement
    And the Connection Point DIDComm service accepts the post-quantum hybrid envelope first

  Scenario: A gateway set to ML-KEM-768 publishes only an ML-KEM-768 key for a new Connection Point
    Given the gateway's DIDComm key agreement is "mlkem768"
    And mediator "local" is stored at "http://localhost:7037"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "webvh" through mediator "local" that waits for mediator access
    Then the admin API response status is 200
    And the Connection Point DID lists its classical keys, then only an ML-KEM-768 key under keyAgreement
    And the Connection Point DIDComm service accepts the post-quantum hybrid envelope first

  Scenario: A gateway publishes no ML-KEM keys for a new Connection Point by default
    Given mediator "local" is stored at "http://localhost:7037"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "webvh" through mediator "local" that waits for mediator access
    Then the admin API response status is 200
    And the Connection Point DID lists only classical keys under keyAgreement
    And the Connection Point DIDComm service does not accept the post-quantum hybrid envelope
