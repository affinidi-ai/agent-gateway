Feature: Moving a gateway connection to ML-KEM key agreement
  An operator moves a remote gateway's DIDComm identities to ML-KEM-1024 key
  agreement with POST /v1/gateways/{id}/didcomm/ml-kem. Only the did:web and
  did:webvh identities of its Connection Points can carry the keys, so a
  gateway with none, or this gateway itself, has nothing to update. Updating
  the documents themselves is covered by unit tests, since a Connection Point
  of a remote gateway is only made by pairing through a live mediator.

  Scenario: A remote gateway without Connection Points has no DIDComm identity to update
    Given the operator has stored remote gateway "bravo"
    When the operator makes the DIDComm of gateway "bravo" post-quantum safe
    Then the admin API response status is 422
    And gateway "bravo" is listed without a DIDComm key agreement posture

  Scenario: This gateway's own record has no DIDComm connection to update
    Given the operator has found the self gateway
    When the operator makes the DIDComm of the self gateway post-quantum safe
    Then the admin API response status is 400
