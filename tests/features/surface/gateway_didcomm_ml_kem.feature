Feature: Moving a gateway connection to ML-KEM key agreement
  An operator moves a remote gateway's DIDComm identities to ML-KEM-1024 key
  agreement with POST /v1/gateways/{id}/didcomm/ml-kem, which needs
  gateways.edit on a gateway the caller may change. Only the did:web and
  did:webvh identities of its Connection Points can carry the keys: ML-KEM is
  not yet supported for a gateway connected only through did:peer or did:key, and a
  gateway with none, or this gateway itself, has nothing to update. The
  gateway list and record report each remote gateway's DIDComm key agreement.
  A Connection Point is judged by the method of its DID, whatever method its
  record stores. Updating the documents themselves is covered by unit tests, since a
  Connection Point of a remote gateway is only made by pairing through a live
  mediator.

  Scenario: A remote gateway without Connection Points has no DIDComm identity to update
    Given the operator has stored remote gateway "bravo"
    When the operator makes the DIDComm of gateway "bravo" post-quantum safe
    Then the admin API response status is 422
    And gateway "bravo" is listed without a DIDComm key agreement posture

  Scenario: This gateway's own record has no DIDComm connection to update
    Given the operator has found the self gateway
    When the operator makes the DIDComm of the self gateway post-quantum safe
    Then the admin API response status is 400

  Scenario: A gateway connected through did:peer has no ML-KEM support yet
    Given remote gateway "charlie" is connected through a "peer" Connection Point
    When the operator makes the DIDComm of gateway "charlie" post-quantum safe
    Then the admin API response status is 422
    And the admin API response body contains "ML-KEM is not yet supported for did:peer and did:key"
    And gateway "charlie" is listed with DIDComm key agreement "needs_webvh_domain"

  Scenario: A did:peer Connection Point stored with another DID method has no ML-KEM support yet
    Given remote gateway "foxtrot" is connected through a "peer" Connection Point stored as "web"
    When the operator makes the DIDComm of gateway "foxtrot" post-quantum safe
    Then the admin API response status is 422
    And the admin API response body contains "ML-KEM is not yet supported for did:peer and did:key"
    And gateway "foxtrot" is listed with DIDComm key agreement "needs_webvh_domain"

  Scenario: A gateway whose only Connection Point cannot be updated answers an error with the per-point failure
    Given remote gateway "echo" is connected through a "web" Connection Point
    When the operator makes the DIDComm of gateway "echo" post-quantum safe
    Then the admin API response status is 500
    And the admin API response body contains "the ML-KEM keys could not be added"
    And gateway "echo" is listed with DIDComm key agreement "classical"

  Scenario: A gateway connected through did:web reports classical key agreement
    Given remote gateway "delta" is connected through a "web" Connection Point
    When the operator reads gateway "delta"
    Then the gateway's DIDComm key agreement is "classical"
    And gateway "delta" is listed with DIDComm key agreement "classical"

  Scenario: A personal access token without gateways.edit cannot change a gateway's DIDComm keys
    Given remote gateway "delta" is connected through a "web" Connection Point
    And operator "ada" has the "administrator" role
    And operator "ada" holds a personal access token with scopes "gateways.view"
    When the personal access token makes the DIDComm of gateway "delta" post-quantum safe
    Then the admin API response status is 403
    And gateway "delta" is listed with DIDComm key agreement "classical"

  Scenario: A tenant's token cannot change the DIDComm keys of an appliance-wide gateway
    Given remote gateway "delta" is connected through a "web" Connection Point
    And a personal access token of tenant "tenant-a" with scopes "gateways.view,gateways.edit" on every gateway
    When the personal access token makes the DIDComm of gateway "delta" post-quantum safe
    Then the admin API response status is 403
    And the admin API response body contains "outside this token's permitted scope"
