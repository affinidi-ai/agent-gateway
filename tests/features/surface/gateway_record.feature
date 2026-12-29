Feature: A remote gateway's record
  The gateway list and a remote gateway's record do not report the gateway's
  DIDComm key agreement, and no request moves a gateway connection to
  post-quantum keys by hand.

  Scenario: A gateway connection cannot be moved to ML-KEM key agreement by hand
    Given remote gateway "delta" is connected through a "web" Connection Point
    When the operator posts to the ML-KEM path of gateway "delta"
    Then the admin API response status is 404

  Scenario: A remote gateway's record does not report its DIDComm key agreement
    Given remote gateway "delta" is connected through a "web" Connection Point
    When the operator reads gateway "delta"
    Then the gateway's record has no DIDComm key agreement
    And gateway "delta" is listed without a DIDComm key agreement
