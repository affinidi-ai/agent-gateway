Feature: Certificate private keys
  A certificate's private key is write-only. The admin API accepts it when a certificate is
  created or updated and keeps it for the gateway's own use, such as presenting a client
  certificate to a managed agent, but no certificate answer carries it. Each answer says whether
  a key is stored, and an update that sends no key keeps the stored one.

  Scenario: Certificate answers carry no private key and the gateway still presents it
    Given an A2A surface targeting managed agent "bravo"
    And managed agent "bravo" serves https with certificate "bravo-cert"
    And the surface authenticates its Target's responses by the pinned certificate "bravo-cert" and presents client certificate "gateway-cert"
    And the operator has read certificate "gateway-cert"
    And the operator has renamed certificate "gateway-cert" without sending its key
    When the caller sends a request to the surface
    Then the response status is 200
    And managed agent "bravo" received client certificate "gateway-cert"
    And no certificate answer carried a private key
    And every answer for certificate "gateway-cert" says a private key is stored
