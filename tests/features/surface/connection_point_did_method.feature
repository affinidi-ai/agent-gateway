Feature: Connection Point DID method on a gateway whose DIDs are on localhost
  A did:web or did:webvh names the host its DID document is served from, the
  gateway's DID domain. A mediator fetches that document to authenticate the DID,
  so a hosted mediator can't resolve one on localhost or a private address. The
  gateway under test has its DIDs on localhost, so it refuses a did:web or did:webvh
  Connection Point through a hosted mediator before minting any DID. A local
  mediator, or a did:peer, which carries its keys inside the DID, still works.

  Scenario: A did:web Connection Point through a hosted mediator is refused
    Given mediator "hosted" is stored at "https://mediator.example.com"
    When the operator creates a Connection Point with DID method "web" through mediator "hosted" that waits for mediator access
    Then the admin API response status is 400
    And the admin API error response carries the code "did_method_unreachable"
    And no Connection Point is stored

  Scenario: A did:web Connection Point through a local mediator is created
    Given mediator "local" is stored at "http://localhost:7037"
    When the operator creates a Connection Point with DID method "web" through mediator "local" that waits for mediator access
    Then the admin API response status is 200
    And a Connection Point with DID method "web" is stored

  Scenario: A did:peer Connection Point through a hosted mediator is created
    Given mediator "hosted" is stored at "https://mediator.example.com"
    When the operator creates a Connection Point with DID method "peer" through mediator "hosted" that waits for mediator access
    Then the admin API response status is 200
    And a Connection Point with DID method "peer" is stored
