Feature: Connection Point DID method on a gateway whose DIDs are on localhost
  A did:web or did:webvh names the host its DID document is served from, the
  gateway's DID domain. A mediator fetches that document to authenticate the DID,
  so a mediator elsewhere can never resolve one on localhost. The gateway under
  test has its DIDs on localhost, so it refuses a did:web or did:webvh through a
  hosted mediator before minting any DID, and recommends did:peer, which carries
  its keys inside the DID. A did:web is fetched over HTTPS, while a DID domain on
  localhost names the gateway's plain-HTTP listener, so even a local mediator
  can't resolve one: it is refused too. A local mediator still accepts did:webvh,
  which is fetched over HTTP on localhost. An operator
  whose role may view payment gateways but not peer gateways reads the same
  recommendation for a new payment gateway.

  Scenario: A did:web Connection Point through a hosted mediator is refused
    Given mediator "hosted" is stored at "https://mediator.example.com"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "web" through mediator "hosted" that waits for mediator access
    Then the admin API response status is 400
    And the admin API error response carries the code "did_method_unreachable"
    And no Connection Point is stored

  Scenario: A did:web Connection Point through a local mediator is refused
    Given mediator "local" is stored at "http://localhost:7037"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "web" through mediator "local" that waits for mediator access
    Then the admin API response status is 400
    And the admin API error response carries the code "did_method_unreachable"
    And no Connection Point is stored

  Scenario: A did:webvh Connection Point through a local mediator is created
    Given mediator "local" is stored at "http://localhost:7037"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "webvh" through mediator "local" that waits for mediator access
    Then the admin API response status is 200
    And a Connection Point with DID method "webvh" is stored

  Scenario: A did:peer Connection Point through a hosted mediator is created
    Given mediator "hosted" is stored at "https://mediator.example.com"
    And the operator has found the self gateway
    When the operator creates a Connection Point with DID method "peer" through mediator "hosted" that waits for mediator access
    Then the admin API response status is 200
    And a Connection Point with DID method "peer" is stored

  Scenario: Accepting an OOB invitation as a peer gateway with did:web through a hosted mediator is refused
    Given another gateway has published an OOB invitation from a mediator on this machine
    And mediator "hosted" is stored at "https://mediator.example.com"
    When the operator accepts the OOB invitation as a peer gateway with DID method "web" using mediator "hosted"
    Then the admin API response status is 400
    And the admin API error response carries the code "did_method_unreachable"
    And no remote gateway is stored
    And no Connection Point is stored

  Scenario: Accepting an OOB invitation as a payment gateway with did:web through a hosted mediator is refused
    Given another gateway has published an OOB invitation from a mediator on this machine
    And adding payment gateways is turned on
    And mediator "hosted" is stored at "https://mediator.example.com"
    When the operator accepts the OOB invitation as a payment gateway with DID method "web" using mediator "hosted"
    Then the admin API response status is 400
    And the admin API error response carries the code "did_method_unreachable"
    And no remote gateway is stored
    And no Connection Point is stored

  Scenario: A gateway whose DIDs are on localhost recommends did:peer
    When the operator reads the DID methods a new Connection Point can use
    Then the admin API response status is 200
    And the DID domain on localhost is reported as local and on this machine only
    And did:web is reported as unresolvable on it
    And the recommended DID method is "peer"

  Scenario: An operator who may view payment gateways but not peer gateways reads the DID methods for a new payment gateway
    Given the "administrator" role is granted "gateways.view"
    And operator "uma" has the "user" role
    When operator "uma" reads the DID methods a new payment gateway can use
    Then the admin API response status is 200
    And the recommended DID method is "peer"

  Scenario: The mediator list says which mediators are local
    Given mediator "hosted" is stored at "https://mediator.example.com"
    And mediator "local" is stored at "http://localhost:7037"
    When the operator lists the mediators
    Then the admin API response status is 200
    And mediator "hosted" is listed as hosted
    And mediator "local" is listed as local
