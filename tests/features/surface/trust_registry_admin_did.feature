Feature: Trust registry reached by admin DID
  An operator can add a trust registry by naming the registry's DID and the DID of the
  mediator it listens on, instead of its OOB invitation. The gateway creates its own DID
  for the registry, which the registry's operator then lists as one of its admin DIDs.
  A request that leaves out a DID, mixes in the OOB invitation, names a DID that is not a
  did:web, did:webvh or did:peer, names a DID URL, names a did:webvh whose log cannot be fetched
  and verified, or names a mediator whose DIDComm endpoints are not at allowed addresses, is
  refused before anything is stored.

  Scenario: An admin DID trust registry without its mediator's DID is refused
    When the operator adds an admin DID trust registry for registry "did:web:registry.example" with no mediator
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry is refused an OOB invitation URL
    When the operator adds an admin DID trust registry that also gives an OOB invitation URL
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry whose registry DID cannot be vetted is refused
    When the operator adds an admin DID trust registry for registry "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" through mediator "did:web:mediator.example"
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry whose did:webvh mediator cannot be resolved is refused
    When the operator adds an admin DID trust registry for registry "did:web:registry.example" through mediator "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:mediator.invalid"
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry named by a DID URL is refused
    When the operator adds an admin DID trust registry for registry "did:webvh:QmcBJSvnNLxCApSvnkYXDwYeTt7iDT7CVyz7z3tZgP5HBe:registry.example?versionId=1-Qm" through mediator "did:web:mediator.example"
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry whose mediator is at an internal address is refused
    When the operator adds an admin DID trust registry whose mediator is at an internal address
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: A trust registry reached through its connection point is not checked for access
    Given a trust registry reached through its connection point
    When the operator checks the trust registry's access
    Then the admin API response status is 409
