Feature: Trust registry reached by admin DID
  An operator can add a trust registry by naming the registry's DID and the DID of the
  mediator it listens on, instead of its OOB invitation. The gateway creates its own DID
  for the registry, which the registry's operator then lists as one of its admin DIDs.
  A request that leaves out a DID, or mixes in the OOB invitation, is refused before
  anything is stored.

  Scenario: An admin DID trust registry without its mediator's DID is refused
    When the operator adds an admin DID trust registry for registry "did:web:registry.example" with no mediator
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry is refused an OOB invitation URL
    When the operator adds an admin DID trust registry that also gives an OOB invitation URL
    Then the admin API response status is 400
    And no admin DID trust registry is stored

  Scenario: An admin DID trust registry whose mediator cannot be reached is stored as failed
    When the operator adds an admin DID trust registry whose mediator cannot be reached
    Then the admin API response status is 502
    And the admin DID trust registry is stored as failed without a gateway DID

  Scenario: A trust registry reached through its connection point is not checked for access
    Given a trust registry reached through its connection point
    When the operator checks the trust registry's access
    Then the admin API response status is 409
