Feature: The gateway rotates the control key it uses with its trust agent
  The gateway authenticates to the trust agent in its [vta] block with a control key it keeps
  in a file. An operator can rotate it at any time, and the gateway can do it on its own on a
  schedule. Behind a did:key, the gateway moves its access entry to a new Ed25519 did:key.
  Behind the did:webvh the gateway publishes, the DID stays and the key inside it is replaced
  by a new key of the configured algorithm, else of the current key's. A key the gateway
  mints is Ed25519 unless the operator sets ML-DSA-87. Only
  the control key changes: the signing keys, the issuer and the gateway's connection stay as
  they were.

  Scenario: An operator rotates the control key and the trust agent knows the gateway by the new key
    Given a trust agent that knows the gateway by its control did:key
    When the operator rotates the control key
    Then the admin API response status is 200
    And the trust agent knows the gateway by the new did:key
    And the trust agent refused no sign-in from the gateway

  Scenario: Rotating the control key leaves the signing key alone
    Given a trust agent that knows the gateway by its control did:key
    And the operator has rotated the control key
    When the operator reads the trust agent status
    Then the gateway signs through the trust agent
    And the trust agent was asked to create 0 signing keys

  Scenario: The trust agent status shows when the control key was rotated and when it is next due
    Given a trust agent that knows the gateway by its control did:key
    And the gateway is set to rotate its control key every 90 days
    And the operator has rotated the control key
    When the operator reads the trust agent status
    Then the status shows the control key was rotated just now
    And the next rotation is due in 90 days

  Scenario: The trust agent status names the algorithm of the control key
    Given a trust agent that knows the gateway by its control did:key
    When the operator reads the trust agent status
    Then the status names the control key's algorithm as "ed25519"

  Scenario: A rotation the trust agent refuses leaves the gateway on its current key
    Given a trust agent that refuses to move the gateway's access entry
    When the operator rotates the control key
    Then the admin API response status is 502
    And the trust agent still knows the gateway by the did:key it was granted

  Scenario: A second rotation within ten minutes is refused
    Given a trust agent that knows the gateway by its control did:key
    And the operator has rotated the control key
    When the operator rotates the control key
    Then the rotation is told how long to wait

  Scenario: A user without key management rights cannot rotate the control key
    Given a trust agent that knows the gateway by its control did:key
    And human user "uma" lacks permission to manage keys
    When human user "uma" tries to rotate the control key
    Then the admin API response status is 403

  Scenario: Rotating the key of the gateway's published did:webvh keeps the DID and gives it an ML-DSA-87 key
    Given a trust agent that knows the gateway by its published did:webvh
    And the gateway is set to mint ML-DSA-87 control keys
    When the operator rotates the control key
    Then the admin API response status is 200
    And the gateway keeps its did:webvh
    And the gateway's did:webvh declares only a new ML-DSA-87 key, which the trust agent took

  Scenario: The gateway's published did:webvh gets an Ed25519 control key unless ML-DSA-87 is set
    Given a trust agent that knows the gateway by its published did:webvh
    When the operator reads the trust agent status
    Then the status names the control key's algorithm as "ed25519"

  Scenario: The status offers a rotation to ML-DSA-87 behind the published did:webvh
    Given a trust agent that knows the gateway by its published did:webvh
    When the operator reads the trust agent status
    Then the status offers a rotation to ML-DSA-87

  Scenario: The status does not offer a rotation to ML-DSA-87 moments after a rotation
    Given a trust agent that knows the gateway by its published did:webvh
    When the operator rotates the control key
    Then the admin API response status is 200
    And the status does not offer a rotation to ML-DSA-87

  Scenario: A control did:key does not offer a rotation to ML-DSA-87 and refuses one
    Given a trust agent that knows the gateway by its control did:key
    When the operator rotates the control key to ML-DSA-87
    Then the admin API response status is 409
    And the trust agent was asked to move nothing
    And the status does not offer a rotation to ML-DSA-87

  Scenario: A new key the trust agent refuses inside the did:webvh is rolled back to the old key
    Given a trust agent that knows the gateway by its published did:webvh
    And the trust agent does not take a new key inside the gateway's did:webvh
    When the operator rotates the control key
    Then the admin API response status is 502
    And the gateway's did:webvh still declares only its first key, and the trust agent took no other

  Scenario: A rotation that would overfill the published did:webvh log is refused before anything is written
    Given a trust agent that knows the gateway by its published did:webvh
    And the gateway's published did:webvh log is nearly full
    When the operator rotates the control key to ML-DSA-87
    Then the admin API response status is 409
    And the rotation says the did:webvh log is nearly full
    And the gateway's did:webvh still declares only its first key
    And the trust agent was asked to move nothing

  Scenario: A rotation that names an unknown algorithm is refused
    Given a trust agent that knows the gateway by its published did:webvh
    When the operator rotates the control key to algorithm "rsa"
    Then the admin API response status is 400
    And the trust agent was asked to move nothing

  Scenario: The audit record of a rotation names the algorithm of the old and the new key
    Given a trust agent that knows the gateway by its published did:webvh
    And the VP Audit Log keeps every audit event
    When the operator rotates the control key to ML-DSA-87
    Then the admin API response status is 200
    And the VP Audit Log records the control key rotated from "ed25519" to "mldsa87"
