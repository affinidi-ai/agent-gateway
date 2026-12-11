Feature: The gateway rotates the control key of a connection the operator added
  A connection added by hand authenticates to its trust agent as a did:webvh the gateway
  publishes. An operator can replace the key inside that DID: the DID, and the grant the
  operator made on the trust agent, stay as they are. The new key has the algorithm of the
  old one unless the operator asks for ML-DSA-87, and the DID is updated with Ed25519 keys of
  its own, never with the control key. A connection that authenticates as a did:key moves to
  a did:webvh when it rotates to ML-DSA-87: the gateway publishes one declaring the old key
  and the new one, and moves the grant to it with acl/swap-key.

  Scenario: An operator rotates a connection's control key and the DID does not change
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    When the operator rotates the custom connection's control key
    Then the admin API response status is 200
    And the connection keeps the DID that was granted
    And the trust agent finds only the new key published for that DID

  Scenario: After the rotation the connection signs in with the new key
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    And the operator has rotated the custom connection's control key
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the trust agent accepted the gateway signing in with the new key

  Scenario: A new key the trust agent refuses is rolled back and the old key keeps working
    Given the gateway rolls a refused rotation back after ten seconds
    And the operator has connected a custom trust agent that reads the gateway's published DID
    And the custom trust agent does not take a new key
    When the operator rotates the custom connection's control key
    Then the admin API response status is 502
    And the trust agent finds only the original key published for that DID
    And the trust agent saw the gateway sign in with the original key last

  Scenario: Editing a connection after a rotation keeps its rotated key
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    And the operator has rotated the custom connection's control key
    When the operator renames the custom connection
    Then the admin API response status is 200
    And the connection still names the rotated key after the edit
    And the custom connection can still sign

  Scenario: The connection list shows when the control key was rotated
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    And the operator has rotated the custom connection's control key
    When the operator lists the trust agent connections
    Then the admin API response status is 200
    And the custom connection shows when its control key was rotated and no rotation under way

  Scenario: The connection list names the algorithm of a connection's control key
    Given the operator has connected a custom trust agent with an ML-DSA-87 key that reads the gateway's published DID
    When the operator lists the trust agent connections
    Then the admin API response status is 200
    And the custom connection names its control key's algorithm as "mldsa87"

  Scenario: The connection list names an Ed25519 control key as such
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    When the operator lists the trust agent connections
    Then the admin API response status is 200
    And the custom connection names its control key's algorithm as "ed25519"

  Scenario: A user without key management rights cannot rotate a connection's control key
    Given the operator has connected a custom trust agent that reads the gateway's published DID
    And human user "uma" lacks permission to manage keys on the custom connection
    When human user "uma" tries to rotate the custom connection's control key
    Then the admin API response status is 403

  Scenario: Rotating an Ed25519 connection without naming an algorithm keeps it on Ed25519
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    When the operator rotates the custom connection's control key
    Then the admin API response status is 200
    And the trust agent finds only a new Ed25519 key published for that DID

  Scenario: An Ed25519 connection offers a rotation to ML-DSA-87
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    When the operator lists the trust agent connections
    Then the admin API response status is 200
    And the custom connection offers a rotation to ML-DSA-87

  Scenario: Rotating an Ed25519 connection to ML-DSA-87 keeps its DID
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    When the operator rotates the custom connection's control key to ML-DSA-87
    Then the admin API response status is 200
    And the connection keeps the DID that was granted
    And the trust agent finds only an ML-DSA-87 key published for that DID

  Scenario: A connection rotated to ML-DSA-87 signs in with ML-DSA-87
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    And the operator has rotated the custom connection's control key to ML-DSA-87
    When the operator verifies the custom connection
    Then the admin API response status is 200
    And the trust agent accepted the gateway signing in with the new key
    And the gateway signed in with "mldsa87-jcs-2024" last

  Scenario: The key that updates a rotated connection's DID is not its control key
    Given the operator has connected a custom trust agent with an Ed25519 key that reads the gateway's published DID
    When the operator rotates the custom connection's control key to ML-DSA-87
    Then the admin API response status is 200
    And the published DID can be updated only by an Ed25519 key it does not authenticate with
    And the published DID commits to its next update key without revealing it

  Scenario: A connection on a did:key moves to a did:webvh with an ML-DSA-87 key
    Given the operator has connected a custom trust agent as a did:key and paired it
    When the operator rotates the custom connection's control key to ML-DSA-87
    Then the admin API response status is 200
    And the trust agent knows the connection by its new did:webvh
    And the trust agent finds only an ML-DSA-87 key published for that DID

  Scenario: A trust agent that refuses the move leaves the connection on its did:key
    Given the operator has connected a custom trust agent as a did:key and paired it
    And the custom trust agent refuses to move a grant
    When the operator rotates the custom connection's control key to ML-DSA-87
    Then the admin API response status is 502
    And the trust agent still knows the connection by its did:key
    And the custom connection can still sign

  Scenario: A connection on a did:key rotates only to ML-DSA-87
    Given the operator has connected a custom trust agent as a did:key and paired it
    When the operator rotates the custom connection's control key
    Then the admin API response status is 409
    And the trust agent still knows the connection by its did:key
