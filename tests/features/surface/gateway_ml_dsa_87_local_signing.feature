Feature: The gateway signs with its own ML-DSA-87 key
  With no trust agent signing for it, a gateway whose did.signing_key_algorithm is mldsa87 signs
  with an ML-DSA-87 key that its did:webvh publishes as {did}#key-3. Its credentials carry an
  mldsa87-jcs-2024 proof and its tokens name ML-DSA-87 with that key as their kid, as a trust
  agent's ML-DSA-87 key signs them, and it publishes only that key for verifiers of its tokens. A gateway set to ed25519 keeps signing as it always did:
  eddsa-rdfc-2022 proofs and EdDSA tokens. Its DID document lists only the key that signs its
  credentials under assertionMethod, so a verifier that wants a proof per algorithm listed there
  accepts their single proof. Every version of its DID log commits to the next
  update key, and none is signed by a key the DID publishes. The algorithm is fixed when the
  gateway creates its identity: started again set to the other one, it refuses to start.

  Scenario: Gateway signs locally with ML-DSA-87
    Given the gateway signs with its own "mldsa87" key
    And MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And the credential MCP server "bravo" received carries an "mldsa87-jcs-2024" proof
    And the credential MCP server "bravo" received verifies under the gateway DID's ML-DSA-87 key

  Scenario: The DID log of an ML-DSA-87 gateway pre-rotates its update keys
    Given the gateway signs with its own "mldsa87" key
    When the caller fetches the gateway DID log
    Then the response status is 200
    And every version of the gateway DID log commits to its next update key
    And no version of the gateway DID log is signed by a key the gateway DID publishes

  Scenario: An ML-DSA-87 gateway lists only its ML-DSA-87 key under assertionMethod
    Given the gateway signs with its own "mldsa87" key
    When the caller fetches the gateway DID log
    Then the response status is 200
    And the gateway DID lists only "ML-DSA-87" keys under "assertionMethod"
    And the gateway DID lists its Ed25519 key "key-2" under "authentication"

  Scenario: An Ed25519 gateway lists only Ed25519 keys under assertionMethod
    Given the gateway signs with its own "ed25519" key
    When the caller fetches the gateway DID log
    Then the response status is 200
    And the gateway DID lists only "Ed25519" keys under "assertionMethod"
    And the gateway DID lists its Ed25519 key "key-2" under "authentication"

  Scenario: Gateway signs a token locally with ML-DSA-87
    Given the gateway signs with its own "mldsa87" key
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed with ML-DSA-87 by the gateway DID's key "key-3"
    And the issued token verifies under the ML-DSA-87 key the gateway publishes for verifiers

  Scenario: A locally signed ML-DSA-87 ID-JAG with a forged signature is refused
    Given the gateway signs with its own "mldsa87" key
    And the operator has a managed connection for agent "alpha" that can issue ID-JAG
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has obtained an ID-JAG redeemable at the gateway
    And the signature of agent "alpha"'s ID-JAG is forged
    When agent "alpha" redeems the ID-JAG for a token scoped to audience "/reports"
    Then the response status is 400
    And the response is an "invalid_grant" error
    And the response says "ML-DSA-87 signature does not verify"
    And no token is issued

  Scenario: Ed25519 local mode signs credentials as before
    Given the gateway signs with its own "ed25519" key
    And MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And the credential MCP server "bravo" received carries an "eddsa-rdfc-2022" proof

  Scenario: Ed25519 local mode signs tokens as before
    Given the gateway signs with its own "ed25519" key
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed with EdDSA by the gateway's own key

  Scenario: An ML-DSA-87 gateway publishes only ML-DSA-87 keys for its tokens
    Given the gateway signs with its own "mldsa87" key
    When a verifier reads the gateway's published token keys
    Then the published token keys are ML-DSA-87 keys only

  Scenario: A gateway set to ML-DSA-87 after creating an Ed25519 identity refuses to start
    Given the gateway signs with its own "ed25519" key
    And the gateway has created its identity
    When the gateway is started again set to sign with its own "mldsa87" key
    Then the gateway refuses to start, naming "this gateway's identity was created with Ed25519"
