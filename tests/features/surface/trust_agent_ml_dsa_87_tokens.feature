Feature: Tokens a trust agent signs with an ML-DSA-87 key
  A trust agent key decides the algorithm of every token it signs. When the gateway signs
  through a trust agent connection with a key that is ML-DSA-87, whatever its control key, its
  access tokens and ID-JAGs carry
  `alg: ML-DSA-87` and name the key by its short did:webvh verification method, never by an
  embedded key, and claim that did:webvh as their issuer. The gateway publishes the key as an
  ML-DSA-87 JWK and accepts its own ML-DSA-87 tokens back, but refuses one whose signature the
  key does not verify, whose header names another algorithm than the key's, or that claims an
  issuer the key does not belong to. A key named as a
  did:webvh verification method signs only when that DID publishes it under that name; a key named
  by its record signs as its context's did:webvh, under the method that publishes it. The gateway
  asks for its tokens through keys/sign-jws 0.3, the first version that lists ML-DSA-87, while an
  Ed25519 key keeps 0.1, and reads the key through keys/show 0.3, the first version that shows it.

  Scenario: Gateway gets an ML-DSA-87 JWT from the VTA
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed with ML-DSA-87 by the trust agent's key
    And the issued token names the did:webvh of the trust agent's key as its issuer
    And the issued token fits in a request's headers within the gateway's 16 KiB limit

  Scenario: An ML-DSA-87 key named by its record signs as its context's did:webvh
    Given the operator has connected a trust agent whose context "orders" signs tokens with an ML-DSA-87 key it names by its record
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token names its context's did:webvh as its issuer and that DID's method publishing the key as its kid

  Scenario: The gateway asks for an ML-DSA-87 key's tokens through keys/sign-jws 0.3, the first version listing it
    Given the operator has connected, with control_key_algorithm "ed25519", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the trust agent was asked for every token through Trust Task "keys/sign-jws/0.3"

  Scenario: The gateway publishes the trust agent's ML-DSA-87 key for verifiers of its tokens
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    When a verifier reads the gateway's published token keys
    Then the published token keys include the trust agent's ML-DSA-87 key

  Scenario: The gateway reads an ML-DSA-87 token key through keys/show 0.3, the first version showing it
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    When a verifier reads the gateway's published token keys
    Then the published token keys include the trust agent's ML-DSA-87 key
    And the trust agent read keys only through Trust Task "keys/show/0.3"

  Scenario: The gateway accepts an ML-DSA-87 ID-JAG it issued
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" that can issue ID-JAG
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has obtained an ID-JAG redeemable at the gateway
    When agent "alpha" redeems the ID-JAG for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed with ML-DSA-87 by the trust agent's key

  Scenario: An ML-DSA-87 ID-JAG with a forged signature is refused
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" that can issue ID-JAG
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has obtained an ID-JAG redeemable at the gateway
    And the signature of agent "alpha"'s ID-JAG is forged
    When agent "alpha" redeems the ID-JAG for a token scoped to audience "/reports"
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: An ID-JAG whose header names another algorithm than its ML-DSA-87 key is refused
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" that can issue ID-JAG
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has obtained an ID-JAG redeemable at the gateway
    And the header of agent "alpha"'s ID-JAG names "EdDSA" as its algorithm
    When agent "alpha" redeems the ID-JAG for a token scoped to audience "/reports"
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: A connection with an Ed25519 control key still issues ML-DSA-87 tokens with an ML-DSA-87 key
    Given the operator has connected, with control_key_algorithm "ed25519", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed with ML-DSA-87 by the trust agent's key

  Scenario: A connection with an Ed25519 control key publishes its ML-DSA-87 token key
    Given the operator has connected, with control_key_algorithm "ed25519", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    When a verifier reads the gateway's published token keys
    Then the published token keys include the trust agent's ML-DSA-87 key

  Scenario: A key named as the did:webvh method of another key signs no token
    Given the operator has connected a trust agent that holds the update key of its did:webvh under the name of that DID's ML-DSA-87 method
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 500
    And no token is issued

  Scenario: A token signed by the gateway's key but claiming another issuer is refused
    Given the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" that can issue ID-JAG
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has obtained an ID-JAG redeemable at the gateway
    And agent "alpha"'s ID-JAG claims issuer "did:webvh:QmOther:other.example" and is re-signed by the trust agent's key
    When agent "alpha" redeems the ID-JAG for a token scoped to audience "/reports"
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued
