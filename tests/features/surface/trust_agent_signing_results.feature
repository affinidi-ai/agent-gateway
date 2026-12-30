Feature: What the gateway signs through a trust agent verifies against the trust agent's key
  When the gateway signs through a trust agent, the trust agent's key signs, and what it
  hands out names the DID of the trust agent context that holds that key as its issuer, not
  the gateway's DID. The gateway publishes that key so verifiers can check its tokens. When
  the trust agent that was chosen cannot be reached, the gateway refuses to sign rather than
  sign with a key of its own.

  Scenario: A token the gateway issues while it signs through a trust agent is signed by the trust agent's key
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the issued token is signed by the trust agent's key
    And the issued token names the trust agent context's DID as its issuer

  Scenario: The gateway asks for an Ed25519 key's tokens through keys/sign-jws 0.1, which released trust agents serve
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 200
    And the trust agent was asked for every token through Trust Task "keys/sign-jws/0.1"

  Scenario: The gateway publishes the trust agent's key for verifiers of its tokens
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    When a verifier reads the gateway's published token keys
    Then the published token keys include the trust agent's key

  Scenario: A token is refused rather than signed by the gateway when its trust agent cannot be reached
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And the trust agent can no longer be reached
    When agent "alpha" exchanges the identity assertion for a token scoped to audience "/reports"
    Then the response status is 500
    And no token is issued

  Scenario: The caller's identity presentation on a surface that signs through a trust agent carries a credential its context issued
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 200
    And MCP server "bravo" received a presentation whose credential the trust agent context issued

  Scenario: A surface whose trust agent cannot be reached forwards no request with an identity it did not sign
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has an explicit inbound identity slot for MCP
    And MCP server "bravo" supports tool invocation
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent can no longer be reached
    When the caller invokes MCP tool "get_news" with a valid inbound identity payload
    Then the response status is 503
    And MCP server "bravo" was not called

  Scenario: The managed agent's identity on a surface that signs through a trust agent carries a credential its context issued
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface has managed identity enabled
    And MCP server "bravo" includes an agent-identity extension in responses
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response carries a presentation whose credential the trust agent context issued

  Scenario: The agent card a surface that signs through a trust agent serves carries a credential its context issued
    Given A2A surface "orders" is defined for route "/orders" with managed agent "bravo" as its target
    And the surface has managed identity enabled
    And managed agent "bravo" publishes the agent-identity extension on its agent card
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    When the caller fetches the agent card for surface "orders"
    Then the response status is 200
    And the agent card carries a presentation whose credential the trust agent context issued

  Scenario: An agent card whose trust agent is older than the gateway supports is refused without naming the trust agent's context
    Given A2A surface "orders" is defined for route "/orders" with managed agent "bravo" as its target
    And the surface has managed identity enabled
    And managed agent "bravo" publishes the agent-identity extension on its agent card
    And the operator has connected a trust agent that signs as its context "ledger" with key "ledger-key"
    And the surface signs through that trust agent
    And that trust agent is a release older than the gateway supports
    When the caller fetches the agent card for surface "orders"
    Then the response status is 502
    And the response body does not contain "ledger"
    And the response body does not contain "keys/list"

  Scenario: A released trust agent without keys/list 0.4 still signs its context's agent card credential
    Given A2A surface "orders" is defined for route "/orders" with managed agent "bravo" as its target
    And the surface has managed identity enabled
    And managed agent "bravo" publishes the agent-identity extension on its agent card
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And that trust agent is a released trust agent that serves keys/list 0.2 and keys/show 0.1
    When the caller fetches the agent card for surface "orders"
    Then the response status is 200
    And the agent card carries a presentation whose credential the trust agent context issued
    And the trust agent read keys through Trust Task "keys/list/0.2" after refusing "keys/list/0.4"

  Scenario: A released trust agent without keys/show 0.3 still has its token key published
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And that trust agent is a released trust agent that serves keys/list 0.2 and keys/show 0.1
    When a verifier reads the gateway's published token keys
    Then the published token keys include the trust agent's key
    And the trust agent read keys through Trust Task "keys/show/0.1" after refusing "keys/show/0.3"

  Scenario: A token the trust agent signed is still accepted after Gateway signing moves off it
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has exchanged the identity assertion for a token scoped to audience "/reports"
    And Gateway signing moves to the gateway's own key
    When agent "alpha" exchanges the issued token for a token scoped to audience "/reports"
    Then the response status is 200
    And the gateway still publishes the trust agent's key

  Scenario: A token the trust agent signed is refused once its connection is revoked
    Given the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the operator has a managed connection for agent "alpha" allowing audience "/reports"
    And agent "alpha" holds an identity assertion for subject "did:example:user"
    And agent "alpha" has exchanged the identity assertion for a token scoped to audience "/reports"
    And Gateway signing moves to the gateway's own key
    And the operator revokes that trust agent's connection
    When agent "alpha" exchanges the issued token for a token scoped to audience "/reports"
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued
    And the gateway no longer publishes the trust agent's key

  Scenario: A request to a managed agent on a surface that signs through a trust agent carries a presentation its context issued
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    When the caller sends a request to the surface with a valid API key
    Then the response status is 200
    And managed agent "bravo" received a presentation whose credential the trust agent context issued

  Scenario: A caller's request is not sent while its trust agent cannot be reached
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent can no longer be reached
    When the caller sends a request to the surface with a valid API key
    Then the response status is 503
    And managed agent "bravo" was not called
    And the response body does not contain "orders"

  Scenario: A caller's request is not sent while the trust agent refuses to sign for the gateway
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent no longer grants the gateway signing
    When the caller sends a request to the surface with a valid API key
    Then the response status is 503
    And managed agent "bravo" was not called

  Scenario: A request refused because its trust agent cannot issue the caller's DID is recorded as refused
    Given an A2A surface targeting managed agent "bravo"
    And the VP Audit Log keeps every audit event
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent can no longer be reached
    When the caller sends a request to the surface with a valid API key
    Then the VP Audit Log records a request refusal for "a caller whose identity could not be resolved"

  Scenario: A known caller's request is not sent once its trust agent cannot be reached
    Given an A2A surface targeting managed agent "bravo"
    And the VP Audit Log keeps every audit event
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the caller has sent a request to the surface with a valid API key
    And the trust agent can no longer be reached
    When the caller sends a request to the surface with a valid API key
    Then the response status is 503
    And managed agent "bravo" received exactly 1 request
    And the VP Audit Log records a request refusal for "a caller whose identity could not be resolved"

  Scenario: A known caller's request is not sent once the trust agent refuses to sign for the gateway
    Given an A2A surface targeting managed agent "bravo"
    And the VP Audit Log keeps every audit event
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the caller has sent a request to the surface with a valid API key
    And the trust agent no longer grants the gateway signing
    When the caller sends a request to the surface with a valid API key
    Then the response status is 503
    And managed agent "bravo" received exactly 1 request
    And the VP Audit Log records a request refusal for "a caller whose identity could not be resolved"

  Scenario: An MCP caller's request is not sent while its trust agent cannot be reached
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface requires "JWT Bearer" source authentication
    And the surface derives the inbound identity from a JWT claim
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent can no longer be reached
    When the caller asks the MCP surface for available tools with a valid token
    Then the response status is 503
    And MCP server "bravo" was not called
    And the response body does not contain "orders"
    And the response body does not contain "not available"

  Scenario: A request whose presentation the trust agent refuses to sign is not sent
    Given an A2A surface targeting managed agent "bravo"
    And the VP Audit Log keeps every audit event
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    And the surface presents the caller's identity to its Target
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the surface signs through that trust agent
    And the trust agent no longer grants the gateway document signing
    When the caller sends a request to the surface with a valid API key
    Then the response status is 503
    And managed agent "bravo" was not called
    And the VP Audit Log records a request refusal for "a request whose identity presentation could not be signed"
