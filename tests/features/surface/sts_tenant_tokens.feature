Feature: Tenant ownership of Security Token Service tokens at JWT Bearer surfaces
  A JWT Bearer surface can trust the tokens the gateway's Security Token Service
  issues. It accepts such a token only when the managed connection it was issued
  to belongs to the surface's tenant or to no tenant, so one tenant's managed
  connection cannot reach another tenant's surface. The gateway's own key and a
  trust agent's key sign tokens under different issuers, and the same rule holds
  for both, also after Gateway signing changes.

  Scenario: A token issued to another tenant's managed connection is refused at a JWT Bearer surface
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A token issued to the surface's own tenant's managed connection is accepted
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A token issued to an appliance-wide managed connection is accepted at a tenant's surface
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And the operator has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A token issued to a managed connection that was since deleted is refused
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And the operator has deleted the managed connection for agent "delta"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A Transit Point refuses a token issued to another tenant's managed connection
    Given A2A surface "example-surface" is defined for route "/example" with managed agent "example-agent" as its target
    And the surface belongs to tenant "alpha"
    And Transit Point "outbound" routes to MCP server "echo"
    And MCP server "echo" publishes a tool catalog
    And Transit Point "outbound" authenticates its callers with JWT Bearer tokens for audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When managed agent "example-agent" asks for available tools through Transit Point "outbound" with the token issued to agent "delta"
    Then the response status is 401
    And MCP server "echo" was not called

  Scenario: A Transit Point admits a token issued to its surface tenant's managed connection
    Given A2A surface "example-surface" is defined for route "/example" with managed agent "example-agent" as its target
    And the surface belongs to tenant "alpha"
    And Transit Point "outbound" routes to MCP server "echo"
    And MCP server "echo" publishes a tool catalog
    And Transit Point "outbound" authenticates its callers with JWT Bearer tokens for audience "/reports"
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When managed agent "example-agent" asks for available tools through Transit Point "outbound" with the token issued to agent "delta"
    Then the response status is 200
    And MCP server "echo" received MCP method "tools/list"

  Scenario: A trust-agent-signed token issued to another tenant's managed connection is refused
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: An ML-DSA-87 trust-agent-signed token issued to another tenant's managed connection is refused
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected, with control_key_algorithm "mldsa87", a trust agent whose context "orders" signs tokens with an ML-DSA-87 key
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A trust-agent-signed token issued to the surface's own tenant's managed connection is accepted
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A trust-agent-signed token issued to an appliance-wide managed connection is accepted at a tenant's surface
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And the operator has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A trust-agent-signed token issued to a managed connection that was since deleted is refused
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And the operator has deleted the managed connection for agent "delta"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A token of another tenant's managed connection stays refused after Gateway signing moves off its trust agent
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And Gateway signing moves to the gateway's own key
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A token of the surface's own tenant stays accepted after Gateway signing moves off its trust agent
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And Gateway signing moves to the gateway's own key
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A Transit Point refuses a trust-agent-signed token issued to another tenant's managed connection
    Given A2A surface "example-surface" is defined for route "/example" with managed agent "example-agent" as its target
    And the surface belongs to tenant "alpha"
    And Transit Point "outbound" routes to MCP server "echo"
    And MCP server "echo" publishes a tool catalog
    And Transit Point "outbound" authenticates its callers with JWT Bearer tokens for audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "charlie" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    When managed agent "example-agent" asks for available tools through Transit Point "outbound" with the token issued to agent "delta"
    Then the response status is 401
    And MCP server "echo" was not called

  Scenario: A token of a deleted managed connection stays refused once the trust agent that signed it is revoked
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And Gateway signing moves to the gateway's own key
    And the operator revokes that trust agent's connection
    And the operator has deleted the managed connection for agent "delta"
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called

  Scenario: A trust-agent-signed token is accepted while the trust agent cannot be reached
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And the trust agent can no longer be reached
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request

  Scenario: A token of a deleted managed connection is refused while the trust agent that signed it cannot be reached
    Given an A2A surface targeting managed agent "bravo"
    And the surface belongs to tenant "alpha"
    And the surface requires "JWT Bearer" source authentication
    And the surface accepts JWT audience "/reports"
    And the operator has connected a trust agent that signs as its context "orders" with key "orders-key"
    And the gateway signs through that trust agent by default
    And the surface trusts tokens issued by the gateway's Security Token Service
    And tenant "alpha" has a managed connection for agent "delta" allowing audience "/reports"
    And agent "delta" holds an identity assertion for subject "did:example:user"
    And agent "delta" has exchanged the identity assertion for a token scoped to audience "/reports"
    And the operator has deleted the managed connection for agent "delta"
    And the trust agent can no longer be reached
    When the caller sends a request to the surface with the token issued to agent "delta"
    Then the response status is 401
    And managed agent "bravo" was not called
