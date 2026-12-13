Feature: Workload Authorization Grants at the MCP issuer
  An agent platform signs a short-lived Workload Authorization Grant that names one
  of its agents. The agent presents the grant at the gateway's MCP issuer without
  client credentials and gets an access token for one MCP Access Point. The operator
  decides which platforms to trust by registering each as a workload issuer.

  Background:
    Given MCP surface "alpha" targets MCP server "bravo"
    And the MCP Access Point accepts tokens from the gateway's MCP issuer for scope "read"
    And workload authorization grants are turned on

  Scenario: An agent of a registered workload issuer gets a token for the MCP Access Point
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 200
    And the issued token is scoped to the MCP Access Point
    And the issued token grants only scope "read"

  Scenario: The MCP Access Point accepts the token a workload authorization grant was exchanged for
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And agent "triage" has presented its workload authorization grant for the MCP Access Point
    When agent "triage" asks the MCP Access Point for available tools with the token it was issued
    Then the response status is 200
    And MCP server "bravo" received MCP method "tools/list"

  Scenario: A grant from a platform the operator has not registered is refused
    Given agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: A workload authorization grant is redeemed once
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And agent "triage" has presented its workload authorization grant for the MCP Access Point
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: A grant cannot get a token for a resource its workload issuer does not allow
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant for resource "https://gateway.bdd.example/other"
    Then the response status is 400
    And the response is an "invalid_target" error
    And no token is issued

  Scenario: A shared platform's grant is accepted only for the tenant claim the operator registered
    Given the operator registers workload issuer "shared" for agents whose "tenant" claim is "org_1"
    And agent "triage" of workload issuer "shared" holds a workload authorization grant with "tenant" set to "org_2"
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: A shared platform's untyped grant is accepted when the operator allows untyped grants from it
    Given the operator registers workload issuer "shared" for agents whose "tenant" claim is "org_1", accepting untyped grants
    And agent "triage" of workload issuer "shared" holds an untyped grant with "tenant" set to "org_1"
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 200
    And the issued token is scoped to the MCP Access Point

  Scenario: An untyped grant is refused from a platform the operator has not allowed to send them
    Given the operator registers workload issuer "shared" for agents whose "tenant" claim is "org_1"
    And agent "triage" of workload issuer "shared" holds an untyped grant with "tenant" set to "org_1"
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 400
    And the response is an "invalid_grant" error
    And no token is issued

  Scenario: A grant presented with a secret is refused
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant and authenticates with a secret
    Then the response status is 400
    And the response is an "invalid_request" error
    And no token is issued

  Scenario: The MCP issuer's metadata says it accepts workload authorization grants
    When a caller reads the MCP issuer's authorization server metadata
    Then the response status is 200
    And the metadata lists the workload authorization grant profile

  Scenario: With workload authorization grants turned off, a grant is refused as a jwt-bearer request without a client
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And workload authorization grants are turned off
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 401
    And the response is an "invalid_client" error
    And no token is issued

  Scenario: With workload authorization grants turned off, the MCP issuer's metadata does not offer them
    Given workload authorization grants are turned off
    When a caller reads the MCP issuer's authorization server metadata
    Then the response status is 200
    And the metadata does not list the workload authorization grant profile

  Scenario: Turning workload authorization grants off stops the MCP Access Point accepting a token already issued for one
    Given the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And agent "triage" has presented its workload authorization grant for the MCP Access Point
    And workload authorization grants are turned off
    When agent "triage" asks the MCP Access Point for available tools with the token it was issued
    Then the response status is 401

  Scenario: A surface save that leaves out the resource authorization keeps the MCP Access Point protected
    Given the operator has saved the surface without its resource authorization
    When a caller reads the MCP Access Point's protected resource metadata
    Then the response status is 200
    And the metadata names the gateway's MCP issuer as the authorization server

  Scenario: A surface save that sends a null resource authorization stops protecting the MCP Access Point
    Given the operator has saved the surface with its resource authorization set to null
    When a caller reads the MCP Access Point's protected resource metadata
    Then the response status is 404

  Scenario: The surface routing settings name the gateway's MCP issuer
    When the operator reads the surface routing settings
    Then the admin API response status is 200
    And the surface routing settings name the gateway's MCP issuer

  Scenario: A surface deriving the inbound identity from the token's subject gives a WAG agent a DID of its own
    Given the surface derives the inbound identity from a JWT claim
    And the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And agent "triage" has presented its workload authorization grant for the MCP Access Point
    When agent "triage" asks the MCP Access Point for available tools with the token it was issued
    Then the response status is 200
    And MCP server "bravo" received the forwarded request with a VP proving the Agent DID of agent "triage"'s token subject
    And MCP server "bravo" received header "x-caller-did" with the Agent DID its identity proof names

  Scenario: An operator can save a surface that derives a WAG agent's DID from its token
    Given the surface derives the inbound identity from a JWT claim
    When the operator saves the surface with the description "WAG agents get a DID each"
    Then the admin API response status is 200

  Scenario: A redeemed grant is recorded in the VP Audit Log, attested by the gateway
    Given the VP Audit Log keeps every audit event
    And the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then the response status is 200
    And the VP Audit Log records the redemption of agent "triage"'s grant from workload issuer "platform"

  Scenario: The Target is told which platform vouched for a WAG agent and nothing about the agent
    Given the surface derives the inbound identity from a JWT claim
    And the Managed Agent's Workload Binding discloses "platform" provenance
    And the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    And agent "triage" has presented its workload authorization grant for the MCP Access Point
    When agent "triage" asks the MCP Access Point for available tools with the token it was issued
    Then the response status is 200
    And MCP server "bravo" received a presentation saying a grant from workload issuer "platform" identified the caller

  Scenario: An operator can save a WAG Access Point that records each new agent in a trust registry
    Given the surface derives the inbound identity from a JWT claim
    And the gateway has a persistent identity hash pepper
    When the operator saves the surface recording new workload agents in a trust registry
    Then the admin API response status is 200

  Scenario: A WAG Access Point cannot record new agents without deriving their DIDs from the token
    Given the gateway has a persistent identity hash pepper
    When the operator saves the surface recording new workload agents in a trust registry
    Then the admin API response status is 400
    And the admin API error response mentions "from_jwt_claim"

  Scenario: A WAG Access Point cannot record new agents while their DIDs would change on restart
    Given the surface derives the inbound identity from a JWT claim
    When the operator saves the surface recording new workload agents in a trust registry
    Then the admin API response status is 400
    And the admin API error response mentions "AG_IDENTITY_HASH_PEPPER"

  @wip
  Scenario: Each new WAG agent is recorded in the trust registry when its first token is issued
    Given the surface derives the inbound identity from a JWT claim
    And the gateway has a persistent identity hash pepper
    And the MCP Access Point records new workload agents in trust registry "alpha-registry"
    And the operator registers workload issuer "platform" for the MCP Access Point with scope "read"
    And agent "triage" of workload issuer "platform" holds a workload authorization grant
    When agent "triage" presents its workload authorization grant for the MCP Access Point
    Then trust registry "alpha-registry" received a recognition record for agent "triage"'s DID
