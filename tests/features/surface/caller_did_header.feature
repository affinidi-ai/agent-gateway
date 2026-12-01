Feature: The caller DID a Target is told
  A Target learns who is calling from the x-caller-did and x-caller-identity-source
  headers the gateway sets: the Agent DID the surface's inbound identity resolved for
  the caller, otherwise a DID the caller asserts, otherwise anonymous.

  Scenario: An MCP surface tells its MCP server the Agent DID it derived from a JWT claim
    Given MCP surface "alpha" targets MCP server "bravo"
    And the surface requires "JWT Bearer" source authentication
    And the surface derives the inbound identity from a JWT claim
    When the caller asks the MCP surface for available tools with a valid token
    Then the response status is 200
    And MCP server "bravo" received the forwarded request with a VP proving the Agent DID of the token's subject
    And MCP server "bravo" received header "x-caller-did" with the Agent DID its identity proof names
    And MCP server "bravo" received header "x-caller-identity-source" with value "gateway-computed"

  Scenario: A surface tells its managed agent the Agent DID of the API key the caller presents
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface derives the inbound identity from the API key the caller presents
    And the operator has created the surface for route "/example"
    When the caller sends a request to the surface with a valid API key
    Then the response status is 200
    And managed agent "bravo" received the forwarded request with a VP proving the Agent DID of the presented API key
    And managed agent "bravo" received header "x-caller-did" with the Agent DID its identity proof names
    And managed agent "bravo" received header "x-caller-identity-source" with value "gateway-computed"

  Scenario: A surface never tells its managed agent its own DID as the caller's
    Given A2A surface "alpha" is defined for route "/alpha" with managed agent "bravo" as its target
    And surface "alpha" takes its managed identity from API key "bravo-key"
    When the caller sends a request to the surface
    Then the response status is 200
    And managed agent "bravo" received header "x-caller-did" with value "anonymous"
    And managed agent "bravo" received header "x-caller-identity-source" with value "gateway-computed"

  Scenario: A surface with a request policy never tells its managed agent its own static DID as the caller's
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface gives its managed agent the static DID "did:web:managed-agent.example"
    And the surface has a request policy that allows all requests
    When the caller sends a request to the surface with a valid API key
    Then the response status is 200
    And managed agent "bravo" received header "x-caller-did" with value "anonymous"
    And managed agent "bravo" received header "x-caller-identity-source" with value "gateway-computed"

  Scenario: A surface without a request policy tells its managed agent no DID the caller asserts
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the operator has created the surface for route "/example"
    When the caller sends a request to the surface with a valid API key and a trust-registry agent DID "did:web:asserted.example"
    Then the response status is 200
    And managed agent "bravo" received header "x-caller-did" with value "anonymous"
    And managed agent "bravo" received header "x-caller-identity-source" with value "gateway-computed"

  Scenario: A surface tells its managed agent the DID of a caller's unanchored presentation as self-presented
    Given an A2A surface targeting managed agent "bravo"
    And the surface has managed identity enabled
    And managed agent "bravo" response contains the agent-identity extension
    And the surface has a request policy that requires a verified caller identity
    And the caller's DID document lists its key for assertions
    When the caller sends a request with a presentation of a credential it issued itself
    Then the response status is 200
    And managed agent "bravo" received header "x-caller-did" with the DID of the caller's presentation
    And managed agent "bravo" received header "x-caller-identity-source" with value "self-presented"

  Scenario: A surface without an inbound identity tells its managed agent a DID the caller asserts as self-presented
    Given an A2A surface targeting managed agent "bravo"
    And the surface requires "API Key" source authentication
    And the surface has a request policy that allows all requests
    When the caller sends a request to the surface with a valid API key and a trust-registry agent DID "did:web:asserted.example"
    Then the response status is 200
    And managed agent "bravo" received header "x-caller-did" with value "did:web:asserted.example"
    And managed agent "bravo" received header "x-caller-identity-source" with value "self-presented"
