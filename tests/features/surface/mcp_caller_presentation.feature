Feature: MCP caller presentation
  A caller's presentation in the identity metadata of an MCP request must name this gateway in
  its proof's domain, and is accepted once. One that names another receiver, names none, or
  names a label the gateway reserves for its answers is refused, and so is one sent again,
  before the MCP server is called. A valid presentation whose credentials the gateway cannot pass
  on after its own does not refuse the request, which goes on without a caller identity, but it is
  still accepted only once.

  Background:
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" supports tool invocation
    And the caller's DID document lists its key for assertions and authentication

  Scenario: An MCP request carrying a presentation the gateway already accepted is refused
    Given the gateway has accepted an MCP tool call with a presentation of a credential the caller issued itself
    When the caller sends that presentation again in an MCP tool call
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" received exactly 1 request

  Scenario: An MCP request whose presentation names another gateway is refused
    When the caller sends an MCP tool call with a presentation that names another gateway
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" was not called

  Scenario: An MCP request whose presentation names no receiver is refused
    When the caller sends an MCP tool call with a presentation that names no receiver
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" was not called

  Scenario: An MCP request whose presentation names a reserved label is refused
    When the caller sends an MCP tool call with a presentation that names a label the gateway reserves for its answers
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" was not called

  Scenario: An MCP request whose presentation carries more credentials than the gateway passes on is served
    When the caller sends an MCP tool call with a presentation of 16 credentials it issued itself
    Then the response status is 200
    And MCP server "bravo" received exactly 1 request

  Scenario: An MCP request whose credential names a JSON-LD context the gateway does not carry is served
    When the caller sends an MCP tool call with a presentation signed in eddsa-jcs-2022 of a credential it issued itself that names the context "https://issuer.example/contexts/employee/v1"
    Then the response status is 200
    And MCP server "bravo" received exactly 1 request

  Scenario: An MCP request whose presentation of 16 credentials fails verification is refused
    When the caller sends an MCP tool call with a presentation of 16 credentials it issued itself, changed after it was signed
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" was not called

  Scenario: A presentation whose credentials the gateway cannot pass on is accepted once
    Given the gateway has accepted an MCP tool call with a presentation of 16 credentials the caller issued itself
    When the caller sends that presentation again in an MCP tool call
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" received exactly 1 request

  Scenario: A presentation already accepted is refused beside one the gateway cannot pass on
    Given the gateway has accepted an MCP tool call with a presentation of a credential the caller issued itself
    When the caller sends that presentation again in an MCP tool call, beside an identity binding presentation of 16 credentials
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" received exactly 1 request
