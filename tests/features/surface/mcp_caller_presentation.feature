Feature: MCP caller presentation
  A caller's presentation in the identity metadata of an MCP request is accepted once. Sent
  again, it is refused before the MCP server is called.

  Background:
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" supports tool invocation
    And the caller's DID document lists its key for assertions

  Scenario: An MCP request carrying a presentation the gateway already accepted is refused
    Given the gateway has accepted an MCP tool call with a presentation of a credential the caller issued itself
    When the caller sends that presentation again in an MCP tool call
    Then the response status is 422
    And the response says only that the MCP identity presentation is invalid
    And MCP server "bravo" received exactly 1 request
