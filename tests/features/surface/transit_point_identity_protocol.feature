Feature: Transit Point identity follows the Transit Point's protocol
  A Transit Point reads the managed agent's identity the way its own protocol writes it,
  whatever protocol its surface speaks.

  Background:
    Given A2A surface "example-surface" is defined for route "/example" with managed agent "example-agent" as its target
    And Transit Point "alpha" routes to MCP server "bravo"
    And MCP server "bravo" supports initialization
    And Transit Point "alpha" requires a transit token
    And managed agent "example-agent" holds the transit token the Access Point gave it

  Scenario: An MCP Transit Point on an A2A surface takes the managed agent's identity from the MCP metadata
    Given Transit Point "alpha" takes the managed agent's identity from MCP metadata field "agentIdentity"
    When managed agent "example-agent" initializes MCP through Transit Point "alpha" with its transit token and its identity in the MCP metadata
    Then the response status is 200
    And MCP server "bravo" received MCP method "initialize"

  Scenario: An MCP Transit Point refuses a request that carries no identity in the MCP metadata
    Given Transit Point "alpha" takes the managed agent's identity from MCP metadata field "agentIdentity"
    When managed agent "example-agent" initializes MCP through Transit Point "alpha" with its transit token and no identity
    Then the response status is 422
    And MCP server "bravo" was not called

  Scenario: An MCP Transit Point presents the fixed identity bound to its transit token
    Given Transit Point "alpha" takes the fixed identity named "Agent MCP Tools" version "1.0.0" from its transit token
    When managed agent "example-agent" initializes MCP through Transit Point "alpha" with its transit token and no identity
    Then the response status is 200
    And MCP server "bravo" received a valid presentation from the managed agent

  Scenario Outline: A request that holds no valid transit token is not given the fixed identity
    Given Transit Point "alpha" takes the fixed identity named "Agent MCP Tools" version "1.0.0" from its transit token
    When managed agent "example-agent" initializes MCP through Transit Point "alpha" <token>
    Then the response status is 401
    And MCP server "bravo" was not called

    Examples:
      | token                                         |
      | without a transit token                       |
      | with a transit token the gateway did not issue |

  Scenario: A Transit Point refuses a transit token identity while it requires no transit token
    When the operator sets Transit Point "alpha" to take a fixed identity from a transit token it does not require
    Then the admin API response status is 400
    And the admin API error response mentions "takes its identity from its transit token, so require_transit_token must be true and its fields must have plain names"
