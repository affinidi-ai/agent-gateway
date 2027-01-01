Feature: MCP policy refusals
  A policy that refuses an MCP request answers it with a JSON-RPC error under the request's id.
  Only an Access Point or surface policy's own reason reaches the caller: a Gateway-level refusal,
  the gateway caller rule, an appliance-wide policy and a policy that fails to evaluate add none.

  Background:
    Given MCP surface "alpha" targets MCP server "bravo"

  Scenario: An MCP caller refused by the surface policy gets an MCP error with the reason
    Given the surface has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks the MCP surface for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" was not called

  Scenario: A modern MCP caller refused by the surface policy gets an MCP error with the reason
    Given the surface has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks the MCP surface for available tools using protocol version "2026-07-28"
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" was not called

  Scenario: An MCP caller refused by the Gateway-level policy gets an MCP error without the policy's reason
    Given the gateway has a Gateway-level policy that rejects every request with reason "partner not admitted"
    When the caller asks the MCP surface for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: A tool call refused by the Gateway-level policy gets the tool policy error without the policy's reason
    Given the gateway has a Gateway-level policy that rejects every request with reason "partner not admitted"
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: A tool call refused by a surface policy that fails to evaluate gets the tool policy error alone
    Given the surface has a request policy that fails to evaluate
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy"
    And the response does not say "policy evaluation error"
    And MCP server "bravo" was not called

  Scenario: A tool call refused because the trust registry did not answer is told so
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the surface has a policy that denies unless every caller Trust Check succeeded
    And trust registry "alpha-registry" is stored but cannot be reached
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "trust registry could not be reached (TRUST_REGISTRY_UNREACHABLE)"
    And MCP server "bravo" was not called

  Scenario: A tool call refused with the policy's own reason is not told about the trust registry
    Given the surface has a caller-leg Trust Check for trust registry "alpha-registry" of type "recognition" with entity template "did:web:example.com:agent"
    And the surface has a policy that denies unless every caller Trust Check succeeded, with deny reason "caller is not trusted"
    And trust registry "alpha-registry" is stored but cannot be reached
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "caller is not trusted"
    And the response does not say "trust registry could not be reached"
    And MCP server "bravo" was not called

  Scenario: An MCP caller refused by an appliance-wide surface policy gets an MCP error without the policy's reason
    Given an appliance-wide surface policy "BDD appliance-wide deny" denies every request with reason "outside business hours"
    When the caller asks the MCP surface for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by appliance-wide policy"
    And the response does not say "outside business hours"
    And MCP server "bravo" was not called

  Scenario: A tool call refused by an appliance-wide surface policy gets the tool policy error without the policy's reason
    Given an appliance-wide surface policy "BDD appliance-wide deny" denies every request with reason "outside business hours"
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy"
    And the response does not say "outside business hours"
    And MCP server "bravo" was not called

  Scenario: An MCP caller refused by an appliance-wide gateway policy gets an MCP error without the policy's reason
    Given an appliance-wide gateway policy "BDD appliance-wide gateway deny" denies every request with reason "partner not admitted"
    When the caller asks the MCP surface for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by appliance-wide policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: A tool call refused by an appliance-wide gateway policy gets the tool policy error without the policy's reason
    Given an appliance-wide gateway policy "BDD appliance-wide gateway deny" denies every request with reason "partner not admitted"
    When the caller invokes MCP tool "get_news"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: An MCP caller refused by the gateway caller rule gets an MCP error without the rule's reason
    Given the gateway has a caller rule that refuses a caller without a verified identity
    When the caller asks the MCP surface for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And the response does not say "caller identity not proven"
    And MCP server "bravo" was not called
