Feature: Forwarded requests in the VP Audit Log
  An Access Point records each request it hands to its Target as one
  request_forwarded record, whether or not a policy runs, also when its Target
  is an MCP proxy. The record names the caller only when source authentication
  verified it. A request refused before it is forwarded is not recorded as
  forwarded.

  Scenario: A forwarded request is recorded once with its caller
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" publishes a tool catalog
    And the surface requires "API Key" source authentication
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller sends a request to the surface with a valid API key and a traceparent set
    Then the response status is 200
    And MCP server "bravo" received the forwarded MCP request
    And the VP Audit Log records the forwarded request once
    And the VP Audit Log record matches the request

  Scenario: A refused request is not recorded as forwarded
    Given MCP surface "alpha" targets MCP server "bravo"
    And MCP server "bravo" publishes a tool catalog
    And the MCP surface has a request policy that denies all requests
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller sends a request to the surface with a traceparent set
    Then the response status is 403
    And MCP server "bravo" was not called
    And the VP Audit Log records no forwarded request

  Scenario: A request to an MCP proxy Target is recorded once as forwarded
    Given MCP surface "alpha" exists for route "/example" targeting an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller invokes the MCP tool "get_weather" for city "Paris"
    Then the response status is 200
    And the VP Audit Log records the forwarded request once

  Scenario: A refused request to an MCP proxy Target is not recorded as forwarded
    Given MCP surface "alpha" exists for route "/example" targeting an MCP proxy endpoint backed by REST API "bravo"
    And the MCP surface has a request policy that denies all requests
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller invokes the MCP tool "get_weather" for city "Paris"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the VP Audit Log records no forwarded request

  Scenario: A tool call to an MCP proxy Target on revision 2026-07-28 is recorded once as forwarded
    Given MCP surface "alpha" exists for route "/example" targeting an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller invokes the MCP tool "get_weather" for city "Paris" using protocol version "2026-07-28"
    Then the response status is 200
    And the VP Audit Log records the forwarded request once

  Scenario: A call to an unknown tool of an MCP proxy Target on revision 2026-07-28 is not recorded as forwarded
    Given MCP surface "alpha" exists for route "/example" targeting an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller invokes MCP tool "no_such_tool" using protocol version "2026-07-28" without a protocol session
    Then the MCP response is a JSON-RPC error with code -32602
    And the VP Audit Log records no forwarded request

  Scenario: A tool call the MCP proxy refuses before sending it is not recorded as forwarded
    Given MCP surface "alpha" exists for route "/example" targeting an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "request_forwarded"
    When the caller's invocation of MCP tool "get_weather" is rejected
    Then the VP Audit Log records no forwarded request
