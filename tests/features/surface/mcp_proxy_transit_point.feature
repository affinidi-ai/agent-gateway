Feature: A Transit Point to an MCP proxy
  A Transit Point whose target is an MCP proxy (proxy://) answers the managed
  agent's MCP requests through that MCP proxy. A tool call is recorded as a
  forwarded Transit Point request only once it went out to the MCP proxy's
  REST API; one the MCP proxy refuses first is not.

  Scenario: A Transit Point tool call sent to the MCP proxy's REST API is recorded once as forwarded
    Given an A2A surface targeting managed agent "alpha"
    And Transit Point "tools" routes to an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "transit_request_forwarded"
    When managed agent "alpha" calls MCP tool "get_weather" through Transit Point "tools"
    Then the VP Audit Log records the forwarded Transit Point request once

  Scenario: A Transit Point tool call refused at the MCP proxy is not recorded as forwarded
    Given an A2A surface targeting managed agent "alpha"
    And Transit Point "tools" routes to an MCP proxy endpoint backed by REST API "bravo"
    And the VP Audit Log keeps only audit events "transit_request_forwarded"
    When managed agent "alpha" calls an unknown tool through Transit Point "tools"
    Then the MCP response carries a JSON-RPC error for an unknown tool
    And the VP Audit Log records no forwarded Transit Point request

  Scenario: A Transit Point whose protocol does not match its MCP proxy target is refused
    Given A2A surface "example-surface" is defined for route "/example" with managed agent "example-agent" as its target
    And Transit Point "tools" routes to an MCP proxy endpoint backed by REST API "weather"
    When the operator sets the protocol of Transit Point "tools" to "a2a"
    Then the admin API response status is 400
    And the admin API error response mentions "transit point 'tools' speaks a2a but its target proxy://"
