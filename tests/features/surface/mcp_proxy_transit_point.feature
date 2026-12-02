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
