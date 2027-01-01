Feature: Limits on an MCP proxy's OpenAPI spec
  An MCP proxy turns an OpenAPI spec into MCP tools. The gateway limits how much a spec may
  hold once it is parsed, so one spec cannot use up the memory every tenant shares. A spec past
  the limit is refused before anything is stored.

  Scenario: An MCP proxy whose spec is past the parse limit is refused
    When the operator creates an MCP proxy whose OpenAPI spec holds 1000001 values
    Then the admin API response status is 400
    And the admin API response says the OpenAPI spec is too large or too complex
    And no MCP proxy is stored
