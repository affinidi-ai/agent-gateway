Feature: Gateway caller rule over Fabric
  A gateway policy's caller rule, `caller_deny`, judges the caller once its identity is resolved:
  on the receiving gateway after the caller of a Fabric request is extracted, where a presentation
  from one of the connection's issuers proves it (`vp`), and on the sending gateway before
  anything crosses Fabric.

  Scenario: A receiving gateway's caller rule admits a caller presented by a connection issuer
    Given a fabric with 2 gateways
    And gateway 2 has an A2A surface "alpha" targeting managed agent "bravo"
    And gateway 1 has an A2A surface "charlie" targeting managed agent "delta"
    And surface "charlie" has A2A Transit Point "tr1" over Fabric to gateway 2 surface "alpha"
    And gateway 1 surface "charlie" has managed identity enabled
    And gateway 2 has a caller rule that admits only callers verified by a presentation from a connection issuer
    When managed agent "delta" sends an A2A message/send request through Transit Point "tr1"
    Then the response status is 200
    And managed agent "bravo" received the forwarded request carrying an identity presentation issued by gateway 1

  Scenario: A receiving gateway's caller rule refuses a caller with no presentation
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a caller rule that admits only callers verified by a presentation from a connection issuer
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And the response does not say "caller not presented by a connection issuer"
    And MCP server "bravo" was not called

  Scenario: A receiving gateway's caller rule refuses a modern MCP caller with an MCP error and no reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And MCP server "bravo" serves a modern MCP tool catalog
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a caller rule that admits only callers verified by a presentation from a connection issuer
    When the caller asks gateway 1 MCP surface "charlie" for available tools using protocol version "2026-07-28"
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And the response does not say "caller not presented by a connection issuer"
    And MCP server "bravo" was not called

  Scenario: A sending gateway's caller rule refuses before anything crosses Fabric
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 1 has a caller rule that refuses a caller without a verified identity
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And MCP server "bravo" was not called
