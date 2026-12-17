Feature: Gateway-level policies control fabric callers
  Scenario: Gateway-level policy blocks a fabric caller before the MCP server is reached
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a Gateway-level policy that rejects all fabric callers
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And MCP server "bravo" was not called

  Scenario: An MCP caller in a Legacy SSE session refused by the surface policy over fabric gets an MCP error with the reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "alpha" has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks gateway 1 MCP surface "charlie" for available tools twice over one Legacy SSE session
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: A tool call refused by the Gateway-level policy over fabric gets the tool policy error without the policy's reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a Gateway-level policy that rejects all fabric callers with reason "partner not admitted"
    When the caller invokes MCP tool "get_news" through gateway 1 surface "charlie"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: A modern MCP caller refused by the Gateway-level policy over fabric gets an MCP error without the policy's reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And MCP server "bravo" serves a modern MCP tool catalog
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a Gateway-level policy that rejects all fabric callers with reason "partner not admitted"
    When the caller asks gateway 1 MCP surface "charlie" for available tools using protocol version "2026-07-28"
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Request blocked by gateway policy"
    And the response does not say "partner not admitted"
    And MCP server "bravo" was not called

  Scenario: A modern MCP caller refused by the surface policy over fabric gets an MCP error with the reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And MCP server "bravo" serves a modern MCP tool catalog
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "alpha" has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks gateway 1 MCP surface "charlie" for available tools using protocol version "2026-07-28"
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: An MCP caller refused by the surface policy over fabric gets an MCP error with the reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "alpha" has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: An MCP caller refused over fabric because the trust registry did not answer is told so
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "alpha" has a caller-leg Trust Check against a trust registry that is not connected
    And surface "alpha" has a request policy that denies all requests
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: trust registry could not be reached (TRUST_REGISTRY_UNREACHABLE)"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: An MCP caller refused by the sending gateway because the trust registry did not answer is told so
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "charlie" has a target-leg Trust Check against a trust registry that is not connected
    And surface "charlie" has a request policy that denies all requests
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: trust registry could not be reached (TRUST_REGISTRY_UNREACHABLE)"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: An MCP caller refused by the sending gateway's own surface policy gets an MCP error with the reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "charlie" has a request policy that denies all requests with reason "listing tools is not allowed"
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then the response status is 403
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Agent trust policy denied the request: listing tools is not allowed"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: A tool call refused by the sending gateway's own surface policy gets the tool policy error with the reason
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And surface "charlie" has a request policy that denies all requests with reason "tool calls are not allowed"
    When the caller invokes MCP tool "get_news" through gateway 1 surface "charlie"
    Then the response status is 200
    And the MCP response is a JSON-RPC error with code -32001
    And the MCP response id matches the request id
    And the response says "Tool 'get_news' is not allowed by policy: tool calls are not allowed"
    And MCP server "bravo" did not receive a forwarded MCP request

  Scenario: Gateway-level policy rejects gateway 3 when only gateway 1 is allowed
    Given a fabric with 3 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 3 has an MCP surface "delta" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a Gateway-level policy that accepts fabric calls only from gateway 1
    When the caller asks gateway 3 MCP surface "delta" for available tools
    Then the response status is 403
    And MCP server "bravo" was not called

  Scenario: Gateway-level policy accepts gateway 1 when only gateway 1 is allowed
    Given a fabric with 2 gateways
    And gateway 2 has an MCP surface "alpha" targeting MCP server "bravo"
    And gateway 1 has an MCP surface "charlie" forwarding over fabric to gateway 2 surface "alpha"
    And gateway 2 has a Gateway-level policy that accepts fabric calls only from gateway 1
    When the caller asks gateway 1 MCP surface "charlie" for available tools
    Then MCP server "bravo" received the forwarded MCP request with the original body
    And the response status is 200
    And the MCP response result matches MCP server "bravo" response result
